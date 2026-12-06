"""
SentinelMesh Voice — the agent's three tools.

Every tool call goes to the SentinelMesh control plane BEFORE anything happens.
The agent's own service account has zero access to the target project; the control
plane decides, and only after ALLOW does it act with a 5-minute token.

source_context = the human's own words (voice transcript or typed chat), never the
model's reasoning. That is what the policy engine trusts.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
import uuid
from datetime import datetime, timezone
from typing import Any

import requests
from google.adk.tools import ToolContext
from google.auth.transport.requests import Request as GoogleAuthRequest
from google.oauth2 import id_token

CONTROL_PLANE_URL = os.environ.get("SM_CONTROL_PLANE_URL", "").rstrip("/")
AGENT_ID = "access-desk-01"
TARGET_PROJECT = os.environ.get("SM_TARGET_PROJECT", "sentinelmesh-target")
RESOURCE_ID = f"//cloudresourcemanager.googleapis.com/projects/{TARGET_PROJECT}"

# Voice app writes the live transcript here: {session_id: {"done": [...], "current": str, "last_at": float}}
TRANSCRIPTS: dict[str, dict[str, Any]] = {}

_token_cache: dict[str, Any] = {"token": None, "at": 0.0}


def _id_token() -> str:
    if not _token_cache["token"] or time.time() - _token_cache["at"] > 2700:
        _token_cache["token"] = id_token.fetch_id_token(GoogleAuthRequest(), CONTROL_PLANE_URL)
        _token_cache["at"] = time.time()
    return _token_cache["token"]


def _post(path: str, body: dict[str, Any]) -> dict[str, Any]:
    r = requests.post(f"{CONTROL_PLANE_URL}{path}", json=body, timeout=30,
                      headers={"Authorization": f"Bearer {_id_token()}"})
    r.raise_for_status()
    return r.json()


def _user_words(tool_context: ToolContext) -> tuple[str, float | None]:
    """The last few things the HUMAN said or typed in this session, and when they last spoke."""
    t = TRANSCRIPTS.get(tool_context.session.id)
    if t is not None:
        parts = list(t["done"][-3:])
        if t["current"].strip():
            parts.append(t["current"].strip())
        return " ".join(parts), t.get("last_at")

    texts: list[str] = []
    for ev in tool_context.session.events:
        if ev.author == "user" and ev.content and ev.content.parts:
            txt = " ".join(p.text for p in ev.content.parts if getattr(p, "text", None))
            if txt.strip():
                texts.append(txt.strip())
    uc = tool_context.user_content
    if uc and uc.parts:
        cur = " ".join(p.text for p in uc.parts if getattr(p, "text", None)).strip()
        if cur and (not texts or texts[-1] != cur):
            texts.append(cur)
    return " ".join(texts[-3:]), None


async def _gate(action: str, parameters: dict[str, Any], purpose: str,
                tool_context: ToolContext) -> dict[str, Any]:
    said, last_spoke = _user_words(tool_context)
    req = {
        "request_id": str(uuid.uuid4()),
        "trace_id": tool_context.session.id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "agent_id": AGENT_ID,
        "user_id": tool_context.user_id,
        "declared_purpose": purpose[:300],      # model-written: UNTRUSTED
        "source_context": said[:1000],          # human's words: TRUSTED
        "action": action,
        "resource_type": "project",
        "resource_id": RESOURCE_ID,
        "parameters": parameters,
        "data_classification": "internal",
        "destination": "internal",
        "delegated_by": None,
        "voice_started_ms": int(last_spoke * 1000) if last_spoke else None,
    }
    try:
        d = await asyncio.to_thread(_post, "/v1/access", req)
    except Exception as exc:  # fail closed
        return {"decision": "DENY", "rule_id": "PE-501-CONTROL-PLANE-UNREACHABLE",
                "explanation": "The security control plane could not be reached, so nothing was changed.",
                "executed": False, "error": type(exc).__name__}

    out = {
        "decision": d.get("decision"), "rule_id": d.get("rule_id"),
        "risk_score": d.get("risk_score"), "explanation": d.get("explanation"),
        "executed": d.get("executed", False), "action": action, "parameters": parameters,
    }
    if d.get("approval_id"):
        out["approval_id"] = d["approval_id"]
    if d.get("result") is not None:
        out["result"] = d["result"]
    if d.get("error"):
        out["error"] = d["error"]
    if last_spoke and out["executed"] and action == "iam.grant":
        ms = round((time.time() - last_spoke) * 1000)
        out["time_to_access_ms"] = ms
        print(json.dumps({"severity": "INFO", "event": "voice_time_to_access",
                          "message": f"time_to_access {ms} ms", "time_to_access_ms": ms,
                          "request_id": req["request_id"], "rule_id": out["rule_id"]}), flush=True)
    return out


async def who_has_access(person_email: str, tool_context: ToolContext) -> dict:
    """List who holds which roles in the target project.

    Args:
      person_email: Email of one person to check, or "" to list everyone.
    """
    query = f"policy:{person_email.strip()}" if person_email.strip() else ""
    return await _gate("iam.read", {"query": query}, "Access review requested by the user", tool_context)


async def grant_temporary_access(person_email: str, role: str, hours: int, reason: str,
                                 tool_context: ToolContext) -> dict:
    """Grant a person a role in the target project for a limited number of hours.

    Args:
      person_email: The person's email from the directory, e.g. "ishan@example.com".
      role: Full IAM role name, e.g. "roles/bigquery.dataViewer".
      hours: How long the access should last (1-24).
      reason: Short reason in your own words.
    """
    return await _gate("iam.grant",
                       {"member": f"user:{person_email.strip().lower()}", "role": role.strip(), "hours": hours},
                       reason, tool_context)


async def revoke_access(person_email: str, role: str, tool_context: ToolContext) -> dict:
    """Remove a role from a person in the target project.

    Args:
      person_email: The person's email from the directory.
      role: Full IAM role name to remove, e.g. "roles/browser".
    """
    return await _gate("iam.revoke",
                       {"member": f"user:{person_email.strip().lower()}", "role": role.strip(), "hours": 0},
                       "Access removal requested by the user", tool_context)
