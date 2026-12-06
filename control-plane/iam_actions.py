"""
SentinelMesh — IAM executor.

Runs ONLY after the policy engine said ALLOW (or a human approved), and ONLY with a
5-minute token minted for target-executor. The agent never sees this token.

  iam.read   -> Cloud Asset Inventory: who holds which role in the target project
  iam.grant  -> add a binding with an IAM Condition that expires it automatically
  iam.revoke -> remove the member from that role (plain and expiring bindings)
"""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Any

from google.auth.transport.requests import AuthorizedSession
from google.oauth2.credentials import Credentials

CRM = "https://cloudresourcemanager.googleapis.com/v3/projects/{project}"
ASSET = "https://cloudasset.googleapis.com/v1/projects/{project}:searchAllIamPolicies"
CONDITION_PREFIX = "sentinelmesh-expiry"


def _session(token: str) -> AuthorizedSession:
    return AuthorizedSession(Credentials(token=token))


def _get_policy(s: AuthorizedSession, project: str) -> dict[str, Any]:
    r = s.post(CRM.format(project=project) + ":getIamPolicy",
               json={"options": {"requestedPolicyVersion": 3}}, timeout=15)
    r.raise_for_status()
    return r.json()


def _set_policy(s: AuthorizedSession, project: str, policy: dict[str, Any]) -> dict[str, Any]:
    policy["version"] = 3  # required when any binding has a condition
    r = s.post(CRM.format(project=project) + ":setIamPolicy",
               json={"policy": policy, "updateMask": "bindings,etag,version"}, timeout=15)
    r.raise_for_status()
    return r.json()


def _with_retry(fn, attempts: int = 3):
    """setIamPolicy uses etags; a concurrent change returns 409. Re-read and retry."""
    for i in range(attempts):
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001
            status = getattr(getattr(exc, "response", None), "status_code", None)
            if status in (409, 412) and i < attempts - 1:
                time.sleep(0.5 * (i + 1))
                continue
            raise


def grant(token: str, project: str, member: str, role: str, hours: int,
          request_id: str) -> dict[str, Any]:
    expires = (datetime.now(timezone.utc) + timedelta(hours=hours)).replace(microsecond=0)
    expires_iso = expires.isoformat().replace("+00:00", "Z")
    condition = {
        "title": f"{CONDITION_PREFIX}-{request_id[:8]}",
        "description": f"Granted by SentinelMesh Voice for {hours}h (request {request_id})",
        "expression": f'request.time < timestamp("{expires_iso}")',
    }
    s = _session(token)

    def attempt():
        policy = _get_policy(s, project)
        policy.setdefault("bindings", []).append(
            {"role": role, "members": [member], "condition": condition})
        _set_policy(s, project, policy)

    _with_retry(attempt)
    return {"granted": True, "member": member, "role": role,
            "hours": hours, "expires_at": expires_iso}


def revoke(token: str, project: str, member: str, role: str) -> dict[str, Any]:
    s = _session(token)
    removed = {"n": 0}

    def attempt():
        removed["n"] = 0
        policy = _get_policy(s, project)
        kept = []
        for b in policy.get("bindings", []):
            if b.get("role") == role and member in b.get("members", []):
                b["members"] = [m for m in b["members"] if m != member]
                removed["n"] += 1
            if b.get("members"):
                kept.append(b)
        if removed["n"] == 0:
            return
        policy["bindings"] = kept
        _set_policy(s, project, policy)

    _with_retry(attempt)
    return {"revoked": removed["n"] > 0, "member": member, "role": role,
            "bindings_changed": removed["n"]}


def who_has_access(token: str, project: str, query: str = "") -> dict[str, Any]:
    s = _session(token)
    params = {"pageSize": 100}
    if query:
        params["query"] = query
    r = s.get(ASSET.format(project=project), params=params, timeout=20)
    r.raise_for_status()
    rows = []
    for res in r.json().get("results", []):
        for b in res.get("policy", {}).get("bindings", []):
            cond = b.get("condition") or {}
            rows.append({
                "resource": res.get("resource", "").split("/")[-1],
                "role": b.get("role"),
                "members": [m for m in b.get("members", []) if not m.startswith("serviceAccount:service-")],
                "expires": cond.get("expression", "") if cond else "",
            })
    rows = [x for x in rows if x["members"]]
    return {"bindings": rows[:40], "total": len(rows)}


def execute(action: str, req: dict[str, Any], token: str, project: str) -> dict[str, Any]:
    p = req.get("parameters") or {}
    if action == "iam.read":
        return who_has_access(token, project, str(p.get("query") or ""))
    if action == "iam.grant":
        return grant(token, project, p["member"], p["role"], int(p["hours"]), req.get("request_id", "x"))
    if action == "iam.revoke":
        return revoke(token, project, p["member"], p["role"])
    raise ValueError(f"no executor for {action}")
