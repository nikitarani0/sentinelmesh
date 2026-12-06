"""
SentinelMesh — approval store (Firestore).

A pending approval holds the ORIGINAL request exactly as the policy engine saw it.
Approving never edits it: the approver can only say yes or no to what was asked.
"""

from __future__ import annotations

import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from google.cloud import firestore

APPROVAL_TTL_MINUTES = int(os.environ.get("SM_APPROVAL_TTL_MINUTES", "15"))
_db: firestore.Client | None = None


def db() -> firestore.Client:
    global _db
    if _db is None:
        _db = firestore.Client(project=os.environ.get("FIRESTORE_PROJECT") or None)
    return _db


def _now() -> datetime:
    return datetime.now(timezone.utc)


def create(req: dict[str, Any], caller: str, rule_id: str, risk: int, explanation: str) -> str:
    approval_id = "ap-" + uuid.uuid4().hex[:12]
    db().collection("approvals").document(approval_id).set({
        "approval_id": approval_id,
        "state": "PENDING",
        "request": req,
        "caller": caller,
        "requested_by": req.get("user_id", ""),
        "rule_id": rule_id,
        "risk_score": risk,
        "explanation": explanation,
        "created_at": _now(),
        "expires_at": _now() + timedelta(minutes=APPROVAL_TTL_MINUTES),
    })
    return approval_id


def _public(d: dict[str, Any]) -> dict[str, Any]:
    r = d.get("request", {})
    p = r.get("parameters", {})
    out = {
        "approval_id": d["approval_id"], "state": d["state"],
        "requested_by": d.get("requested_by"), "member": p.get("member", ""),
        "role": p.get("role", ""), "hours": p.get("hours"),
        "said": r.get("source_context", ""), "rule_id": d.get("rule_id"),
        "risk_score": d.get("risk_score"), "explanation": d.get("explanation", ""),
        "decided_by": d.get("decided_by"), "result": d.get("result"),
    }
    for k in ("created_at", "expires_at", "decided_at"):
        if d.get(k):
            out[k] = d[k].isoformat()
    return out


def list_recent(limit: int = 20) -> list[dict[str, Any]]:
    docs = (db().collection("approvals")
            .order_by("created_at", direction=firestore.Query.DESCENDING)
            .limit(limit).stream())
    out = []
    for doc in docs:
        d = doc.to_dict()
        if d["state"] == "PENDING" and d["expires_at"] < _now():
            doc.reference.update({"state": "EXPIRED"})
            d["state"] = "EXPIRED"
        out.append(_public(d))
    return out


def get_raw(approval_id: str) -> dict[str, Any] | None:
    snap = db().collection("approvals").document(approval_id).get()
    return snap.to_dict() if snap.exists else None


def claim(approval_id: str, approver: str, approve: bool) -> dict[str, Any]:
    """Atomically move PENDING -> APPROVED/DENIED. Returns the stored record or raises ValueError."""
    ref = db().collection("approvals").document(approval_id)
    transaction = db().transaction()

    @firestore.transactional
    def _txn(tx):
        snap = ref.get(transaction=tx)
        if not snap.exists:
            raise ValueError("unknown approval")
        d = snap.to_dict()
        if d["state"] != "PENDING":
            raise ValueError(f"approval is already {d['state']}")
        if d["expires_at"] < _now():
            tx.update(ref, {"state": "EXPIRED"})
            raise ValueError("approval expired")
        if approver.lower() == str(d.get("requested_by", "")).lower():
            raise ValueError("you cannot approve your own request")
        member = str(d.get("request", {}).get("parameters", {}).get("member", ""))
        if approver.lower() == member.split(":", 1)[-1].lower():
            raise ValueError("you cannot approve access for yourself")
        state = "APPROVED" if approve else "DENIED"
        tx.update(ref, {"state": state, "decided_by": approver, "decided_at": _now()})
        d.update(state=state, decided_by=approver)
        return d

    return _txn(transaction)


def finish(approval_id: str, state: str, result: dict[str, Any]) -> None:
    db().collection("approvals").document(approval_id).update({"state": state, "result": result})


def record_decision(entry: dict[str, Any]) -> None:
    """Best-effort decision history (Cloud Logging stays the system of record)."""
    try:
        db().collection("decisions").document(entry.get("request_id") or uuid.uuid4().hex).set(
            {**entry, "at": _now()})
    except Exception:  # noqa: BLE001
        pass
