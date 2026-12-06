import json
import logging
import os
import time
from typing import Any

import firebase_admin
import google.auth
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from firebase_admin import auth as fb_auth
from google.auth.transport import requests as g_requests
from google.auth.transport.requests import AuthorizedSession
from google.oauth2 import id_token

import approvals
import iam_actions
from explain import explain
from policy import POLICY_VERSION, STATIC_EXPLANATIONS, TARGET_PROJECT, Decision, evaluate

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("sentinelmesh")

TARGET_EXECUTOR = os.environ["TARGET_EXECUTOR_SA"]
TOKEN_LIFETIME_SECONDS = 300
IAM_ACTIONS = ("iam.read", "iam.grant", "iam.revoke")

# One Cloud Run service answers on two hostnames. Accept both.
_raw_aud = os.environ.get("EXPECTED_AUDIENCE", "")
EXPECTED_AUDIENCES = frozenset(
    a.strip().rstrip("/") for a in _raw_aud.split(",") if a.strip()
)
# Service accounts allowed to relay a human approver's decision (the voice app).
APPROVAL_RELAYS = frozenset(e.strip().lower() for e in
                            os.environ.get("SM_APPROVAL_RELAYS", "").split(",") if e.strip())
# Humans allowed to approve (verified with Firebase Authentication).
APPROVERS = frozenset(e.strip().lower() for e in
                      os.environ.get("SM_APPROVERS", "").split(",") if e.strip())

app = FastAPI(title="SentinelMesh Control Plane", version=POLICY_VERSION)

_creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
_session = AuthorizedSession(_creds)
_APPROVALS: dict[str, dict[str, Any]] = {}
if not firebase_admin._apps:
    firebase_admin.initialize_app(options={"projectId": os.environ.get("FIREBASE_PROJECT", "")})


# Cloud Run reserves run.app paths ending in "z", so /healthz never arrives.
@app.get("/health")
def health():
    return {"status": "ok", "policy_version": POLICY_VERSION}


def caller_email(authorization: str | None) -> str:
    """
    Cloud Run's edge proves the caller may invoke this service.
    It does not tell us WHICH agent is calling -- so we decode the token here.
    """
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="missing bearer token")
    raw = authorization.split(None, 1)[1].strip()

    try:
        claims = id_token.verify_oauth2_token(raw, g_requests.Request(), audience=None)
    except Exception as exc:
        log.warning("token verification failed: %s", exc)
        raise HTTPException(status_code=401, detail="invalid token")

    if not EXPECTED_AUDIENCES:
        log.error("EXPECTED_AUDIENCE is not configured")
        raise HTTPException(status_code=500, detail="audience allowlist not configured")

    aud = str(claims.get("aud", "")).rstrip("/")
    if aud not in EXPECTED_AUDIENCES:
        log.warning("audience mismatch: got %s", aud)
        raise HTTPException(status_code=401, detail="audience mismatch")

    email = claims.get("email")
    if not email or not claims.get("email_verified", False):
        raise HTTPException(status_code=401, detail="token carries no verified email")
    return email


def approver_email(firebase_token: str | None) -> str:
    """The human behind an approval, proven by their own Firebase sign-in."""
    if not firebase_token:
        raise HTTPException(status_code=401, detail="missing approver sign-in")
    try:
        claims = fb_auth.verify_id_token(firebase_token)
    except Exception as exc:
        log.warning("firebase token rejected: %s", exc)
        raise HTTPException(status_code=401, detail="invalid approver sign-in")
    email = str(claims.get("email", "")).lower()
    if not email or not claims.get("email_verified", False):
        raise HTTPException(status_code=401, detail="approver email not verified")
    if email not in APPROVERS:
        raise HTTPException(status_code=403, detail="not an approver")
    return email


def mint_token() -> tuple[str, str]:
    url = (f"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"
           f"{TARGET_EXECUTOR}:generateAccessToken")
    resp = _session.post(url, json={
        "scope": ["https://www.googleapis.com/auth/cloud-platform"],
        "lifetime": f"{TOKEN_LIFETIME_SECONDS}s",
    }, timeout=10)
    resp.raise_for_status()
    body = resp.json()
    return body["accessToken"], body["expireTime"]


def log_line(**fields: Any) -> None:
    """One JSON line on stdout = one structured entry in Cloud Logging."""
    print(json.dumps(fields, default=str), flush=True)


async def _body(request: Request) -> dict[str, Any]:
    try:
        req = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="unparseable body")
    if not isinstance(req, dict):
        raise HTTPException(status_code=400, detail="body must be an object")
    return req


def _base_body(req: dict[str, Any], result) -> dict[str, Any]:
    return {
        "request_id": req.get("request_id", ""),
        "decision": result.decision.wire,
        "risk_score": result.risk_score,
        "explanation": STATIC_EXPLANATIONS.get(result.rule_id, "Policy decision applied."),
        "expires_at": None,
        "rule_id": result.rule_id,
        "fired_rules": list(result.fired_rules),
        "policy_version": result.policy_version,
        "signals": {
            "effective_classification": result.effective_classification,
            "effective_destination": result.effective_destination,
        },
    }


async def _add_explanation(body: dict[str, Any], req: dict[str, Any]) -> None:
    # Gemini runs only now, after the decision is final.
    body["explanation_source"] = "static"
    ai_text = await explain(
        decision=body["decision"], rule_id=body["rule_id"],
        static_reason=body["explanation"], req=req, signals=body["signals"],
    )
    if ai_text:
        body["explanation"] = ai_text
        body["explanation_source"] = "gemini"


def run_iam(req: dict[str, Any]) -> dict[str, Any]:
    """Mint a 5-minute token for target-executor and perform the one approved change."""
    token, _ = mint_token()
    return iam_actions.execute(req["action"], req, token, TARGET_PROJECT)


# --------------------------------------------------------------------------
# Stage 1 endpoint (fraud-investigator agent): unchanged behaviour.
# --------------------------------------------------------------------------
@app.post("/v1/decide")
async def decide(request: Request, authorization: str | None = Header(default=None)):
    started = time.monotonic()
    email = caller_email(authorization)
    req = await _body(request)

    result = evaluate(req, email)
    request_id = req.get("request_id", "")
    body = _base_body(req, result)

    if result.decision is Decision.REQUIRE_APPROVAL:
        approval_id = f"ap-{request_id}"
        _APPROVALS[approval_id] = {"state": "PENDING", "request_id": request_id}
        body["approval_id"] = approval_id

    if result.executes and req.get("action") not in IAM_ACTIONS:
        try:
            token, expires_at = mint_token()
            body["access_token"] = token
            body["expires_at"] = expires_at
        except Exception as exc:
            log.error("token minting failed: %s", exc)
            body.update({
                "decision": "DENY", "risk_score": 100,
                "rule_id": "PE-502-TOKEN-MINT-FAILED",
                "explanation": "Authorised, but a scoped credential could not be issued. Denied.",
            })
            body.pop("access_token", None)
    elif req.get("action") in IAM_ACTIONS:
        body.update({"decision": "DENY", "risk_score": 100, "rule_id": "PE-004-WRONG-ENDPOINT",
                     "explanation": "IAM actions must go through /v1/access."})

    await _add_explanation(body, req)
    log_line(
        severity="WARNING" if body["decision"] == "DENY" else "INFO",
        message=f"{body['decision']} {req.get('action')} {body['rule_id']}",
        event="policy_decision", trace_id=req.get("trace_id"), request_id=request_id,
        agent_id=req.get("agent_id"), user_id=req.get("user_id"), caller=email,
        action=req.get("action"), resource_id=req.get("resource_id"),
        decision=body["decision"], rule_id=body["rule_id"], fired_rules=body["fired_rules"],
        risk_score=body["risk_score"], token_issued="access_token" in body,
        explanation_source=body["explanation_source"], policy_version=POLICY_VERSION,
        latency_ms=round((time.monotonic() - started) * 1000, 1),
    )
    return JSONResponse(body)


# --------------------------------------------------------------------------
# Access desk: decide AND (only if allowed) execute. The agent never gets a token.
# --------------------------------------------------------------------------
@app.post("/v1/access")
async def access(request: Request, authorization: str | None = Header(default=None)):
    started = time.monotonic()
    email = caller_email(authorization)
    req = await _body(request)
    if req.get("action") not in IAM_ACTIONS:
        raise HTTPException(status_code=400, detail="only iam.* actions on this endpoint")

    result = evaluate(req, email)
    body = _base_body(req, result)
    body["executed"] = False

    if result.decision is Decision.REQUIRE_APPROVAL:
        body["approval_id"] = approvals.create(
            req, email, result.rule_id, result.risk_score, body["explanation"])

    if result.executes:
        try:
            body["result"] = run_iam(req)
            body["executed"] = True
        except Exception as exc:
            log.error("execution failed: %s", exc)
            body["error"] = "The change was authorised but could not be applied."

    await _add_explanation(body, req)
    latency = round((time.monotonic() - started) * 1000, 1)
    entry = dict(
        severity="WARNING" if body["decision"] == "DENY" else "INFO",
        message=f"{body['decision']} {req.get('action')} {body['rule_id']}",
        event="policy_decision", trace_id=req.get("trace_id"),
        request_id=req.get("request_id"), agent_id=req.get("agent_id"),
        user_id=req.get("user_id"), caller=email, action=req.get("action"),
        resource_id=req.get("resource_id"), parameters=req.get("parameters"),
        source_context=req.get("source_context", "")[:500],
        decision=body["decision"], rule_id=body["rule_id"], fired_rules=body["fired_rules"],
        risk_score=body["risk_score"], executed=body["executed"],
        approval_id=body.get("approval_id"), explanation_source=body["explanation_source"],
        policy_version=POLICY_VERSION, latency_ms=latency,
        voice_started_ms=req.get("voice_started_ms"),
    )
    log_line(**entry)
    approvals.record_decision(entry)
    return JSONResponse(body)


# --------------------------------------------------------------------------
# Human approval, relayed by the voice app, proven by the approver's own sign-in.
# --------------------------------------------------------------------------
def _relay_only(authorization: str | None) -> None:
    if caller_email(authorization).lower() not in APPROVAL_RELAYS:
        raise HTTPException(status_code=403, detail="caller may not relay approvals")


@app.get("/v1/approvals")
def list_approvals(authorization: str | None = Header(default=None),
                   x_firebase_token: str | None = Header(default=None)):
    _relay_only(authorization)
    approver_email(x_firebase_token)
    return {"approvals": approvals.list_recent()}


@app.post("/v1/approvals/{approval_id}/decision")
async def decide_approval(approval_id: str, request: Request,
                          authorization: str | None = Header(default=None),
                          x_firebase_token: str | None = Header(default=None)):
    _relay_only(authorization)
    approver = approver_email(x_firebase_token)
    payload = await _body(request)
    approve = payload.get("approve") is True

    try:
        record = approvals.claim(approval_id, approver, approve)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    req = record["request"]
    out: dict[str, Any] = {"approval_id": approval_id, "state": record["state"]}

    if approve:
        # Re-run policy on the stored request: approval can lift REQUIRE_APPROVAL, never a DENY.
        recheck = evaluate(req, record["caller"])
        if recheck.decision is Decision.DENY:
            approvals.finish(approval_id, "DENIED_BY_POLICY", {"rule_id": recheck.rule_id})
            out.update(state="DENIED_BY_POLICY", rule_id=recheck.rule_id)
        else:
            try:
                result = run_iam(req)
                approvals.finish(approval_id, "EXECUTED", result)
                out.update(state="EXECUTED", result=result)
            except Exception as exc:
                log.error("approved execution failed: %s", exc)
                approvals.finish(approval_id, "FAILED", {"error": "could not apply change"})
                out.update(state="FAILED")

    log_line(severity="INFO", message=f"APPROVAL {out['state']} {approval_id}",
             event="approval_decision", approval_id=approval_id, approver=approver,
             requested_by=record.get("requested_by"), state=out["state"],
             action=req.get("action"), parameters=req.get("parameters"),
             request_id=req.get("request_id"), policy_version=POLICY_VERSION)
    return out


@app.get("/v1/approvals/{approval_id}")
def get_approval(approval_id: str, authorization: str | None = Header(default=None)):
    caller_email(authorization)
    record = _APPROVALS.get(approval_id)
    if not record:
        raise HTTPException(status_code=404, detail="unknown approval_id")
    return record
