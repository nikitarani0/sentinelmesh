"""
SentinelMesh Voice — Cloud Run web app.

  /            React app: sign in, talk, see decisions, approve on phone
  /ws          voice: browser PCM 16 kHz in -> ADK Gemini Live -> PCM 24 kHz out
  /api/...     approvals, relayed to the control plane with this service's identity
               AND the approver's own Firebase sign-in (the control plane checks both)
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from typing import Any

import firebase_admin
import requests
from fastapi import FastAPI, Header, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, Response
from firebase_admin import auth as fb_auth
from google.adk.agents import LiveRequestQueue
from google.adk.agents.run_config import RunConfig, StreamingMode
from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.genai import types

from access_desk import tools
from access_desk.agent import make_agent

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("sentinelmesh.voice")

APP_NAME = "sentinelmesh-voice"
HERE = os.path.dirname(os.path.abspath(__file__))
REQUESTERS = frozenset(e.strip().lower() for e in os.environ.get("SM_REQUESTERS", "").split(",") if e.strip())
FIREBASE_CONFIG = {
    "apiKey": os.environ.get("FIREBASE_API_KEY", ""),
    "authDomain": os.environ.get("FIREBASE_AUTH_DOMAIN", ""),
    "projectId": os.environ.get("FIREBASE_PROJECT", ""),
    "appId": os.environ.get("FIREBASE_APP_ID", ""),
}

if not firebase_admin._apps:
    firebase_admin.initialize_app(options={"projectId": FIREBASE_CONFIG["projectId"]})

session_service = InMemorySessionService()
runner = Runner(app_name=APP_NAME, agent=make_agent(live=True), session_service=session_service)
app = FastAPI(title="SentinelMesh Voice")


def verify_user(token: str | None) -> str:
    if not token:
        raise HTTPException(status_code=401, detail="sign in first")
    try:
        claims = fb_auth.verify_id_token(token)
    except Exception:
        raise HTTPException(status_code=401, detail="invalid sign-in")
    email = str(claims.get("email", "")).lower()
    if not email or not claims.get("email_verified", False):
        raise HTTPException(status_code=401, detail="email not verified")
    return email


def _bearer(authorization: str | None) -> str | None:
    if authorization and authorization.lower().startswith("bearer "):
        return authorization.split(None, 1)[1].strip()
    return None


# ---------------------------------------------------------------- pages
@app.get("/")
def index():
    return FileResponse(os.path.join(HERE, "static", "index.html"))


@app.get("/config.js")
def config_js():
    return Response(f"window.SM_CONFIG = {json.dumps({'firebase': FIREBASE_CONFIG})};",
                    media_type="application/javascript")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/api/me")
def me(authorization: str | None = Header(default=None)):
    email = verify_user(_bearer(authorization))
    return {"email": email, "can_request": email in REQUESTERS or "*" in REQUESTERS}


# ---------------------------------------------------------------- approvals relay
def _cp(method: str, path: str, firebase_token: str, body: dict | None = None) -> requests.Response:
    return requests.request(
        method, f"{tools.CONTROL_PLANE_URL}{path}", json=body, timeout=30,
        headers={"Authorization": f"Bearer {tools._id_token()}", "X-Firebase-Token": firebase_token})


@app.get("/api/approvals")
async def list_approvals(authorization: str | None = Header(default=None)):
    token = _bearer(authorization)
    verify_user(token)
    r = await asyncio.to_thread(_cp, "GET", "/v1/approvals", token)
    return JSONResponse(r.json(), status_code=r.status_code)


@app.post("/api/approvals/{approval_id}")
async def decide_approval(approval_id: str, request: Request,
                          authorization: str | None = Header(default=None)):
    token = _bearer(authorization)
    verify_user(token)
    body = await request.json()
    r = await asyncio.to_thread(_cp, "POST", f"/v1/approvals/{approval_id}/decision", token,
                                {"approve": body.get("approve") is True})
    return JSONResponse(r.json(), status_code=r.status_code)


# ---------------------------------------------------------------- voice
def _finalize(t: dict[str, Any]) -> None:
    if t["current"].strip():
        t["done"].append(t["current"].strip())
        t["done"] = t["done"][-6:]
    t["current"] = ""


@app.websocket("/ws")
async def voice(ws: WebSocket):
    await ws.accept()
    try:
        first = json.loads(await asyncio.wait_for(ws.receive_text(), timeout=15))
        email = verify_user(first.get("token"))
    except Exception:
        await ws.close(code=4401)
        return
    if email not in REQUESTERS and "*" not in REQUESTERS:
        await ws.send_text(json.dumps({"type": "error", "text": "You are not allowed to make requests."}))
        await ws.close(code=4403)
        return

    session = await session_service.create_session(app_name=APP_NAME, user_id=email)
    t = {"done": [], "current": "", "last_at": None}
    tools.TRANSCRIPTS[session.id] = t
    queue = LiveRequestQueue()
    run_config = RunConfig(
        streaming_mode=StreamingMode.BIDI,
        response_modalities=["AUDIO"],
        input_audio_transcription=types.AudioTranscriptionConfig(),
        output_audio_transcription=types.AudioTranscriptionConfig(),
    )
    await ws.send_text(json.dumps({"type": "ready", "email": email}))

    async def upstream():
        while True:
            msg = await ws.receive()
            if msg.get("type") == "websocket.disconnect":
                return
            if msg.get("bytes"):
                queue.send_realtime(types.Blob(data=msg["bytes"], mime_type="audio/pcm;rate=16000"))
            elif msg.get("text"):
                data = json.loads(msg["text"])
                if data.get("type") == "text" and data.get("text", "").strip():
                    typed = data["text"].strip()[:1000]
                    _finalize(t)
                    t["done"].append(typed)
                    t["last_at"] = time.time()
                    queue.send_content(types.Content(role="user", parts=[types.Part(text=typed)]))

    async def downstream():
        agent_text = ""
        async for event in runner.run_live(user_id=email, session_id=session.id,
                                           live_request_queue=queue, run_config=run_config):
            it = event.input_transcription
            if it and it.text:
                if event.partial is False or it.finished:
                    t["current"] = it.text          # final, full utterance
                else:
                    t["current"] += it.text         # streaming chunk
                t["last_at"] = time.time()
                await ws.send_text(json.dumps({"type": "user_text", "text": t["current"]}))
                if it.finished:
                    _finalize(t)
            ot = event.output_transcription
            if ot and ot.text:
                _finalize(t)                        # the model is answering: the user's turn is over
                agent_text = ot.text if (event.partial is False or ot.finished) else agent_text + ot.text
                await ws.send_text(json.dumps({"type": "agent_text", "text": agent_text}))
            if event.content and event.content.parts:
                for part in event.content.parts:
                    if part.inline_data and part.inline_data.data and \
                            (part.inline_data.mime_type or "").startswith("audio/pcm"):
                        await ws.send_bytes(part.inline_data.data)
            for fr in event.get_function_responses():
                await ws.send_text(json.dumps({"type": "decision", "tool": fr.name,
                                               "data": fr.response}, default=str))
            if event.interrupted:
                await ws.send_text(json.dumps({"type": "interrupted"}))
            if event.turn_complete:
                _finalize(t)
                agent_text = ""
                await ws.send_text(json.dumps({"type": "turn_complete"}))

    up = asyncio.create_task(upstream())
    down = asyncio.create_task(downstream())
    try:
        done, pending = await asyncio.wait({up, down}, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            if task.exception() and not isinstance(task.exception(), WebSocketDisconnect):
                log.error("voice session error: %r", task.exception())
        for task in pending:
            task.cancel()
    finally:
        queue.close()
        tools.TRANSCRIPTS.pop(session.id, None)
        try:
            await ws.close()
        except Exception:
            pass
