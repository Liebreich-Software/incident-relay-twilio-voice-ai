"""IncidentRelay FastAPI Server — Twilio ConversationRelay + Bidirectional Media Streams."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

from fastapi import FastAPI, HTTPException, Query, Request, Response, WebSocket
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.config import Settings
from app.conversation_relay import ConversationRelayHandler
from app.media_streams import MediaStreamHandler
from app.session_store import SessionStore
from app.twilio_security import (
    resolve_public_url,
    resolve_ws_url,
    validate_twilio_signature,
)
from app.twiml import (
    build_conversation_relay_twiml,
    build_handoff_twiml,
    build_media_stream_twiml,
    parse_handoff_data,
)


STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


def create_app(settings: Settings | None = None) -> FastAPI:
    """Application factory for clean testing and production deployment."""
    cfg = settings or Settings.from_env()
    store = SessionStore()
    started_monotonic = time.monotonic()

    app = FastAPI(
        title="IncidentRelay — Twilio Voice AI Crisis Triage",
        version=cfg.app_version,
        description=(
            "Real-time Twilio ConversationRelay & Bidirectional Media Streams Voice AI Agent "
            "for 24/7 IT-Incident & DORA/NIS2 Crisis Triage."
        ),
    )
    app.state.settings = cfg
    app.state.store = store

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    async def _verify_http_twilio_signature(
        request: Request, form_pairs: list[tuple[str, str]]
    ) -> None:
        if not cfg.twilio_validate_signature:
            return
        signature = request.headers.get("X-Twilio-Signature")
        public_url = resolve_public_url(
            str(request.url), request.headers, cfg.public_base_url
        )
        if not validate_twilio_signature(
            cfg.twilio_auth_token, public_url, signature, form_pairs
        ):
            raise HTTPException(
                status_code=403,
                detail="Invalid or missing X-Twilio-Signature header",
            )

    def _verify_ws_twilio_signature(websocket: WebSocket) -> bool:
        if not cfg.twilio_validate_signature:
            return True
        signature = websocket.headers.get("X-Twilio-Signature")
        ws_url = resolve_ws_url(
            str(websocket.url), websocket.headers, cfg.public_base_url
        )
        # Query parameters are already included inside ws_url; no form body on WS GET upgrade.
        return validate_twilio_signature(cfg.twilio_auth_token, ws_url, signature, None)

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        index_file = STATIC_DIR / "index.html"
        if not index_file.exists():
            raise HTTPException(status_code=404, detail="Ops Console static assets not found")
        return FileResponse(index_file)

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon() -> Response:
        return Response(status_code=204)

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "app": cfg.app_name,
            "version": cfg.app_version,
            "uptime_seconds": round(time.monotonic() - started_monotonic, 2),
            "llm_backend": cfg.resolved_llm_backend(),
            "signature_validation_enforced": cfg.twilio_validate_signature,
            "protocols": ["twilio-conversation-relay", "twilio-bidirectional-media-streams"],
            "metrics": store.aggregate_metrics(),
        }

    @app.post("/twiml/voice")
    async def twiml_voice(
        request: Request,
        mode: str = Query(default="conversation-relay", pattern="^(conversation-relay|media-stream)$"),
    ) -> Response:
        """Primary Twilio Voice Webhook returning `<ConversationRelay>` or `<Stream>` TwiML."""
        raw_body = (await request.body()).decode("utf-8", errors="ignore")
        form_pairs = parse_qsl(raw_body, keep_blank_values=True)
        await _verify_http_twilio_signature(request, form_pairs)

        form_map = dict(form_pairs)
        public_voice_url = resolve_public_url(
            str(request.url), request.headers, cfg.public_base_url
        )
        base_http = public_voice_url.split("/twiml/voice")[0]
        action_url = f"{base_http}/twiml/handoff"

        ws_base = resolve_ws_url(base_http, request.headers, cfg.public_base_url)
        custom_params: dict[str, str] = {}
        if form_map.get("From"):
            custom_params["caller"] = form_map["From"]
        if form_map.get("CallSid"):
            custom_params["callSid"] = form_map["CallSid"]

        if mode == "media-stream":
            xml_text = build_media_stream_twiml(
                ws_url=f"{ws_base}/ws/media-stream",
                action_url=action_url,
                custom_parameters=custom_params,
            )
        else:
            xml_text = build_conversation_relay_twiml(
                ws_url=f"{ws_base}/ws/conversation-relay",
                action_url=action_url,
                settings=cfg,
                custom_parameters=custom_params,
            )

        return Response(content=xml_text, media_type="application/xml")

    @app.post("/twiml/handoff")
    async def twiml_handoff(request: Request) -> Response:
        """Twilio `<Connect action>` callback executed after ConversationRelay sends `end`."""
        raw_body = (await request.body()).decode("utf-8", errors="ignore")
        form_pairs = parse_qsl(raw_body, keep_blank_values=True)
        await _verify_http_twilio_signature(request, form_pairs)

        form_map = dict(form_pairs)
        handoff_data = parse_handoff_data(form_map.get("HandoffData"))
        xml_text = build_handoff_twiml(
            handoff_data=handoff_data,
            escalation_number=cfg.twilio_escalation_number,
        )
        return Response(content=xml_text, media_type="application/xml")

    @app.get("/api/twiml/preview")
    async def twiml_preview(
        request: Request,
        mode: str = Query(default="conversation-relay", pattern="^(conversation-relay|media-stream)$"),
    ) -> JSONResponse:
        """Preview exact TwiML XML generated for the current host (for Judges & Ops Inspector)."""
        public_url = resolve_public_url(str(request.url), request.headers, cfg.public_base_url)
        base_http = public_url.split("/api/twiml/preview")[0]
        ws_base = resolve_ws_url(base_http, request.headers, cfg.public_base_url)
        action_url = f"{base_http}/twiml/handoff"

        if mode == "media-stream":
            xml_text = build_media_stream_twiml(
                ws_url=f"{ws_base}/ws/media-stream",
                action_url=action_url,
            )
        else:
            xml_text = build_conversation_relay_twiml(
                ws_url=f"{ws_base}/ws/conversation-relay",
                action_url=action_url,
                settings=cfg,
            )
        return JSONResponse(
            {
                "mode": mode,
                "webhook_url": f"{base_http}/twiml/voice",
                "ws_url": f"{ws_base}/ws/{'media-stream' if mode == 'media-stream' else 'conversation-relay'}",
                "action_url": action_url,
                "signature_validation_enforced": cfg.twilio_validate_signature,
                "twiml": xml_text,
            }
        )

    @app.websocket("/ws/conversation-relay")
    async def ws_conversation_relay(websocket: WebSocket) -> None:
        """Real Twilio ConversationRelay WebSocket endpoint."""
        if not _verify_ws_twilio_signature(websocket):
            await websocket.close(code=4003, reason="Invalid X-Twilio-Signature")
            return
        await websocket.accept()
        handler = ConversationRelayHandler(websocket=websocket, settings=cfg, store=store)
        await handler.run()

    @app.websocket("/ws/media-stream")
    async def ws_media_stream(websocket: WebSocket) -> None:
        """Real Twilio Bidirectional Media Streams WebSocket endpoint."""
        if not _verify_ws_twilio_signature(websocket):
            await websocket.close(code=4003, reason="Invalid X-Twilio-Signature")
            return
        await websocket.accept()
        handler = MediaStreamHandler(websocket=websocket, store=store)
        await handler.run()

    @app.websocket("/ws/ops")
    async def ws_ops_console(websocket: WebSocket) -> None:
        """Live WebSocket feed powering the IncidentRelay Web Ops Console."""
        await store.subscribe_ops(websocket)
        try:
            while True:
                # Keepalive / optional ping handling
                msg = await websocket.receive_text()
                if msg.strip().lower() == "ping":
                    await websocket.send_text('{"event":"pong"}')
        except Exception:
            pass
        finally:
            store.unsubscribe_ops(websocket)

    @app.get("/api/calls")
    async def list_calls() -> dict[str, Any]:
        return {
            "metrics": store.aggregate_metrics(),
            "calls": store.list_summaries(),
        }

    @app.get("/api/calls/{call_sid}")
    async def get_call(call_sid: str) -> dict[str, Any]:
        session = store.get(call_sid)
        if session is None:
            raise HTTPException(status_code=404, detail=f"Call {call_sid} not found")
        return session.to_detail()

    @app.get("/api/calls/{call_sid}/export")
    async def export_call(call_sid: str) -> JSONResponse:
        session = store.get(call_sid)
        if session is None:
            raise HTTPException(status_code=404, detail=f"Call {call_sid} not found")
        return JSONResponse(content=session.to_audit_export())

    return app


app = create_app()
