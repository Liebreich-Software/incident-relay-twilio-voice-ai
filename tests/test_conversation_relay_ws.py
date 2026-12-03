"""WebSocket integration tests for Twilio ConversationRelay protocol, Barge-In, DTMF, and Ops Console."""

from __future__ import annotations

import json
import time

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.config import Settings
from app.main import create_app
from app.twilio_security import compute_twilio_signature


def _collect_until_last(ws) -> list[dict]:
    frames: list[dict] = []
    while True:
        raw = ws.receive_text()
        frame = json.loads(raw)
        frames.append(frame)
        if frame.get("type") == "text" and frame.get("last") is True:
            break
        if frame.get("type") == "end":
            break
    return frames


def test_conversation_relay_full_triage_flow_and_audit_export() -> None:
    app = create_app(Settings(twilio_validate_signature=False, token_stream_delay_ms=1))
    client = TestClient(app)

    with client.websocket_connect("/ws/conversation-relay") as ws:
        ws.send_text(
            json.dumps(
                {
                    "type": "setup",
                    "sessionId": "VX_TEST_01",
                    "accountSid": "AC_TEST_01",
                    "callSid": "CA_CR_FLOW_01",
                    "from": "+4930555111",
                    "to": "+18005550101",
                    "customParameters": {"env": "test"},
                }
            )
        )
        ws.send_text(
            json.dumps(
                {
                    "type": "prompt",
                    "voicePrompt": "Urgent ransomware on payments.core.internal affecting 15,000 customers.",
                    "lang": "en-US",
                    "last": True,
                }
            )
        )
        frames = _collect_until_last(ws)

    assert len(frames) >= 2
    assert all(f["type"] == "text" for f in frames)
    assert frames[-1]["last"] is True
    full_reply = "".join(f["token"] for f in frames)
    assert "P1-CRITICAL" in full_reply
    assert "DORA" in full_reply
    assert "INC-" in full_reply

    detail_resp = client.get("/api/calls/CA_CR_FLOW_01")
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert detail["status"] == "ended"
    assert detail["incident"]["severity"] == "P1-CRITICAL"
    assert detail["incident"]["dora_major_incident"] is True
    assert detail["incident"]["ticket_id"].startswith("INC-")
    assert detail["mean_ttfb_ms"] is not None
    assert len(detail["tool_calls"]) >= 3

    export_resp = client.get("/api/calls/CA_CR_FLOW_01/export")
    assert export_resp.status_code == 200
    export_data = export_resp.json()
    assert export_data["schema_version"] == "incidentrelay.audit.v1"
    assert export_data["verification"]["sha256_digest"] == detail["sha256_digest"]


def test_partial_prompt_buffering_until_last_true() -> None:
    app = create_app(Settings(twilio_validate_signature=False, token_stream_delay_ms=1))
    client = TestClient(app)

    with client.websocket_connect("/ws/conversation-relay") as ws:
        ws.send_text(json.dumps({"type": "setup", "callSid": "CA_PARTIAL_1", "sessionId": "VX_P1"}))
        ws.send_text(
            json.dumps({"type": "prompt", "voicePrompt": "Our auth-sso.prod", "last": False})
        )
        ws.send_text(
            json.dumps({"type": "prompt", "voicePrompt": "is down with 503 errors.", "last": True})
        )
        frames = _collect_until_last(ws)

    full_reply = "".join(f["token"] for f in frames)
    assert "auth-sso.prod" in full_reply
    detail = client.get("/api/calls/CA_PARTIAL_1").json()
    assert detail["transcript"][0]["text"] == "Our auth-sso.prod is down with 503 errors."


def test_real_barge_in_cancels_active_token_stream_and_trims_history() -> None:
    """Verify genuine mid-stream asyncio task cancellation + utteranceUntilInterrupt trimming."""
    app = create_app(Settings(twilio_validate_signature=False, token_stream_delay_ms=45))
    client = TestClient(app)

    with client.websocket_connect("/ws/conversation-relay") as ws:
        ws.send_text(json.dumps({"type": "setup", "callSid": "CA_BARGE_1", "sessionId": "VX_B1"}))
        ws.send_text(
            json.dumps(
                {
                    "type": "prompt",
                    "voicePrompt": "Ransomware hit payments.core.internal affecting 20,000 customers.",
                    "last": True,
                }
            )
        )
        # Receive only the first 2 streamed chunks, then fire a real Twilio `interrupt` mid-stream!
        first_chunk = json.loads(ws.receive_text())
        second_chunk = json.loads(ws.receive_text())
        assert first_chunk["type"] == "text" and first_chunk["last"] is False
        assert second_chunk["type"] == "text" and second_chunk["last"] is False

        heard_prefix = (first_chunk["token"] + second_chunk["token"]).strip()
        ws.send_text(
            json.dumps(
                {
                    "type": "interrupt",
                    "utteranceUntilInterrupt": heard_prefix,
                    "durationUntilInterruptMs": 310,
                }
            )
        )
        # Immediately follow up with a new prompt — if previous stream was cancelled cleanly,
        # the next complete response belongs strictly to this new turn.
        ws.send_text(
            json.dumps(
                {
                    "type": "prompt",
                    "voicePrompt": "Repeat ticket number please.",
                    "last": True,
                }
            )
        )
        follow_frames = _collect_until_last(ws)

    follow_text = "".join(f["token"] for f in follow_frames)
    assert "Repeating confirmed ticket" in follow_text

    detail = client.get("/api/calls/CA_BARGE_1").json()
    assert len(detail["interrupt_events"]) == 1
    assert detail["interrupt_events"][0]["duration_until_interrupt_ms"] == 310
    assert detail["interrupt_events"][0]["cancel_latency_ms"] < 250.0
    # First assistant turn must be marked interrupted and trimmed to heard_prefix
    assistant_turns = [t for t in detail["transcript"] if t["role"] == "assistant"]
    assert assistant_turns[0]["interrupted"] is True
    assert assistant_turns[0]["text"] == heard_prefix


def test_dtmf_1_breach_and_0_readback() -> None:
    app = create_app(Settings(twilio_validate_signature=False, token_stream_delay_ms=1))
    client = TestClient(app)

    with client.websocket_connect("/ws/conversation-relay") as ws:
        ws.send_text(json.dumps({"type": "setup", "callSid": "CA_DTMF_1", "sessionId": "VX_D1"}))
        ws.send_text(json.dumps({"type": "dtmf", "digit": "1"}))
        frames1 = _collect_until_last(ws)
        assert "P1-CRITICAL" in "".join(f["token"] for f in frames1)

        ws.send_text(json.dumps({"type": "dtmf", "digit": "0"}))
        frames0 = _collect_until_last(ws)
        assert "Repeating confirmed ticket" in "".join(f["token"] for f in frames0)

    detail = client.get("/api/calls/CA_DTMF_1").json()
    assert detail["incident"]["dtmf_confirmed_code"] == "1"
    assert [e["digit"] for e in detail["dtmf_events"]] == ["1", "0"]


def test_dtmf_2_and_3_routing() -> None:
    app = create_app(Settings(twilio_validate_signature=False, token_stream_delay_ms=1))
    client = TestClient(app)

    with client.websocket_connect("/ws/conversation-relay") as ws:
        ws.send_text(json.dumps({"type": "setup", "callSid": "CA_DTMF_2", "sessionId": "VX_D2"}))
        ws.send_text(json.dumps({"type": "dtmf", "digit": "3"}))
        _collect_until_last(ws)
        ws.send_text(json.dumps({"type": "dtmf", "digit": "2"}))
        _collect_until_last(ws)

    detail = client.get("/api/calls/CA_DTMF_2").json()
    assert detail["incident"]["severity"] == "P2-HIGH"


def test_dtmf_9_triggers_end_frame_with_handoff_data() -> None:
    app = create_app(Settings(twilio_validate_signature=False, token_stream_delay_ms=1))
    client = TestClient(app)

    with client.websocket_connect("/ws/conversation-relay") as ws:
        ws.send_text(json.dumps({"type": "setup", "callSid": "CA_DTMF_9", "sessionId": "VX_D9"}))
        ws.send_text(json.dumps({"type": "dtmf", "digit": "9"}))
        first = json.loads(ws.receive_text())
        second = json.loads(ws.receive_text())

    assert first["type"] == "text" and first["last"] is True
    assert second["type"] == "end"
    handoff = json.loads(second["handoffData"])
    assert handoff["reason"] == "human-commander-handoff"
    assert handoff["ticket_id"].startswith("INC-")
    assert len(handoff["sha256_digest_prefix"]) == 16

    detail = client.get("/api/calls/CA_DTMF_9").json()
    assert detail["status"] == "handed_off"
    assert detail["incident"]["human_handoff_requested"] is True


def test_voice_phrase_human_escalation_emits_end_frame() -> None:
    app = create_app(Settings(twilio_validate_signature=False, token_stream_delay_ms=1))
    client = TestClient(app)

    with client.websocket_connect("/ws/conversation-relay") as ws:
        ws.send_text(json.dumps({"type": "setup", "callSid": "CA_VOICE_HO", "sessionId": "VX_VH"}))
        ws.send_text(
            json.dumps(
                {
                    "type": "prompt",
                    "voicePrompt": "Please transfer me to a human right away.",
                    "last": True,
                }
            )
        )
        msg1 = json.loads(ws.receive_text())
        msg2 = json.loads(ws.receive_text())

    assert msg1["type"] == "text"
    assert msg2["type"] == "end"
    assert json.loads(msg2["handoffData"])["reason"] == "human-commander-handoff"


def test_twilio_error_frame_does_not_crash_session() -> None:
    app = create_app(Settings(twilio_validate_signature=False, token_stream_delay_ms=1))
    client = TestClient(app)

    with client.websocket_connect("/ws/conversation-relay") as ws:
        ws.send_text(json.dumps({"type": "setup", "callSid": "CA_ERR_1", "sessionId": "VX_E1"}))
        ws.send_text(json.dumps({"type": "error", "description": "Transient TTS timeout"}))
        ws.send_text(json.dumps({"type": "prompt", "voicePrompt": "api-gateway.eu is slow", "last": True}))
        frames = _collect_until_last(ws)

    assert len(frames) >= 1
    assert client.get("/api/calls/CA_ERR_1").status_code == 200


def test_invalid_json_frame_is_ignored_gracefully() -> None:
    app = create_app(Settings(twilio_validate_signature=False, token_stream_delay_ms=1))
    client = TestClient(app)

    with client.websocket_connect("/ws/conversation-relay") as ws:
        ws.send_text("not-json-at-all")
        ws.send_text(json.dumps({"type": "setup", "callSid": "CA_BADJSON", "sessionId": "VX_BJ"}))
        ws.send_text(json.dumps({"type": "dtmf", "digit": "1"}))
        frames = _collect_until_last(ws)

    assert any(f.get("last") is True for f in frames)


def test_ws_conversation_relay_enforces_signature_when_enabled() -> None:
    token = "ws_cr_secret"
    app = create_app(
        Settings(
            twilio_auth_token=token,
            twilio_validate_signature=True,
            public_base_url="https://relay.example.com",
            token_stream_delay_ms=1,
        )
    )
    client = TestClient(app)

    # Unsigned handshake rejected with 4003
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/ws/conversation-relay") as ws:
            ws.receive_text()
    assert exc_info.value.code == 4003

    # Properly signed wss:// handshake accepted
    sig = compute_twilio_signature(token, "wss://relay.example.com/ws/conversation-relay", None)
    with client.websocket_connect(
        "/ws/conversation-relay", headers={"X-Twilio-Signature": sig}
    ) as ws:
        ws.send_text(json.dumps({"type": "setup", "callSid": "CA_SIGNED_WS", "sessionId": "VX_SW"}))
        ws.send_text(json.dumps({"type": "dtmf", "digit": "2"}))
        frames = _collect_until_last(ws)
    assert any(f.get("last") is True for f in frames)


def test_ops_console_ws_receives_live_broadcasts() -> None:
    app = create_app(Settings(twilio_validate_signature=False, token_stream_delay_ms=1))
    client = TestClient(app)

    with client.websocket_connect("/ws/ops") as ops_ws:
        snapshot = json.loads(ops_ws.receive_text())
        assert snapshot["event"] == "snapshot"

        with client.websocket_connect("/ws/conversation-relay") as cr_ws:
            cr_ws.send_text(
                json.dumps({"type": "setup", "callSid": "CA_OPS_1", "sessionId": "VX_OPS_1"})
            )
            setup_evt = json.loads(ops_ws.receive_text())
            assert setup_evt["event"] == "call_setup"
            assert setup_evt["call"]["call_sid"] == "CA_OPS_1"

            cr_ws.send_text(
                json.dumps({"type": "prompt", "voicePrompt": "db-primary.fra is down", "last": True})
            )
            _collect_until_last(cr_ws)

            events_seen = []
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and "turn_complete" not in events_seen:
                evt = json.loads(ops_ws.receive_text())
                events_seen.append(evt["event"])
            assert "caller_prompt" in events_seen
            assert "turn_complete" in events_seen


def test_calls_list_and_404_on_unknown_call() -> None:
    app = create_app(Settings(twilio_validate_signature=False))
    client = TestClient(app)

    assert client.get("/api/calls").status_code == 200
    assert client.get("/api/calls/CA_NONEXISTENT").status_code == 404
    assert client.get("/api/calls/CA_NONEXISTENT/export").status_code == 404
