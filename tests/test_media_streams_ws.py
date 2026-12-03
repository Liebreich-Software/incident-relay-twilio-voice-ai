"""WebSocket & audio DSP unit tests for Twilio Bidirectional Media Streams (`<Connect><Stream>`)."""

from __future__ import annotations

import base64
import json

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.config import Settings
from app.main import create_app
from app.media_streams import SILENCE_MULAW_FRAME_B64, compute_mulaw_rms


def test_mulaw_rms_energy_distinguishes_silence_and_speech() -> None:
    silence_rms = compute_mulaw_rms(SILENCE_MULAW_FRAME_B64)
    assert silence_rms < 0.01

    # 0x00 in G.711 mu-law is maximum negative amplitude (-32124)
    loud_b64 = base64.b64encode(bytes([0x00] * 160)).decode("ascii")
    loud_rms = compute_mulaw_rms(loud_b64)
    assert loud_rms > 0.8

    # Invalid base64 handled safely
    assert compute_mulaw_rms("%%%not-base64%%%") == 0.0


def test_media_stream_handshake_emits_outbound_audio_and_mark() -> None:
    app = create_app(Settings(twilio_validate_signature=False))
    client = TestClient(app)

    with client.websocket_connect("/ws/media-stream") as ws:
        ws.send_text(json.dumps({"event": "connected", "protocol": "Call", "version": "1.0.0"}))
        ws.send_text(
            json.dumps(
                {
                    "event": "start",
                    "sequenceNumber": "1",
                    "streamSid": "MZ_STREAM_01",
                    "start": {
                        "streamSid": "MZ_STREAM_01",
                        "accountSid": "AC_MS_01",
                        "callSid": "CA_MS_01",
                        "tracks": ["inbound", "outbound"],
                        "mediaFormat": {"encoding": "audio/x-mulaw", "sampleRate": 8000, "channels": 1},
                    },
                }
            )
        )
        media_msg = json.loads(ws.receive_text())
        mark_msg = json.loads(ws.receive_text())

        assert media_msg["event"] == "media"
        assert media_msg["streamSid"] == "MZ_STREAM_01"
        assert media_msg["media"]["payload"] == SILENCE_MULAW_FRAME_B64
        assert mark_msg == {
            "event": "mark",
            "streamSid": "MZ_STREAM_01",
            "mark": {"name": "greeting_ready"},
        }

        ws.send_text(
            json.dumps({"event": "mark", "streamSid": "MZ_STREAM_01", "mark": {"name": "greeting_ready"}})
        )
        ws.send_text(
            json.dumps({"event": "stop", "streamSid": "MZ_STREAM_01", "stop": {"callSid": "CA_MS_01"}})
        )

    detail = client.get("/api/calls/CA_MS_01").json()
    assert detail["protocol"] == "media-stream"
    assert detail["media_frames_out"] == 1
    assert detail["status"] == "ended"


def test_media_stream_vad_barge_in_sends_clear_event() -> None:
    app = create_app(Settings(twilio_validate_signature=False))
    client = TestClient(app)
    loud_b64 = base64.b64encode(bytes([0x00] * 160)).decode("ascii")

    with client.websocket_connect("/ws/media-stream") as ws:
        ws.send_text(
            json.dumps(
                {
                    "event": "start",
                    "streamSid": "MZ_VAD_1",
                    "start": {"streamSid": "MZ_VAD_1", "callSid": "CA_MS_VAD_1"},
                }
            )
        )
        _ = ws.receive_text()  # outbound media
        _ = ws.receive_text()  # outbound mark

        # Quiet frame does not clear; loud speech frame triggers immediate `clear`!
        ws.send_text(
            json.dumps(
                {"event": "media", "streamSid": "MZ_VAD_1", "media": {"payload": SILENCE_MULAW_FRAME_B64}}
            )
        )
        ws.send_text(
            json.dumps({"event": "media", "streamSid": "MZ_VAD_1", "media": {"payload": loud_b64}})
        )
        clear_msg = json.loads(ws.receive_text())
        assert clear_msg == {"event": "clear", "streamSid": "MZ_VAD_1"}
        ws.send_text(json.dumps({"event": "stop", "streamSid": "MZ_VAD_1"}))

    detail = client.get("/api/calls/CA_MS_VAD_1").json()
    assert detail["media_frames_in"] == 2
    assert len(detail["interrupt_events"]) == 1
    assert detail["interrupt_events"][0]["source"] == "media_stream_vad"


def test_media_stream_dtmf_clears_buffer_and_logs_digit() -> None:
    app = create_app(Settings(twilio_validate_signature=False))
    client = TestClient(app)

    with client.websocket_connect("/ws/media-stream") as ws:
        ws.send_text(
            json.dumps(
                {
                    "event": "start",
                    "streamSid": "MZ_DTMF_1",
                    "start": {"streamSid": "MZ_DTMF_1", "callSid": "CA_MS_DTMF_1"},
                }
            )
        )
        _ = ws.receive_text()
        _ = ws.receive_text()

        ws.send_text(
            json.dumps({"event": "dtmf", "streamSid": "MZ_DTMF_1", "dtmf": {"digit": "9"}})
        )
        clear_msg = json.loads(ws.receive_text())
        assert clear_msg == {"event": "clear", "streamSid": "MZ_DTMF_1"}
        ws.send_text(json.dumps({"event": "stop", "streamSid": "MZ_DTMF_1"}))

    detail = client.get("/api/calls/CA_MS_DTMF_1").json()
    assert detail["dtmf_events"][0]["digit"] == "9"


def test_media_stream_enforces_ws_signature_when_enabled() -> None:
    app = create_app(
        Settings(
            twilio_auth_token="ms_secret",
            twilio_validate_signature=True,
            public_base_url="https://relay.example.com",
        )
    )
    client = TestClient(app)

    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/ws/media-stream") as ws:
            ws.receive_text()
    assert exc_info.value.code == 4003
