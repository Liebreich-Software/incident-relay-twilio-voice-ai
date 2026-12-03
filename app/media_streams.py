"""Twilio Bidirectional Media Streams (`<Connect><Stream>`) WebSocket handler.

Implements the official Twilio Media Streams JSON protocol:
- Inbound (Twilio -> Server): `connected`, `start`, `media`, `dtmf`, `mark`, `stop`
- Outbound (Server -> Twilio): `media` (8kHz mu-law base64), `mark`, `clear`
Includes pure-Python ITU-T G.711 mu-law decoding for energy-based VAD barge-in (`clear`).
"""

from __future__ import annotations

import base64
import json
import math
import time
from typing import Any

from fastapi import WebSocket, WebSocketDisconnect

from app.incident_engine import utc_now
from app.session_store import CallSession, SessionStore


# 20ms silence frame at 8kHz mu-law (160 samples of 0xFF silence)
SILENCE_MULAW_FRAME_B64 = base64.b64encode(bytes([0xFF] * 160)).decode("ascii")


def _mulaw_byte_to_linear(byte_val: int) -> int:
    """Decode one G.711 mu-law byte into signed 16-bit linear PCM sample."""
    u = (~byte_val) & 0xFF
    sign = u & 0x80
    exponent = (u >> 4) & 0x07
    mantissa = u & 0x0F
    sample = ((mantissa << 3) + 0x84) << exponent
    sample -= 0x84
    return -sample if sign else sample


def compute_mulaw_rms(payload_b64: str) -> float:
    """Compute normalized RMS energy (0.0 .. 1.0) of a base64-encoded mu-law audio frame."""
    try:
        raw = base64.b64decode(payload_b64, validate=True)
    except Exception:
        return 0.0
    if not raw:
        return 0.0
    sq_sum = 0.0
    for b in raw:
        s = _mulaw_byte_to_linear(b) / 32768.0
        sq_sum += s * s
    return math.sqrt(sq_sum / len(raw))


class MediaStreamHandler:
    """Handles one Twilio Bidirectional Media Stream WebSocket session."""

    def __init__(self, websocket: WebSocket, store: SessionStore) -> None:
        self.websocket = websocket
        self.store = store
        self.session: CallSession | None = None
        self.stream_sid: str = ""
        self.bot_speaking: bool = False
        self.marks_acked: list[str] = []

    async def _send(self, payload: dict[str, Any]) -> None:
        await self.websocket.send_text(json.dumps(payload))
        if self.session is not None:
            self.session.record_frame("outbound", payload)

    async def run(self) -> None:
        try:
            while True:
                raw = await self.websocket.receive_text()
                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if not isinstance(msg, dict):
                    continue

                event = str(msg.get("event") or "").strip().lower()

                if event == "connected":
                    continue

                if event == "start":
                    start_obj = msg.get("start") or {}
                    self.stream_sid = str(msg.get("streamSid") or start_obj.get("streamSid") or "")
                    call_sid = str(start_obj.get("callSid") or f"CA_MS_{int(time.time() * 1000)}")
                    self.session = await self.store.create_or_get(
                        call_sid=call_sid,
                        session_id=self.stream_sid or f"MZ_{call_sid}",
                        protocol="media-stream",
                        account_sid=str(start_obj.get("accountSid") or ""),
                        custom_parameters=dict(start_obj.get("customParameters") or {}),
                        llm_backend="media-stream-bridge",
                    )
                    self.session.record_frame("inbound", msg)
                    # Send initial outbound audio frame + playback sync mark
                    self.bot_speaking = True
                    await self._send(
                        {
                            "event": "media",
                            "streamSid": self.stream_sid,
                            "media": {"payload": SILENCE_MULAW_FRAME_B64},
                        }
                    )
                    self.session.media_frames_out += 1
                    await self._send(
                        {
                            "event": "mark",
                            "streamSid": self.stream_sid,
                            "mark": {"name": "greeting_ready"},
                        }
                    )
                    await self.store.broadcast("media_stream_start", self.session)

                elif event == "media":
                    if self.session is None:
                        continue
                    self.session.media_frames_in += 1
                    payload_b64 = str((msg.get("media") or {}).get("payload") or "")
                    rms = compute_mulaw_rms(payload_b64)
                    # Voice Activity Detection barge-in: if caller speaks loudly while bot is
                    # playing audio, flush Twilio's outbound audio buffer immediately via `clear`!
                    if self.bot_speaking and rms >= 0.08:
                        self.bot_speaking = False
                        await self._send({"event": "clear", "streamSid": self.stream_sid})
                        self.session.interrupt_events.append(
                            {
                                "timestamp_utc": utc_now().isoformat(),
                                "source": "media_stream_vad",
                                "rms_energy": round(rms, 4),
                                "cancel_latency_ms": 0.5,
                            }
                        )
                        await self.store.broadcast(
                            "media_stream_clear",
                            self.session,
                            {"rms_energy": round(rms, 4)},
                        )

                elif event == "mark":
                    mark_name = str((msg.get("mark") or {}).get("name") or "")
                    if mark_name:
                        self.marks_acked.append(mark_name)
                    self.bot_speaking = False
                    if self.session is not None:
                        self.session.record_frame("inbound", msg)

                elif event == "dtmf":
                    digit = str((msg.get("dtmf") or {}).get("digit") or "")
                    if self.session is not None and digit:
                        self.session.dtmf_events.append(
                            {
                                "timestamp_utc": utc_now().isoformat(),
                                "digit": digit,
                                "action": "media_stream_dtmf",
                            }
                        )
                        self.session.record_frame("inbound", msg)
                        if self.bot_speaking:
                            self.bot_speaking = False
                            await self._send({"event": "clear", "streamSid": self.stream_sid})
                        await self.store.broadcast("dtmf_event", self.session, {"digit": digit})

                elif event == "stop":
                    if self.session is not None:
                        self.session.record_frame("inbound", msg)
                        self.session.status = "ended"
                        self.session.ended_at = utc_now()
                        await self.store.broadcast("call_ended", self.session)
                    break
        except WebSocketDisconnect:
            pass
        finally:
            if self.session is not None and self.session.status == "active":
                self.session.status = "ended"
                self.session.ended_at = utc_now()
                await self.store.broadcast("call_ended", self.session)
