"""In-memory call session store, cryptographic evidence digest, and Ops Console broadcast hub."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from fastapi import WebSocket

from app.incident_engine import IncidentRecord, compute_canonical_sha256, utc_now


@dataclass
class CallSession:
    """Complete live state for a Twilio ConversationRelay or Media Stream call."""

    call_sid: str
    session_id: str
    protocol: str = "conversation-relay"  # conversation-relay | media-stream
    from_number: str = "unknown"
    to_number: str = "unknown"
    account_sid: str = ""
    status: str = "active"  # active | handed_off | ended
    started_at: datetime = field(default_factory=utc_now)
    ended_at: datetime | None = None
    custom_parameters: dict[str, Any] = field(default_factory=dict)
    llm_backend: str = "deterministic"

    # Conversation & telemetry
    incident: IncidentRecord = field(init=False)
    transcript: list[dict[str, Any]] = field(default_factory=list)
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    dtmf_events: list[dict[str, Any]] = field(default_factory=list)
    interrupt_events: list[dict[str, Any]] = field(default_factory=list)
    protocol_frames: list[dict[str, Any]] = field(default_factory=list)

    # Latency telemetry (milliseconds)
    ttfb_samples_ms: list[float] = field(default_factory=list)
    barge_in_cancel_samples_ms: list[float] = field(default_factory=list)
    media_frames_in: int = 0
    media_frames_out: int = 0
    handoff_data: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        self.incident = IncidentRecord(call_sid=self.call_sid)

    def add_transcript(
        self,
        role: str,
        text: str,
        *,
        interrupted: bool = False,
        ttfb_ms: float | None = None,
        dtmf_digit: str | None = None,
    ) -> dict[str, Any]:
        entry = {
            "id": len(self.transcript) + 1,
            "timestamp_utc": utc_now().isoformat(),
            "role": role,
            "text": text,
            "interrupted": interrupted,
            "ttfb_ms": round(ttfb_ms, 2) if ttfb_ms is not None else None,
            "dtmf_digit": dtmf_digit,
        }
        self.transcript.append(entry)
        return entry

    def trim_last_assistant_utterance(
        self,
        utterance_until_interrupt: str,
        duration_ms: int | None,
    ) -> dict[str, Any] | None:
        """Trim the last assistant turn to what the caller actually heard before barge-in."""
        for entry in reversed(self.transcript):
            if entry["role"] == "assistant":
                if utterance_until_interrupt.strip():
                    entry["text"] = utterance_until_interrupt.strip()
                entry["interrupted"] = True
                entry["duration_until_interrupt_ms"] = duration_ms
                return entry
        return None

    def record_frame(self, direction: str, payload: dict[str, Any]) -> None:
        self.protocol_frames.append(
            {
                "timestamp_utc": utc_now().isoformat(),
                "direction": direction,  # inbound (Twilio -> Server) | outbound (Server -> Twilio)
                "payload": payload,
            }
        )
        # Keep bounded ring buffer in memory for long calls
        if len(self.protocol_frames) > 250:
            self.protocol_frames = self.protocol_frames[-250:]

    def compute_digest(self) -> str:
        """Compute canonical SHA-256 audit digest over call metadata, incident, and transcript."""
        return compute_canonical_sha256(
            {
                "call_sid": self.call_sid,
                "session_id": self.session_id,
                "protocol": self.protocol,
                "from": self.from_number,
                "to": self.to_number,
                "incident": self.incident.to_dict(),
                "transcript": [
                    {
                        "role": t["role"],
                        "text": t["text"],
                        "interrupted": t["interrupted"],
                    }
                    for t in self.transcript
                ],
                "dtmf_events": [d["digit"] for d in self.dtmf_events],
            }
        )

    def mean_ttfb_ms(self) -> float | None:
        if not self.ttfb_samples_ms:
            return None
        return round(sum(self.ttfb_samples_ms) / len(self.ttfb_samples_ms), 2)

    def mean_barge_in_cancel_ms(self) -> float | None:
        if not self.barge_in_cancel_samples_ms:
            return None
        return round(
            sum(self.barge_in_cancel_samples_ms) / len(self.barge_in_cancel_samples_ms), 2
        )

    def to_summary(self) -> dict[str, Any]:
        return {
            "call_sid": self.call_sid,
            "session_id": self.session_id,
            "protocol": self.protocol,
            "from": self.from_number,
            "to": self.to_number,
            "status": self.status,
            "started_at_utc": self.started_at.isoformat(),
            "ended_at_utc": self.ended_at.isoformat() if self.ended_at else None,
            "llm_backend": self.llm_backend,
            "severity": self.incident.severity,
            "ticket_id": self.incident.ticket_id,
            "dora_major_incident": self.incident.dora_major_incident,
            "turns": len(self.transcript),
            "barge_ins": len(self.interrupt_events),
            "dtmf_count": len(self.dtmf_events),
            "mean_ttfb_ms": self.mean_ttfb_ms(),
            "mean_barge_in_cancel_ms": self.mean_barge_in_cancel_ms(),
            "sha256_digest": self.compute_digest(),
        }

    def to_detail(self) -> dict[str, Any]:
        return {
            **self.to_summary(),
            "account_sid": self.account_sid,
            "custom_parameters": self.custom_parameters,
            "incident": self.incident.to_dict(),
            "transcript": list(self.transcript),
            "tool_calls": list(self.tool_calls),
            "dtmf_events": list(self.dtmf_events),
            "interrupt_events": list(self.interrupt_events),
            "protocol_frames": list(self.protocol_frames[-60:]),
            "ttfb_samples_ms": [round(x, 2) for x in self.ttfb_samples_ms],
            "barge_in_cancel_samples_ms": [round(x, 2) for x in self.barge_in_cancel_samples_ms],
            "media_frames_in": self.media_frames_in,
            "media_frames_out": self.media_frames_out,
            "handoff_data": self.handoff_data,
        }

    def to_audit_export(self) -> dict[str, Any]:
        """Full regulator-ready JSON export with SHA-256 verification metadata."""
        exported_at = datetime.now(timezone.utc).isoformat()
        digest = self.compute_digest()
        return {
            "schema_version": "incidentrelay.audit.v1",
            "exported_at_utc": exported_at,
            "verification": {
                "algorithm": "SHA-256",
                "canonical_json": "sort_keys=True, compact separators",
                "sha256_digest": digest,
            },
            "call": self.to_detail(),
        }


class SessionStore:
    """Central registry of calls + WebSocket broadcast hub for the Live Ops Console."""

    def __init__(self) -> None:
        self._sessions: dict[str, CallSession] = {}
        self._ops_subscribers: set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def create_or_get(
        self,
        call_sid: str,
        session_id: str,
        *,
        protocol: str = "conversation-relay",
        from_number: str = "unknown",
        to_number: str = "unknown",
        account_sid: str = "",
        custom_parameters: dict[str, Any] | None = None,
        llm_backend: str = "deterministic",
    ) -> CallSession:
        async with self._lock:
            existing = self._sessions.get(call_sid)
            if existing is not None:
                return existing
            session = CallSession(
                call_sid=call_sid,
                session_id=session_id,
                protocol=protocol,
                from_number=from_number,
                to_number=to_number,
                account_sid=account_sid,
                custom_parameters=dict(custom_parameters or {}),
                llm_backend=llm_backend,
            )
            self._sessions[call_sid] = session
            return session

    def get(self, call_sid: str) -> CallSession | None:
        return self._sessions.get(call_sid)

    def list_summaries(self) -> list[dict[str, Any]]:
        sessions = sorted(
            self._sessions.values(),
            key=lambda s: s.started_at,
            reverse=True,
        )
        return [s.to_summary() for s in sessions]

    def aggregate_metrics(self) -> dict[str, Any]:
        all_ttfb: list[float] = []
        all_cancel: list[float] = []
        active_calls = 0
        p1_incidents = 0
        dora_flagged = 0
        total_barge_ins = 0
        total_dtmf = 0
        for s in self._sessions.values():
            if s.status == "active":
                active_calls += 1
            if s.incident.severity == "P1-CRITICAL":
                p1_incidents += 1
            if s.incident.dora_major_incident:
                dora_flagged += 1
            total_barge_ins += len(s.interrupt_events)
            total_dtmf += len(s.dtmf_events)
            all_ttfb.extend(s.ttfb_samples_ms)
            all_cancel.extend(s.barge_in_cancel_samples_ms)

        return {
            "total_calls": len(self._sessions),
            "active_calls": active_calls,
            "p1_incidents": p1_incidents,
            "dora_flagged": dora_flagged,
            "total_barge_ins": total_barge_ins,
            "total_dtmf": total_dtmf,
            "mean_ttfb_ms": round(sum(all_ttfb) / len(all_ttfb), 2) if all_ttfb else None,
            "mean_barge_in_cancel_ms": (
                round(sum(all_cancel) / len(all_cancel), 2) if all_cancel else None
            ),
        }

    async def subscribe_ops(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self._ops_subscribers.add(websocket)
        # Send immediate snapshot so newly opened dashboards populate instantly
        snapshot = {
            "event": "snapshot",
            "metrics": self.aggregate_metrics(),
            "calls": [s.to_detail() for s in sorted(
                self._sessions.values(), key=lambda x: x.started_at, reverse=True
            )[:20]],
        }
        await websocket.send_text(json.dumps(snapshot))

    def unsubscribe_ops(self, websocket: WebSocket) -> None:
        self._ops_subscribers.discard(websocket)

    async def broadcast(self, event_type: str, session: CallSession, extra: dict[str, Any] | None = None) -> None:
        if not self._ops_subscribers:
            return
        message = {
            "event": event_type,
            "timestamp_utc": utc_now().isoformat(),
            "metrics": self.aggregate_metrics(),
            "call": session.to_detail(),
            "extra": extra or {},
        }
        raw = json.dumps(message)
        stale: list[WebSocket] = []
        for ws in list(self._ops_subscribers):
            try:
                await ws.send_text(raw)
            except Exception:
                stale.append(ws)
        for ws in stale:
            self._ops_subscribers.discard(ws)

    def clear(self) -> None:
        self._sessions.clear()
