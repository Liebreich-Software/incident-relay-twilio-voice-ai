"""Spec-compliant Twilio TwiML builders for ConversationRelay, Media Streams, and Handoff."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from typing import Any

from app.config import Settings


def _serialize_twiml(root: ET.Element) -> str:
    xml_body = ET.tostring(root, encoding="unicode")
    return f'<?xml version="1.0" encoding="UTF-8"?>\n{xml_body}'


def build_conversation_relay_twiml(
    ws_url: str,
    action_url: str,
    settings: Settings,
    custom_parameters: dict[str, str] | None = None,
    greeting_override: str | None = None,
) -> str:
    """Build `<Response><Connect action="..."><ConversationRelay .../></Connect></Response>`.

    Uses official Twilio ConversationRelay attributes and child `<Parameter>` elements.
    """
    response = ET.Element("Response")
    connect = ET.SubElement(response, "Connect", {"action": action_url})

    relay_attrs: dict[str, str] = {
        "url": ws_url,
        "welcomeGreeting": greeting_override or settings.welcome_greeting,
        "ttsProvider": settings.tts_provider,
        "voice": settings.tts_voice,
        "transcriptionProvider": settings.transcription_provider,
        "speechModel": settings.speech_model,
        "language": settings.language,
        "interruptible": "true" if settings.interruptible else "false",
        "dtmfDetection": "true" if settings.dtmf_detection else "false",
        "speechTimeout": settings.speech_timeout,
    }
    relay = ET.SubElement(connect, "ConversationRelay", relay_attrs)

    params = {"service": "incident-relay", "compliance": "DORA-NIS2"}
    if custom_parameters:
        params.update({str(k): str(v) for k, v in custom_parameters.items()})
    for name, value in sorted(params.items()):
        ET.SubElement(relay, "Parameter", {"name": name, "value": value})

    return _serialize_twiml(response)


def build_media_stream_twiml(
    ws_url: str,
    action_url: str,
    custom_parameters: dict[str, str] | None = None,
) -> str:
    """Build `<Response><Connect action="..."><Stream url="wss://..."/></Connect></Response>`."""
    response = ET.Element("Response")
    say = ET.SubElement(response, "Say", {"voice": "Polly.Amy"})
    say.text = "Connecting you to IncidentRelay bidirectional media stream triage."

    connect = ET.SubElement(response, "Connect", {"action": action_url})
    stream = ET.SubElement(connect, "Stream", {"url": ws_url})

    params = {"mode": "bidirectional", "encoding": "audio/x-mulaw"}
    if custom_parameters:
        params.update({str(k): str(v) for k, v in custom_parameters.items()})
    for name, value in sorted(params.items()):
        ET.SubElement(stream, "Parameter", {"name": name, "value": value})

    return _serialize_twiml(response)


def parse_handoff_data(raw_handoff: str | None) -> dict[str, Any]:
    """Safely parse HandoffData JSON from Twilio's `<Connect action>` callback."""
    if not raw_handoff:
        return {}
    try:
        parsed = json.loads(raw_handoff)
        return parsed if isinstance(parsed, dict) else {"raw": parsed}
    except json.JSONDecodeError:
        return {"raw": raw_handoff}


def build_handoff_twiml(
    handoff_data: dict[str, Any],
    escalation_number: str = "",
) -> str:
    """Build TwiML executed after ConversationRelay sends `{"type": "end", "handoffData": ...}`."""
    response = ET.Element("Response")
    reason = str(handoff_data.get("reason", "completed"))
    ticket_id = str(handoff_data.get("ticket_id", "")).strip()
    severity = str(handoff_data.get("severity", "")).strip()

    if reason == "human-commander-handoff":
        say = ET.SubElement(response, "Say", {"voice": "Polly.Amy"})
        ticket_clause = f" for ticket {ticket_id}" if ticket_id else ""
        sev_clause = f" severity {severity}" if severity else ""
        if escalation_number:
            say.text = (
                f"Transferring{sev_clause} incident{ticket_clause} to the on-call "
                "incident commander now. Please stay on the line."
            )
            dial = ET.SubElement(response, "Dial", {"timeout": "25"})
            number = ET.SubElement(dial, "Number")
            number.text = escalation_number
        else:
            say.text = (
                f"Escalation logged{sev_clause}{ticket_clause}. "
                "The on-call incident commander has been paged with your verified transcript digest. "
                "Thank you for calling IncidentRelay."
            )
            ET.SubElement(response, "Hangup")
    else:
        say = ET.SubElement(response, "Say", {"voice": "Polly.Amy"})
        if ticket_id:
            say.text = (
                f"Incident {ticket_id} is logged and paged. "
                "Thank you for calling IncidentRelay. Goodbye."
            )
        else:
            say.text = "Thank you for calling IncidentRelay Crisis Operations. Goodbye."
        ET.SubElement(response, "Hangup")

    return _serialize_twiml(response)
