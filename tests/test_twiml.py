"""Unit & HTTP integration tests for TwiML generation, handoff callbacks, and webhook security."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from urllib.parse import urlencode

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.twilio_security import compute_twilio_signature
from app.twiml import build_conversation_relay_twiml, build_handoff_twiml, build_media_stream_twiml


def test_twiml_voice_returns_valid_conversation_relay_xml() -> None:
    app = create_app(Settings(twilio_validate_signature=False))
    client = TestClient(app)

    resp = client.post(
        "/twiml/voice",
        data={"CallSid": "CA_TEST_1", "From": "+4930111222", "To": "+18005550199"},
        headers={"x-forwarded-proto": "https", "x-forwarded-host": "relay.example.com"},
    )
    assert resp.status_code == 200
    assert "application/xml" in resp.headers["content-type"]

    root = ET.fromstring(resp.text)
    assert root.tag == "Response"
    connect = root.find("Connect")
    assert connect is not None
    assert connect.attrib["action"] == "https://relay.example.com/twiml/handoff"

    relay = connect.find("ConversationRelay")
    assert relay is not None
    assert relay.attrib["url"] == "wss://relay.example.com/ws/conversation-relay"
    assert relay.attrib["interruptible"] == "true"
    assert relay.attrib["dtmfDetection"] == "true"
    assert relay.attrib["ttsProvider"] == "ElevenLabs"
    assert relay.attrib["transcriptionProvider"] == "Deepgram"

    params = {p.attrib["name"]: p.attrib["value"] for p in relay.findall("Parameter")}
    assert params["caller"] == "+4930111222"
    assert params["callSid"] == "CA_TEST_1"
    assert params["compliance"] == "DORA-NIS2"


def test_twiml_voice_media_stream_mode() -> None:
    app = create_app(Settings(twilio_validate_signature=False))
    client = TestClient(app)

    resp = client.post(
        "/twiml/voice?mode=media-stream",
        data={"CallSid": "CA_MS_1"},
        headers={"x-forwarded-proto": "https", "x-forwarded-host": "relay.example.com"},
    )
    assert resp.status_code == 200
    root = ET.fromstring(resp.text)
    stream = root.find("./Connect/Stream")
    assert stream is not None
    assert stream.attrib["url"] == "wss://relay.example.com/ws/media-stream"


def test_twiml_xml_escaping_prevents_injection() -> None:
    xml_text = build_conversation_relay_twiml(
        ws_url="wss://example.com/ws/conversation-relay",
        action_url="https://example.com/twiml/handoff",
        settings=Settings(),
        custom_parameters={"caller": '<script>&"alert"</script>'},
        greeting_override='Alert & "Check" <now>',
    )
    root = ET.fromstring(xml_text)
    relay = root.find("./Connect/ConversationRelay")
    assert relay is not None
    assert relay.attrib["welcomeGreeting"] == 'Alert & "Check" <now>'
    params = {p.attrib["name"]: p.attrib["value"] for p in relay.findall("Parameter")}
    assert params["caller"] == '<script>&"alert"</script>'


def test_twiml_voice_enforces_hmac_signature_when_enabled() -> None:
    token = "super_secret_twilio_token"
    app = create_app(
        Settings(
            twilio_auth_token=token,
            twilio_validate_signature=True,
            public_base_url="https://secure.example.com",
        )
    )
    client = TestClient(app)
    form = {"CallSid": "CA_SEC_1", "From": "+4930123", "To": "+1800555"}
    body = urlencode(form)

    # 1) Missing signature -> 403
    bad_resp = client.post(
        "/twiml/voice",
        content=body,
        headers={"content-type": "application/x-www-form-urlencoded"},
    )
    assert bad_resp.status_code == 403

    # 2) Forged signature -> 403
    forged_resp = client.post(
        "/twiml/voice",
        content=body,
        headers={
            "content-type": "application/x-www-form-urlencoded",
            "X-Twilio-Signature": "FORGED_SIGNATURE==",
        },
    )
    assert forged_resp.status_code == 403

    # 3) Valid HMAC-SHA1 signature -> 200
    valid_sig = compute_twilio_signature(token, "https://secure.example.com/twiml/voice", form)
    ok_resp = client.post(
        "/twiml/voice",
        content=body,
        headers={
            "content-type": "application/x-www-form-urlencoded",
            "X-Twilio-Signature": valid_sig,
        },
    )
    assert ok_resp.status_code == 200
    assert "<ConversationRelay" in ok_resp.text


def test_twiml_handoff_dials_escalation_number_when_configured() -> None:
    app = create_app(
        Settings(
            twilio_validate_signature=False,
            twilio_escalation_number="+493099988877",
        )
    )
    client = TestClient(app)
    handoff = json.dumps(
        {
            "reason": "human-commander-handoff",
            "ticket_id": "INC-20261203-ABCD",
            "severity": "P1-CRITICAL",
        }
    )
    resp = client.post("/twiml/handoff", data={"HandoffData": handoff})
    assert resp.status_code == 200
    root = ET.fromstring(resp.text)
    dial_num = root.find("./Dial/Number")
    assert dial_num is not None
    assert dial_num.text == "+493099988877"
    say = root.find("Say")
    assert say is not None and "INC-20261203-ABCD" in (say.text or "")


def test_twiml_handoff_graceful_hangup_without_escalation_number() -> None:
    xml_text = build_handoff_twiml(
        {"reason": "human-commander-handoff", "ticket_id": "INC-20261203-9999", "severity": "P1-CRITICAL"},
        escalation_number="",
    )
    root = ET.fromstring(xml_text)
    assert root.find("Dial") is None
    assert root.find("Hangup") is not None
    assert "INC-20261203-9999" in (root.findtext("Say") or "")


def test_twiml_handoff_handles_malformed_handoff_data_safely() -> None:
    app = create_app(Settings(twilio_validate_signature=False))
    client = TestClient(app)
    resp = client.post("/twiml/handoff", data={"HandoffData": "{not-valid-json"})
    assert resp.status_code == 200
    root = ET.fromstring(resp.text)
    assert root.tag == "Response"
    assert root.find("Hangup") is not None


def test_twiml_handoff_enforces_signature() -> None:
    token = "handoff_secret"
    app = create_app(
        Settings(
            twilio_auth_token=token,
            twilio_validate_signature=True,
            public_base_url="https://secure.example.com",
        )
    )
    client = TestClient(app)
    resp = client.post("/twiml/handoff", data={"HandoffData": "{}"})
    assert resp.status_code == 403


def test_twiml_preview_and_health_endpoints() -> None:
    app = create_app(Settings(twilio_validate_signature=False))
    client = TestClient(app)

    health = client.get("/health")
    assert health.status_code == 200
    hdata = health.json()
    assert hdata["status"] == "ok"
    assert hdata["llm_backend"] == "deterministic"
    assert "twilio-conversation-relay" in hdata["protocols"]

    cr_prev = client.get("/api/twiml/preview?mode=conversation-relay")
    assert cr_prev.status_code == 200
    assert "<ConversationRelay" in cr_prev.json()["twiml"]

    ms_prev = client.get("/api/twiml/preview?mode=media-stream")
    assert ms_prev.status_code == 200
    assert "<Stream" in ms_prev.json()["twiml"]


def test_media_stream_twiml_builder_has_bidirectional_params() -> None:
    xml_text = build_media_stream_twiml(
        "wss://voice.example.com/ws/media-stream",
        "https://voice.example.com/twiml/handoff",
    )
    root = ET.fromstring(xml_text)
    stream = root.find("./Connect/Stream")
    assert stream is not None
    params = {p.attrib["name"]: p.attrib["value"] for p in stream.findall("Parameter")}
    assert params["encoding"] == "audio/x-mulaw"
    assert params["mode"] == "bidirectional"
