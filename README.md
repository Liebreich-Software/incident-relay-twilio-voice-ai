# IncidentRelay — Real-Time Twilio ConversationRelay Voice AI Agent for 24/7 IT-Incident & DORA/NIS2 Crisis Triage

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.13](https://img.shields.io/badge/Python-3.13%2B-3776AB.svg)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/Pytest-56_Passed-22c55e.svg)](#verification--automated-tests)
[![Twilio ConversationRelay](https://img.shields.io/badge/Twilio-ConversationRelay%20%2B%20Media%20Streams-F22F46.svg)](https://www.twilio.com/docs/voice/twiml/connect/conversationrelay)

> **Demo Video (`02:35`, `< 3:00` limit):** `[INSERT PUBLIC YOUTUBE URL — 1080p Demo Master Ready]`
> **Local Zero-Key Judge Mode:** `uvicorn app.main:app --host 127.0.0.1 --port 8080` → open `http://127.0.0.1:8080` (10 seconds, zero API keys required)

**IncidentRelay** is a production-grade, real-time Voice AI crisis hotline built natively on **Twilio ConversationRelay (`<Connect><ConversationRelay>`)** and **Twilio Bidirectional Media Streams (`<Connect><Stream>`)**. When a P1 production outage, ransomware intrusion, or payment-rail disruption hits at 03:00 AM, any engineer or executive dials a single Twilio number to classify severity, run live service telemetry checks, trigger **EU DORA Art. 19 (4-hour)** and **NIS2 Art. 23 (24-hour)** statutory reporting countdowns, page the on-call commander with a **cryptographic SHA-256 transcript evidence digest**, or press **`9`** for immediate live `<Dial>` escalation via Twilio `<Connect action="/twiml/handoff">`.

---

## Key Capabilities

- **Spec-Compliant Twilio ConversationRelay Protocol (`WS /ws/conversation-relay`)**
  - Handles real Twilio JSON frames: `setup`, `prompt` (with `last: false` partial buffering), `interrupt`, `dtmf`, and `error`.
  - Streams low-latency `{"type": "text", "token": "...", "last": false/true}` chunks and terminates with `{"type": "end", "handoffData": "..."}` for seamless `<Connect action="...">` call transfer.
- **True Sub-5ms Async Barge-In Cancellation & Memory Trimming**
  - On Twilio `interrupt`, immediately cancels the active `asyncio.Task` streaming tokens (`task.cancel()`), measures `barge_in_cancel_ms`, and trims the assistant's conversation history to `utteranceUntilInterrupt` (recording `durationUntilInterruptMs`) so the LLM never hallucinates that the caller heard unspoken sentences.
- **Deterministic DTMF Overrides + Mid-Call Tool Calling**
  - Keypad overrides immediately interrupt active speech and run deterministic actions:
    - `1` → P1-CRITICAL Security Breach (triggers DORA Art. 19 4h clock + CISO/SRE pager)
    - `2` → P2-HIGH Production Outage
    - `3` → P3-MEDIUM Performance Degradation
    - `0` → Phonetic/spaced Incident Ticket ID & DORA readback
    - `9` → Immediate Human Commander Handoff (`end` + `handoffData` → `<Dial><Number>`)
  - Mid-call tools (`classify_incident`, `check_service_status`, `create_incident_ticket`) execute during the conversation without breaking turn-taking.
- **Twilio Bidirectional Media Streams Interoperability (`WS /ws/media-stream`)**
  - Also implements `<Connect><Stream>` (`connected`, `start`, `media`, `dtmf`, `mark`, `clear`, `stop`) with pure-Python ITU-T G.711 μ-law RMS energy VAD that sends `{"event": "clear"}` on speech barge-in.
- **RFC-Accurate `X-Twilio-Signature` HMAC-SHA1 Verification**
  - Constant-time HMAC-SHA1 verification for both HTTP POST webhooks (`/twiml/voice`, `/twiml/handoff`) and `wss://` WebSocket upgrade handshakes, with reverse-proxy header resolution (`X-Forwarded-Proto`, `X-Forwarded-Host`, `PUBLIC_BASE_URL`).
- **Pluggable LLMs + Zero-Key Deterministic Fallback**
  - Plug in **Google Gemini**, **OpenAI**, or **Anthropic** via environment variables—or run out-of-the-box with **zero API keys** using the deterministic crisis triage engine (ideal for instant judge evaluation and zero-drop fallback if an upstream LLM times out).
- **Live Web Ops Console & Built-In Twilio Protocol Simulator (`GET /`)**
  - Real-time `WS /ws/ops` dashboard displaying active calls, TTFB (`ms`), barge-in cancel latency (`ms`), live ticking DORA Art. 19 4h countdown, SHA-256 evidence digest, TwiML XML preview modal, and an interactive browser simulator that speaks real Twilio JSON frames directly to `/ws/conversation-relay`.

---

## Architecture

```
Caller Phone ──PSTN──▶ Twilio Voice Number
                           │
                           ├── POST /twiml/voice  (X-Twilio-Signature HMAC-SHA1)
                           │        └─▶ <Response><Connect action="/twiml/handoff">
                           │               <ConversationRelay url="wss://.../ws/conversation-relay"
                           │                 interruptible="true" dtmfDetection="true" />
                           │            </Connect></Response>
                           │
                           ├── WSS /ws/conversation-relay
                           │        ├─▶ Inbound:  setup | prompt | interrupt | dtmf | error
                           │        ├─▶ Tools:    classify_incident | check_service_status | create_incident_ticket
                           │        ├─▶ LLM:      Gemini / OpenAI / Anthropic / Deterministic Fallback
                           │        └─▶ Outbound: text (token streaming) | end (handoffData JSON)
                           │
                           ├── POST /twiml/handoff  (reads HandoffData JSON)
                           │        └─▶ <Response><Say>...</Say><Dial><Number>+49...</Number></Dial></Response>
                           │
                           └── WS /ws/ops ──▶ Live Web Ops Console + Audit Export (/api/calls/{sid}/export)
```

---

## Quickstart (Local Zero-Key Evaluation in 10 Seconds)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

uvicorn app.main:app --host 127.0.0.1 --port 8080
```

Open **`http://127.0.0.1:8080`** in your browser:
1. Click **Start Live Call** (opens a real WebSocket to `/ws/conversation-relay` and sends a Twilio `setup` frame).
2. Click **P1 Ransomware / SEPA** to watch live token streaming, mid-call telemetry probing, `P1-CRITICAL` classification, `INC-...` ticket readback, DORA Art. 19 4h countdown, and SHA-256 digest generation.
3. Click **Escalation Update** and immediately press **⚡ Trigger Real-Time Barge-In** mid-stream to see sub-5ms async cancellation and `utteranceUntilInterrupt` history trimming.
4. Press **`0`** (Readback) or **`9`** (Human `<Dial>` handoff with `handoffData`).
5. Click **TwiML & Audit Inspector** to inspect live generated `<ConversationRelay>` XML and the `incidentrelay.audit.v1` JSON export.

---

## 5-Minute Live Twilio Phone Number Deployment

Connect IncidentRelay to a real Twilio phone number in under 5 minutes:

### 1. Expose your local server over HTTPS/WSS

**Option A — Cloudflare Tunnel (zero account required):**
```bash
cloudflared tunnel --url http://127.0.0.1:8080
# Copy the generated https://<random>.trycloudflare.com URL
```

**Option B — ngrok:**
```bash
ngrok http 8080
# Copy the generated https://<subdomain>.ngrok-free.app URL
```

### 2. Configure `.env` and start the server

```bash
cp .env.example .env
# Edit .env:
#   TWILIO_AUTH_TOKEN=<your_twilio_auth_token>
#   TWILIO_VALIDATE_SIGNATURE=true
#   PUBLIC_BASE_URL=https://<your-tunnel-domain>
#   TWILIO_ESCALATION_NUMBER=+49...   # optional on-call commander mobile
#   GEMINI_API_KEY=...                # optional (or OPENAI_API_KEY / ANTHROPIC_API_KEY)

set -a && source .env && set +a
uvicorn app.main:app --host 0.0.0.0 --port 8080
```

### 3. Point your Twilio Phone Number Webhook

1. Open **Twilio Console → Phone Numbers → Manage → Active Numbers**.
2. Select your number → **Voice Configuration**.
3. Set **"A call comes in"** → **Webhook** → `https://<your-tunnel-domain>/twiml/voice` (`HTTP POST`).
4. Click **Save configuration**.
5. Dial your Twilio number from any mobile phone and watch your live call appear in real time on `https://<your-tunnel-domain>/`!

> **Note on Bidirectional Media Streams mode:** To test raw 8kHz μ-law audio streaming via `<Connect><Stream>`, set the Twilio webhook URL to `https://<your-tunnel-domain>/twiml/voice?mode=media-stream`.

---

## Verification & Automated Tests

```bash
# 56 unit & WebSocket integration tests (TwiML, HMAC-SHA1, Barge-In, DTMF, DORA/NIS2, Media Streams)
.venv/bin/python -m pytest -v

# Headless Chromium Playwright E2E test + 4 live UI screenshots (0 console/page errors)
.venv/bin/python scripts/e2e_verify.py
```

### Live UI Screenshots (Verified via Headless Chromium Playwright E2E)

| Ops Console Ready (`WS /ws/ops`) | Live P1 SEPA Crisis Triage & DORA Clock |
|---|---|
| ![Ops Console Ready](screenshots/01_ops_console_ready.png) | ![Live Call Triage](screenshots/02_live_call_triage.png) |

| Sub-ms Barge-In & DTMF `0`/`9` Escalation | TwiML XML & SHA-256 Audit Inspector |
|---|---|
| ![Barge-In and DTMF](screenshots/03_barge_in_and_dtmf.png) | ![Evidence and TwiML Modal](screenshots/04_evidence_and_twiml_modal.png) |

---

## License

Licensed under the [Apache License 2.0](LICENSE).
