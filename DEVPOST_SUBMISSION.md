# Devpost Submission Package — IncidentRelay (Twilio Voice AI Hackathon 2026–2027)

- **Project Name:** IncidentRelay — Real-Time Twilio ConversationRelay Voice AI Agent for 24/7 IT-Incident & DORA/NIS2 Crisis Triage
- **Tagline:** Sub-5ms barge-in, deterministic DTMF severity locks, live telemetry tools, and EU DORA Art. 19 4-hour crisis triage over a real Twilio phone call.
- **Target Track:** Track 1 — Voice AI Agent / Practical Utility (`$30,000` prize pool, Deadline `January 25, 2027 17:00 PT`)
- **Open-Source License:** Apache-2.0 (`LICENSE` visible in repository root)
- **Public GitHub Repository:** `https://github.com/Liebreich-Software/incident-relay-twilio-voice-ai`
- **Demo Video (YouTube, Public, `< 3:00` — Master `02:35` ready):** `[INSERT PUBLIC YOUTUBE URL]`

---

## Inspiration

When a P1 payment outage or ransomware event strikes a European financial entity or critical infrastructure operator at 03:00 AM, engineers are not sitting calmly in front of a web form—they are driving, waking up, or coordinating war rooms over the phone. Under **EU DORA Article 19(4)(a)**, major ICT incidents must be reported to regulators within **4 hours of classification** (and under **NIS2 Article 23**, early warning within **24 hours**). Traditional IVR trees frustrate panicked callers, while naive LLM voice wrappers hallucinate ticket IDs, talk over callers during interruptions, and drop calls if an API key fails.

**IncidentRelay** turns a standard Twilio phone number into a 24/7, low-latency AI Crisis Operations Commander that listens naturally, stops speaking in `<5 ms` the instant you interrupt, verifies critical severity via DTMF keypad presses, runs live service status checks mid-call, and seals every transcript with a tamper-evident SHA-256 evidence digest.

---

## What It Does

1. **Twilio Voice Webhook (`POST /twiml/voice`):** Validates `X-Twilio-Signature` (HMAC-SHA1) and connects callers via `<Connect action="/twiml/handoff"><ConversationRelay ... interruptible="true" dtmfDetection="true"/></Connect>` (with optional `?mode=media-stream` for raw `<Connect><Stream>` 8kHz μ-law bidirectional audio).
2. **Real-Time ConversationRelay State Machine (`WS /ws/conversation-relay`):**
   - Streams token-by-token responses (`{"type": "text", "token": "...", "last": false/true}`).
   - Executes **true async barge-in cancellation** on `{"type": "interrupt"}`, cancelling the active streaming task immediately and trimming assistant memory to `utteranceUntilInterrupt` so context stays 100% aligned with what the caller actually heard.
   - Supports **deterministic DTMF overrides** (`1` Security Breach P1, `2` Production Outage P2, `3` Degraded P3, `0` Ticket Readback, `9` Immediate Human Commander `<Dial>` handoff via `{"type": "end", "handoffData": "..."}`).
   - Runs **mid-call tools** (`classify_incident`, `check_service_status`, `create_incident_ticket`) to compute exact DORA Art. 19 (4h / 72h / 1m) and NIS2 Art. 23 (24h / 72h) deadlines and generate a canonical **SHA-256 transcript digest**.
3. **Pluggable LLMs + Zero-Key Fallback:** Supports Google Gemini, OpenAI, and Anthropic via environment variables, plus an ultra-fast zero-key deterministic fallback engine so the hotline never drops a crisis call—and judges can evaluate the full protocol in 10 seconds with zero setup friction.
4. **Live Web Ops Console & Built-In Twilio Simulator (`GET /`):** Streams every call event over `WS /ws/ops`, shows live TTFB (`ms`), barge-in cancel latency (`ms`), ticking DORA 4h countdown, raw Twilio wire frames, and a TwiML/JSON Audit Inspector modal.

---

## How Judges Can Test It in 10 Seconds (No API Keys Required)

1. Run `uvicorn app.main:app --port 8080` and open `http://127.0.0.1:8080`.
2. Click **Start Live Call** → **P1 Ransomware / SEPA** → observe live token streaming, `P1-CRITICAL` classification, live service telemetry probe, DORA Art. 19 4-hour clock, and SHA-256 digest.
3. Click **Escalation Update** and immediately click **⚡ Trigger Real-Time Barge-In** to verify mid-stream async cancellation and trimmed transcript history.
4. Press **`0`** (readback) and **`9`** (hands off with `handoffData` JSON to `/twiml/handoff`).
5. Click **TwiML & Audit Inspector** to inspect both `<ConversationRelay>` TwiML and the `incidentrelay.audit.v1` JSON export.
6. *(Live Phone Call)* Point any Twilio phone number webhook (`POST`) to `https://<tunnel>/twiml/voice` and dial in!

---

## Demo Video Script (`< 2:45` — Strictly Under Devpost 3-Minute Limit)

> **CRITICAL DEVPOST RULE CHECK:** Keep total runtime under **2:45** (judges are not required to watch past 3:00) and **record an actual live phone call** dialing your Twilio number on speakerphone alongside the Ops Console!

| Time | Visual | Spoken Narration / Live Action |
| :--- | :--- | :--- |
| **0:00 – 0:20** | Split screen: Phone dialer + IncidentRelay Ops Console (`GET /`). | "At 3 AM during a ransomware or SEPA payment outage, European financial teams have just 4 hours under EU DORA Article 19 to classify and report. IncidentRelay turns a Twilio phone number into a 24/7 Voice AI Crisis Commander built on Twilio ConversationRelay." |
| **0:20 – 1:05** | **LIVE PHONE CALL:** Dial real Twilio number on speakerphone. Watch Ops Console light up with `setup` frame, live transcript, mid-call tools, `P1-CRITICAL`, Ticket `INC-...`, and ticking `03:59:58` DORA countdown. | **Caller (live on phone):** *"Urgent — payments.core.internal is rejecting SEPA clearing transfers with suspected ransomware affecting 18,000 customers."* <br> **IncidentRelay (Twilio ConversationRelay TTS):** Speaks P1 classification, live telemetry error rate (`64.2%`), DORA 4h countdown, and ticket readback code. |
| **1:05 – 1:40** | **LIVE BARGE-IN & DTMF:** Interrupt the agent mid-sentence on the phone; show `BARGE-IN TRIMMED` + `<5 ms` cancel latency in the Ops Console, then press keypad **`0`** (readback) and **`9`** (live `<Dial>` transfer via `handoffData`). | **Caller interrupts mid-sentence:** *"Hold on — db-primary.fra is also locked."* <br> Show Twilio `interrupt` frame in Wire Inspector + trimmed assistant memory. Press **`9`** on phone keypad → Twilio executes `<Connect action="/twiml/handoff">` and transfers to the on-call commander. |
| **1:40 – 2:15** | Open **TwiML & Audit Inspector** modal showing `<ConversationRelay>` XML, `X-Twilio-Signature` HMAC-SHA1 security, and `incidentrelay.audit.v1` SHA-256 JSON export. | "Under the hood: FastAPI + async WebSockets, RFC-accurate `X-Twilio-Signature` HMAC-SHA1 verification for HTTP and `wss://`, full `<Connect><Stream>` Bidirectional Media Streams support with G.711 μ-law VAD, pluggable Gemini/OpenAI/Anthropic streaming, and 56 automated tests." |
| **2:15 – 2:40** | Terminal flash of `56 passed` + Playwright E2E green + GitHub Apache-2.0 repo URL. | "Zero-key local simulator included for instant testing, Apache-2.0 open source, and ready to wire to any Twilio number in 5 minutes. Thank you!" |

---

## Verification Evidence

- **Unit & WebSocket Integration Tests:** `56 passed` (`pytest -v`) covering Twilio HMAC-SHA1 official test vector, TwiML XML schema & escaping, ConversationRelay streaming + true async barge-in cancellation, DTMF `1/2/3/0/9` + `handoffData`, DORA/NIS2 SLA math, SHA-256 canonical digest, and Bidirectional Media Streams μ-law VAD `clear`.
- **Playwright Headless Chromium E2E:** Verified against live `uvicorn` server with **0 console errors**, **0 page errors**, **0 failed HTTP requests**, and 4 captured UI screenshots in `screenshots/`.
