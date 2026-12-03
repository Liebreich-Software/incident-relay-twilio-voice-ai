/* IncidentRelay Live Ops Console + Interactive Twilio ConversationRelay Simulator */

(() => {
  "use strict";

  const PRESETS = {
    "p1-sepa":
      "Urgent: payments.core.internal is rejecting SEPA clearing transfers with suspected ransomware affecting 18,000 customers.",
    "p2-sso":
      "auth-sso.prod is throwing 503 token issuance errors across eu-central-1 and about 4,200 users are locked out.",
    "db-update":
      "Update: db-primary.fra has critical WAL lock and our SOC confirmed unauthorized credential access.",
  };

  const state = {
    opsWs: null,
    simWs: null,
    simCallSid: null,
    simSessionId: null,
    simConnected: false,
    simStreamingBuffer: "",
    simStreamStartedAt: 0,
    callsBySid: new Map(),
    selectedCallSid: null,
    metrics: {},
    activeTab: "twiml-cr",
  };

  const el = {
    opsStatusPill: document.getElementById("ops-status-pill"),
    opsStatusText: document.getElementById("ops-status-text"),
    llmBackendPill: document.getElementById("llm-backend-pill"),
    sigModePill: document.getElementById("sig-mode-pill"),

    kpiActiveCalls: document.getElementById("kpi-active-calls"),
    kpiTotalCalls: document.getElementById("kpi-total-calls"),
    kpiTtfb: document.getElementById("kpi-ttfb"),
    kpiBargeIn: document.getElementById("kpi-barge-in"),
    kpiBargeCount: document.getElementById("kpi-barge-count"),
    kpiDoraCard: document.getElementById("kpi-dora-card"),
    kpiDoraCountdown: document.getElementById("kpi-dora-countdown"),
    kpiDoraSub: document.getElementById("kpi-dora-sub"),
    kpiDtmfP1: document.getElementById("kpi-dtmf-p1"),

    simCallBadge: document.getElementById("sim-call-badge"),
    simCallMeta: document.getElementById("sim-call-meta"),
    startCallBtn: document.getElementById("start-call-btn"),
    endCallBtn: document.getElementById("end-call-btn"),
    ttsToggle: document.getElementById("tts-toggle"),
    promptForm: document.getElementById("prompt-form"),
    promptInput: document.getElementById("prompt-input"),
    sendPromptBtn: document.getElementById("send-prompt-btn"),
    micBtn: document.getElementById("mic-btn"),
    bargeInBtn: document.getElementById("barge-in-btn"),
    presetBtns: Array.from(document.querySelectorAll("[data-preset]")),
    dtmfBtns: Array.from(document.querySelectorAll("[data-digit]")),

    callSelector: document.getElementById("call-selector"),
    streamingBanner: document.getElementById("streaming-banner"),
    streamingPreview: document.getElementById("streaming-preview"),
    transcriptFeed: document.getElementById("transcript-feed"),
    toolList: document.getElementById("tool-list"),

    dossierSeverity: document.getElementById("dossier-severity"),
    dossierTicket: document.getElementById("dossier-ticket"),
    dossierCategory: document.getElementById("dossier-category"),
    dossierSystems: document.getElementById("dossier-systems"),
    dossierPager: document.getElementById("dossier-pager"),
    complianceBox: document.getElementById("compliance-box"),
    doraFlagBadge: document.getElementById("dora-flag-badge"),
    dlDora4h: document.getElementById("dl-dora-4h"),
    dlNis224h: document.getElementById("dl-nis2-24h"),
    dlDora72h: document.getElementById("dl-dora-72h"),
    dlDora1m: document.getElementById("dl-dora-1m"),
    dossierDigest: document.getElementById("dossier-digest"),
    exportJsonBtn: document.getElementById("export-json-btn"),

    wireFrameCount: document.getElementById("wire-frame-count"),
    wireLog: document.getElementById("wire-log"),

    openInspectorBtn: document.getElementById("open-inspector-btn"),
    dialog: document.getElementById("inspector-dialog"),
    closeDialogBtn: document.getElementById("close-dialog-btn"),
    tabBtns: Array.from(document.querySelectorAll(".tab-btn")),
    dialogMeta: document.getElementById("dialog-meta"),
    dialogCode: document.getElementById("dialog-code"),
  };

  function wsBaseUrl() {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    return `${proto}//${window.location.host}`;
  }

  function escapeHtml(text) {
    return String(text ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  }

  function formatUtcShort(isoStr) {
    if (!isoStr) return "—";
    try {
      const d = new Date(isoStr);
      return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
    } catch {
      return isoStr;
    }
  }

  function formatCountdown(deadlineIso) {
    if (!deadlineIso) return "STANDBY";
    const remainingMs = Math.max(0, new Date(deadlineIso).getTime() - Date.now());
    const totalSec = Math.floor(remainingMs / 1000);
    const hrs = String(Math.floor(totalSec / 3600)).padStart(2, "0");
    const mins = String(Math.floor((totalSec % 3600) / 60)).padStart(2, "0");
    const secs = String(totalSec % 60).padStart(2, "0");
    return `${hrs}:${mins}:${secs}`;
  }

  function severityBadgeClass(sev) {
    if (sev === "P1-CRITICAL") return "badge badge-p1";
    if (sev === "P2-HIGH") return "badge badge-p2";
    if (sev === "P3-MEDIUM") return "badge badge-p3";
    if (sev === "P4-LOW") return "badge badge-p4";
    return "badge badge-unclassified";
  }

  async function loadHealth() {
    try {
      const resp = await fetch("/health");
      if (!resp.ok) return;
      const data = await resp.json();
      el.llmBackendPill.textContent = `LLM: ${data.llm_backend}`;
      el.sigModePill.textContent = data.signature_validation_enforced
        ? "HMAC-SHA1: ENFORCED"
        : "HMAC-SHA1: DEMO-READY";
      if (data.metrics) {
        state.metrics = data.metrics;
        renderMetrics();
      }
    } catch {
      el.llmBackendPill.textContent = "LLM: unavailable";
    }
  }

  function connectOpsWs() {
    const ws = new WebSocket(`${wsBaseUrl()}/ws/ops`);
    state.opsWs = ws;

    ws.addEventListener("open", () => {
      el.opsStatusPill.classList.add("connected");
      el.opsStatusText.textContent = "Ops WS Live";
    });

    ws.addEventListener("close", () => {
      el.opsStatusPill.classList.remove("connected");
      el.opsStatusText.textContent = "Ops WS Reconnecting…";
      window.setTimeout(connectOpsWs, 2500);
    });

    ws.addEventListener("message", (evt) => {
      let msg;
      try {
        msg = JSON.parse(evt.data);
      } catch {
        return;
      }

      if (msg.metrics) {
        state.metrics = msg.metrics;
        renderMetrics();
      }

      if (msg.event === "snapshot" && Array.isArray(msg.calls)) {
        for (const call of msg.calls) {
          state.callsBySid.set(call.call_sid, call);
        }
        if (!state.selectedCallSid && msg.calls.length > 0) {
          state.selectedCallSid = msg.calls[0].call_sid;
        }
        renderCallSelector();
        renderSelectedCall();
      } else if (msg.call && msg.call.call_sid) {
        state.callsBySid.set(msg.call.call_sid, msg.call);
        if (!state.selectedCallSid || msg.call.call_sid === state.simCallSid) {
          state.selectedCallSid = msg.call.call_sid;
        }
        renderCallSelector();
        renderSelectedCall();
      }
    });
  }

  function renderMetrics() {
    const m = state.metrics || {};
    el.kpiActiveCalls.textContent = String(m.active_calls ?? 0);
    el.kpiTotalCalls.textContent = `${m.total_calls ?? 0} total sessions`;
    el.kpiTtfb.textContent = m.mean_ttfb_ms != null ? `${m.mean_ttfb_ms} ms` : "—";
    el.kpiBargeIn.textContent =
      m.mean_barge_in_cancel_ms != null ? `${m.mean_barge_in_cancel_ms} ms` : "—";
    el.kpiBargeCount.textContent = `${m.total_barge_ins ?? 0} interruptions handled`;
    el.kpiDtmfP1.textContent = `${m.total_dtmf ?? 0} / ${m.p1_incidents ?? 0}`;
  }

  function renderCallSelector() {
    const calls = Array.from(state.callsBySid.values());
    if (calls.length === 0) {
      el.callSelector.innerHTML = `<option value="">No calls yet</option>`;
      return;
    }
    el.callSelector.innerHTML = calls
      .map((c) => {
        const label = `${c.call_sid} [${c.severity}] (${c.status})`;
        const selected = c.call_sid === state.selectedCallSid ? " selected" : "";
        return `<option value="${escapeHtml(c.call_sid)}"${selected}>${escapeHtml(label)}</option>`;
      })
      .join("");
  }

  function renderSelectedCall() {
    const call = state.selectedCallSid ? state.callsBySid.get(state.selectedCallSid) : null;
    if (!call) {
      el.exportJsonBtn.disabled = true;
      return;
    }
    el.exportJsonBtn.disabled = false;

    // Transcript
    if (call.transcript && call.transcript.length > 0) {
      el.transcriptFeed.innerHTML = call.transcript
        .map((t) => {
          const cls = `turn-card ${t.role}${t.interrupted ? " interrupted" : ""}`;
          const ttfbTag =
            t.ttfb_ms != null ? `<span class="turn-tag">TTFB ${t.ttfb_ms}ms</span>` : "";
          const dtmfTag = t.dtmf_digit
            ? `<span class="turn-tag">DTMF ${escapeHtml(t.dtmf_digit)}</span>`
            : "";
          const intTag = t.interrupted
            ? `<span class="turn-tag interrupt-tag">BARGE-IN TRIMMED${
                t.duration_until_interrupt_ms != null
                  ? ` @ ${t.duration_until_interrupt_ms}ms`
                  : ""
              }</span>`
            : "";
          return `
            <article class="${cls}">
              <div class="turn-meta">
                <span class="turn-role">${escapeHtml(t.role)}</span>
                <span class="mono">${escapeHtml(formatUtcShort(t.timestamp_utc))}</span>
                ${ttfbTag}${dtmfTag}${intTag}
              </div>
              <p class="turn-text">${escapeHtml(t.text || "…")}</p>
            </article>
          `;
        })
        .join("");
      el.transcriptFeed.scrollTop = el.transcriptFeed.scrollHeight;
    } else {
      el.transcriptFeed.innerHTML = `<div class="empty-state"><p>Call <code>${escapeHtml(
        call.call_sid
      )}</code> connected. Send a prompt or DTMF digit to start triage.</p></div>`;
    }

    // Tool Calls
    if (call.tool_calls && call.tool_calls.length > 0) {
      el.toolList.innerHTML = call.tool_calls
        .map((tc) => {
          let detail = "";
          if (tc.tool === "classify_incident") {
            detail = `${tc.severity} • DORA=${tc.dora_major_incident ? "YES" : "NO"}`;
          } else if (tc.tool === "check_service_status") {
            detail = `${tc.service} → ${tc.status}`;
          } else if (tc.tool === "create_incident_ticket") {
            detail = `${tc.ticket_id} (paged)`;
          }
          return `<span class="tool-chip">${escapeHtml(tc.tool)}(${escapeHtml(detail)})</span>`;
        })
        .join("");
    } else {
      el.toolList.innerHTML = `<span class="muted">No tools executed yet.</span>`;
    }

    // Incident Dossier
    const inc = call.incident || {};
    el.dossierSeverity.className = severityBadgeClass(inc.severity);
    el.dossierSeverity.textContent = inc.severity || "UNCLASSIFIED";
    el.dossierTicket.textContent = inc.ticket_id || "—";
    el.dossierCategory.textContent = (inc.category || "unclassified").replaceAll("_", " ");

    if (inc.affected_systems && inc.affected_systems.length > 0) {
      el.dossierSystems.innerHTML = inc.affected_systems
        .map((s) => `<span class="system-chip">${escapeHtml(s)}</span>`)
        .join("");
    } else {
      el.dossierSystems.innerHTML = `<span class="muted">None detected</span>`;
    }

    el.dossierPager.textContent = inc.pager_dispatched
      ? `Dispatched → ${inc.pager_target}`
      : "Standby";

    const dl = inc.deadlines || {};
    if (inc.dora_major_incident) {
      el.complianceBox.classList.add("active");
      el.doraFlagBadge.className = "badge badge-p1";
      el.doraFlagBadge.textContent = "MAJOR INCIDENT";
      el.kpiDoraCard.classList.add("alert");
      el.kpiDoraCountdown.textContent = formatCountdown(dl.dora_initial_4h_deadline_utc);
      el.kpiDoraSub.textContent = `Ticket ${inc.ticket_id || "pending"} • Art. 19(4)(a) active`;
    } else {
      el.complianceBox.classList.remove("active");
      el.doraFlagBadge.className = "badge badge-idle";
      el.doraFlagBadge.textContent = "NOT TRIGGERED";
      el.kpiDoraCard.classList.remove("alert");
      el.kpiDoraCountdown.textContent = "STANDBY";
      el.kpiDoraSub.textContent = "No major incident active";
    }

    el.dlDora4h.textContent = formatUtcShort(dl.dora_initial_4h_deadline_utc);
    el.dlNis224h.textContent = formatUtcShort(dl.nis2_early_warning_24h_deadline_utc);
    el.dlDora72h.textContent = formatUtcShort(dl.dora_intermediate_72h_deadline_utc);
    el.dlDora1m.textContent = formatUtcShort(dl.dora_final_1m_deadline_utc);
    el.dossierDigest.textContent = call.sha256_digest || "—";

    // Wire Log
    const frames = call.protocol_frames || [];
    el.wireFrameCount.textContent = `${frames.length} frames`;
    if (frames.length > 0) {
      el.wireLog.innerHTML = frames
        .slice(-24)
        .map((f) => {
          const arrow = f.direction === "inbound" ? "IN →" : "OUT ←";
          const compact = JSON.stringify(f.payload);
          return `<div class="wire-entry ${escapeHtml(f.direction)}"><span class="wire-dir">${arrow}</span>${escapeHtml(compact)}</div>`;
        })
        .join("");
      el.wireLog.scrollTop = el.wireLog.scrollHeight;
    } else {
      el.wireLog.innerHTML = `<span class="muted">Waiting for WebSocket frames…</span>`;
    }
  }

  function setSimControlsEnabled(connected) {
    state.simConnected = connected;
    el.startCallBtn.disabled = connected;
    el.endCallBtn.disabled = !connected;
    el.promptInput.disabled = !connected;
    el.sendPromptBtn.disabled = !connected;
    el.bargeInBtn.disabled = !connected;
    for (const btn of el.presetBtns) btn.disabled = !connected;
    for (const btn of el.dtmfBtns) btn.disabled = !connected;

    const SpeechRecognitionCtor =
      window.SpeechRecognition || window.webkitSpeechRecognition;
    el.micBtn.disabled = !connected || !SpeechRecognitionCtor;

    if (connected) {
      el.simCallBadge.className = "badge badge-active";
      el.simCallBadge.textContent = "LIVE CALL";
    } else {
      el.simCallBadge.className = "badge badge-idle";
      el.simCallBadge.textContent = "IDLE";
    }
  }

  function speakBrowserTts(text) {
    if (!el.ttsToggle.checked || !("speechSynthesis" in window) || !text) return;
    try {
      window.speechSynthesis.cancel();
      const utter = new SpeechSynthesisUtterance(text);
      utter.rate = 1.06;
      window.speechSynthesis.speak(utter);
    } catch {
      // Ignore browser TTS unavailability in headless mode
    }
  }

  function startSimulatedCall() {
    if (state.simWs) return;
    const randHex = Math.random().toString(16).slice(2, 10).toUpperCase();
    state.simCallSid = `CA_LIVE_${randHex}`;
    state.simSessionId = `VX_RELAY_${randHex}`;
    state.selectedCallSid = state.simCallSid;
    state.simStreamingBuffer = "";

    const ws = new WebSocket(`${wsBaseUrl()}/ws/conversation-relay`);
    state.simWs = ws;

    ws.addEventListener("open", () => {
      setSimControlsEnabled(true);
      el.simCallMeta.textContent = `CallSid: ${state.simCallSid} • SessionId: ${state.simSessionId} • From: +493012345678`;

      // Transmit authentic Twilio ConversationRelay `setup` frame
      ws.send(
        JSON.stringify({
          type: "setup",
          sessionId: state.simSessionId,
          accountSid: "AC00000000000000000000000000000000",
          callSid: state.simCallSid,
          from: "+493012345678",
          to: "+18005550199",
          customParameters: {
            channel: "browser-conversation-relay-simulator",
            compliance: "DORA-NIS2",
          },
        })
      );
    });

    ws.addEventListener("message", (evt) => {
      let frame;
      try {
        frame = JSON.parse(evt.data);
      } catch {
        return;
      }

      if (frame.type === "text") {
        if (!state.simStreamingBuffer) {
          state.simStreamStartedAt = performance.now();
        }
        state.simStreamingBuffer += frame.token || "";
        el.streamingBanner.hidden = false;
        el.streamingPreview.textContent = state.simStreamingBuffer;

        if (frame.last) {
          const finalSpoken = state.simStreamingBuffer.trim();
          state.simStreamingBuffer = "";
          el.streamingBanner.hidden = true;
          speakBrowserTts(finalSpoken);
        }
      } else if (frame.type === "end") {
        state.simStreamingBuffer = "";
        el.streamingBanner.hidden = true;
        el.simCallBadge.className = "badge badge-handed-off";
        el.simCallBadge.textContent = "HANDED OFF";
        el.simCallMeta.textContent = `Session ended by server with handoffData → <Connect action="/twiml/handoff">`;
        ws.close();
      }
    });

    ws.addEventListener("close", () => {
      state.simWs = null;
      state.simStreamingBuffer = "";
      el.streamingBanner.hidden = true;
      setSimControlsEnabled(false);
    });
  }

  function endSimulatedCall() {
    if (state.simWs) {
      state.simWs.close();
    }
    if ("speechSynthesis" in window) {
      try {
        window.speechSynthesis.cancel();
      } catch {
        // noop
      }
    }
  }

  function sendPrompt(text) {
    if (!state.simWs || state.simWs.readyState !== WebSocket.OPEN) return;
    const trimmed = text.trim();
    if (!trimmed) return;

    state.simStreamingBuffer = "";
    state.simWs.send(
      JSON.stringify({
        type: "prompt",
        voicePrompt: trimmed,
        lang: "en-US",
        last: true,
      })
    );
    el.promptInput.value = "";
  }

  function sendBargeInInterrupt() {
    if (!state.simWs || state.simWs.readyState !== WebSocket.OPEN) return;
    if ("speechSynthesis" in window) {
      try {
        window.speechSynthesis.cancel();
      } catch {
        // noop
      }
    }
    const elapsedMs = state.simStreamStartedAt
      ? Math.max(120, Math.round(performance.now() - state.simStreamStartedAt))
      : 420;
    const heardSoFar =
      state.simStreamingBuffer.trim() ||
      "Classified as P1-CRITICAL affecting payments.core.internal...";

    state.simWs.send(
      JSON.stringify({
        type: "interrupt",
        utteranceUntilInterrupt: heardSoFar,
        durationUntilInterruptMs: elapsedMs,
      })
    );
    state.simStreamingBuffer = "";
    el.streamingBanner.hidden = true;
  }

  function sendDtmf(digit) {
    if (!state.simWs || state.simWs.readyState !== WebSocket.OPEN) return;
    state.simWs.send(
      JSON.stringify({
        type: "dtmf",
        digit: String(digit),
      })
    );
  }

  async function loadInspectorTab(tabId) {
    state.activeTab = tabId;
    for (const btn of el.tabBtns) {
      const active = btn.dataset.tab === tabId;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", String(active));
    }

    el.dialogMeta.textContent = "Loading…";
    el.dialogCode.textContent = "";

    try {
      if (tabId === "twiml-cr" || tabId === "twiml-ms") {
        const mode = tabId === "twiml-ms" ? "media-stream" : "conversation-relay";
        const resp = await fetch(`/api/twiml/preview?mode=${mode}`);
        const data = await resp.json();
        el.dialogMeta.textContent = `Webhook: POST ${data.webhook_url} • WebSocket: ${data.ws_url} • Action: ${data.action_url}`;
        el.dialogCode.textContent = data.twiml;
      } else if (tabId === "audit-json") {
        if (!state.selectedCallSid) {
          el.dialogMeta.textContent = "No call selected yet — start a call first.";
          el.dialogCode.textContent = "{}";
          return;
        }
        const resp = await fetch(`/api/calls/${encodeURIComponent(state.selectedCallSid)}/export`);
        const data = await resp.json();
        el.dialogMeta.textContent = `SHA-256 Digest: ${data.verification?.sha256_digest || "—"}`;
        el.dialogCode.textContent = JSON.stringify(data, null, 2);
      }
    } catch (err) {
      el.dialogMeta.textContent = "Error loading inspector payload";
      el.dialogCode.textContent = String(err);
    }
  }

  function openInspector(tabId = "twiml-cr") {
    if (typeof el.dialog.showModal === "function") {
      if (!el.dialog.open) el.dialog.showModal();
    } else {
      el.dialog.setAttribute("open", "");
    }
    loadInspectorTab(tabId);
  }

  // Event wiring
  el.startCallBtn.addEventListener("click", startSimulatedCall);
  el.endCallBtn.addEventListener("click", endSimulatedCall);
  el.bargeInBtn.addEventListener("click", sendBargeInInterrupt);

  el.promptForm.addEventListener("submit", (e) => {
    e.preventDefault();
    sendPrompt(el.promptInput.value);
  });

  for (const btn of el.presetBtns) {
    btn.addEventListener("click", () => {
      const text = PRESETS[btn.dataset.preset];
      if (text) sendPrompt(text);
    });
  }

  for (const btn of el.dtmfBtns) {
    btn.addEventListener("click", () => {
      sendDtmf(btn.dataset.digit);
    });
  }

  el.micBtn.addEventListener("click", () => {
    const SpeechRecognitionCtor =
      window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!SpeechRecognitionCtor) return;
    const rec = new SpeechRecognitionCtor();
    rec.lang = "en-US";
    rec.interimResults = false;
    rec.onresult = (event) => {
      const transcript = event.results?.[0]?.[0]?.transcript;
      if (transcript) sendPrompt(transcript);
    };
    rec.start();
  });

  el.callSelector.addEventListener("change", () => {
    state.selectedCallSid = el.callSelector.value || null;
    renderSelectedCall();
  });

  el.openInspectorBtn.addEventListener("click", () => openInspector("twiml-cr"));
  el.exportJsonBtn.addEventListener("click", () => openInspector("audit-json"));
  el.closeDialogBtn.addEventListener("click", () => el.dialog.close());

  for (const btn of el.tabBtns) {
    btn.addEventListener("click", () => loadInspectorTab(btn.dataset.tab));
  }

  // Live 1-second tick for DORA Art. 19 4-hour regulatory countdown
  window.setInterval(() => {
    const call = state.selectedCallSid ? state.callsBySid.get(state.selectedCallSid) : null;
    const dl = call?.incident?.deadlines?.dora_initial_4h_deadline_utc;
    if (call?.incident?.dora_major_incident && dl) {
      el.kpiDoraCountdown.textContent = formatCountdown(dl);
    }
  }, 1000);

  loadHealth();
  connectOpsWs();
})();
