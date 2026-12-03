"""Headless Chromium Playwright E2E verification & screenshot capture against live IncidentRelay server."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
from playwright.sync_api import sync_playwright


ROOT = Path(__file__).resolve().parent.parent
SCREENSHOTS_DIR = ROOT / "screenshots"


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_for_health(base_url: str, timeout_s: float = 12.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            r = httpx.get(f"{base_url}/health", timeout=1.0)
            if r.status_code == 200 and r.json().get("status") == "ok":
                return
        except Exception:
            pass
        time.sleep(0.2)
    raise RuntimeError(f"Server at {base_url} did not become healthy within {timeout_s}s")


def main() -> int:
    SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    port = _find_free_port()
    base_url = f"http://127.0.0.1:{port}"

    env = dict(os.environ)
    env["TWILIO_VALIDATE_SIGNATURE"] = "false"
    env["LLM_PROVIDER"] = "deterministic"
    env["TOKEN_STREAM_DELAY_MS"] = "75"

    server = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "app.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--log-level",
            "warning",
        ],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    console_errors: list[str] = []
    page_errors: list[str] = []
    failed_requests: list[str] = []

    try:
        _wait_for_health(base_url)

        executable_path = "/usr/bin/chromium" if Path("/usr/bin/chromium").exists() else None

        with sync_playwright() as p:
            launch_kwargs = {
                "headless": True,
                "args": ["--no-sandbox", "--disable-dev-shm-usage"],
            }
            if executable_path:
                launch_kwargs["executable_path"] = executable_path

            browser = p.chromium.launch(**launch_kwargs)
            context = browser.new_context(viewport={"width": 1480, "height": 960})
            page = context.new_page()

            page.on(
                "console",
                lambda msg: console_errors.append(msg.text)
                if msg.type == "error"
                else None,
            )
            page.on("pageerror", lambda err: page_errors.append(str(err)))
            page.on(
                "response",
                lambda resp: failed_requests.append(f"{resp.status} {resp.url}")
                if resp.status >= 400
                else None,
            )

            # 1) Load Ops Console
            page.goto(base_url, wait_until="networkidle")
            page.wait_for_selector("#ops-status-pill.connected", timeout=6000)
            page.wait_for_function(
                "() => document.getElementById('llm-backend-pill').textContent.includes('deterministic')",
                timeout=6000,
            )
            page.screenshot(
                path=str(SCREENSHOTS_DIR / "01_ops_console_ready.png"),
                full_page=True,
            )

            # 2) Start live simulated Twilio ConversationRelay call & send P1 crisis scenario
            page.click("#start-call-btn")
            page.wait_for_function(
                "() => document.getElementById('sim-call-badge').textContent.includes('LIVE CALL')",
                timeout=5000,
            )
            page.click('[data-preset="p1-sepa"]')
            page.wait_for_function(
                "() => document.getElementById('dossier-severity').textContent.includes('P1-CRITICAL')",
                timeout=6000,
            )
            page.wait_for_function(
                "() => document.getElementById('dossier-ticket').textContent.startsWith('INC-')",
                timeout=6000,
            )
            # Wait for turn streaming to finish cleanly before screenshot 2
            page.wait_for_function(
                "() => document.getElementById('streaming-banner').hidden === true && document.querySelectorAll('.turn-card.assistant').length >= 1",
                timeout=8000,
            )
            digest_len = page.evaluate(
                "() => document.getElementById('dossier-digest').textContent.trim().length"
            )
            assert digest_len == 64, f"Expected 64-char SHA-256 digest, got {digest_len}"
            page.screenshot(
                path=str(SCREENSHOTS_DIR / "02_live_call_triage.png"),
                full_page=True,
            )

            # 3) Send escalation update and fire real mid-stream Barge-In interrupt, then DTMF 0
            page.click('[data-preset="db-update"]')
            page.wait_for_function(
                "() => document.getElementById('streaming-banner').hidden === false",
                timeout=5000,
            )
            time.sleep(0.12)
            page.click("#barge-in-btn")
            page.wait_for_function(
                "() => document.getElementById('kpi-barge-count').textContent.includes('1 interruptions')",
                timeout=5000,
            )
            page.click('[data-digit="0"]')
            page.wait_for_function(
                "() => document.getElementById('kpi-dtmf-p1').textContent.startsWith('1 /') && document.getElementById('streaming-banner').hidden === true",
                timeout=8000,
            )
            page.screenshot(
                path=str(SCREENSHOTS_DIR / "03_barge_in_and_dtmf.png"),
                full_page=True,
            )

            # 4) Open Audit JSON + TwiML Inspector <dialog> modal
            page.click("#export-json-btn")
            page.wait_for_selector("#inspector-dialog[open]", timeout=5000)
            page.wait_for_function(
                "() => document.getElementById('dialog-code').textContent.includes('incidentrelay.audit.v1')",
                timeout=5000,
            )
            # Verify ConversationRelay TwiML tab as well
            page.click('[data-tab="twiml-cr"]')
            page.wait_for_function(
                "() => document.getElementById('dialog-code').textContent.includes('<ConversationRelay')",
                timeout=5000,
            )
            page.screenshot(
                path=str(SCREENSHOTS_DIR / "04_evidence_and_twiml_modal.png"),
                full_page=True,
            )

            # Close dialog & test DTMF 9 Human Handoff end-to-end
            page.click("#close-dialog-btn")
            page.click('[data-digit="9"]')
            page.wait_for_function(
                "() => document.getElementById('sim-call-meta').textContent.includes('handoffData')",
                timeout=5000,
            )

            browser.close()

        assert not console_errors, f"Browser console errors: {console_errors}"
        assert not page_errors, f"Uncaught page errors: {page_errors}"
        assert not failed_requests, f"Failed HTTP requests: {failed_requests}"

        screenshots = sorted(SCREENSHOTS_DIR.glob("*.png"))
        assert len(screenshots) == 4, f"Expected 4 screenshots, found {len(screenshots)}"
        print("E2E_VERIFICATION_PASSED")
        print(f"Console errors: 0 | Page errors: 0 | Failed HTTP requests: 0")
        for shot in screenshots:
            print(f"Screenshot: {shot.name} ({shot.stat().st_size} bytes)")
        return 0
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()


if __name__ == "__main__":
    raise SystemExit(main())
