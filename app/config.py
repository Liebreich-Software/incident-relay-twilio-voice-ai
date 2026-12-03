"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    """Runtime settings for IncidentRelay."""

    app_name: str = "IncidentRelay"
    app_version: str = "1.0.0"
    host: str = "0.0.0.0"
    port: int = 8080

    # Twilio configuration
    twilio_auth_token: str = ""
    twilio_validate_signature: bool = False
    twilio_escalation_number: str = ""
    public_base_url: str = ""

    # ConversationRelay TwiML defaults (official Twilio attributes)
    welcome_greeting: str = (
        "IncidentRelay Crisis Operations online. "
        "State your affected system and impact, or press 1 for a critical security breach, "
        "2 for a production outage, or 9 for an on-call human commander."
    )
    tts_provider: str = "ElevenLabs"
    tts_voice: str = "UgBBYS2sOqTuMpoF3BR0"
    transcription_provider: str = "Deepgram"
    speech_model: str = "nova-2-general"
    language: str = "en-US"
    interruptible: bool = True
    dtmf_detection: bool = True
    speech_timeout: str = "auto"

    # LLM provider configuration (auto | gemini | openai | anthropic | deterministic)
    llm_provider: str = "auto"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    anthropic_api_key: str = ""
    anthropic_model: str = "claude-3-5-haiku-latest"
    llm_timeout_seconds: float = 12.0

    # Streaming cadence for deterministic fallback (allows realistic streaming & barge-in testing)
    token_stream_delay_ms: int = 28

    # Demo / Simulator flag
    enable_demo_simulator: bool = True

    @classmethod
    def from_env(cls) -> Settings:
        auth_token = os.getenv("TWILIO_AUTH_TOKEN", "").strip()
        # Default signature validation to True only when an auth token is configured,
        # unless explicitly overridden by TWILIO_VALIDATE_SIGNATURE.
        validate_default = bool(auth_token)
        return cls(
            host=os.getenv("HOST", "0.0.0.0"),
            port=int(os.getenv("PORT", "8080")),
            twilio_auth_token=auth_token,
            twilio_validate_signature=_parse_bool(
                os.getenv("TWILIO_VALIDATE_SIGNATURE"), validate_default
            ),
            twilio_escalation_number=os.getenv("TWILIO_ESCALATION_NUMBER", "").strip(),
            public_base_url=os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/"),
            welcome_greeting=os.getenv(
                "CONVERSATION_RELAY_GREETING", cls.welcome_greeting
            ),
            tts_provider=os.getenv("CONVERSATION_RELAY_TTS_PROVIDER", cls.tts_provider),
            tts_voice=os.getenv("CONVERSATION_RELAY_VOICE", cls.tts_voice),
            transcription_provider=os.getenv(
                "CONVERSATION_RELAY_STT_PROVIDER", cls.transcription_provider
            ),
            speech_model=os.getenv(
                "CONVERSATION_RELAY_SPEECH_MODEL", cls.speech_model
            ),
            language=os.getenv("CONVERSATION_RELAY_LANGUAGE", cls.language),
            interruptible=_parse_bool(os.getenv("CONVERSATION_RELAY_INTERRUPTIBLE"), True),
            dtmf_detection=_parse_bool(os.getenv("CONVERSATION_RELAY_DTMF"), True),
            speech_timeout=os.getenv(
                "CONVERSATION_RELAY_SPEECH_TIMEOUT", cls.speech_timeout
            ),
            llm_provider=os.getenv("LLM_PROVIDER", "auto").strip().lower(),
            gemini_api_key=os.getenv("GEMINI_API_KEY", "").strip(),
            gemini_model=os.getenv("GEMINI_MODEL", cls.gemini_model).strip(),
            openai_api_key=os.getenv("OPENAI_API_KEY", "").strip(),
            openai_model=os.getenv("OPENAI_MODEL", cls.openai_model).strip(),
            anthropic_api_key=os.getenv("ANTHROPIC_API_KEY", "").strip(),
            anthropic_model=os.getenv("ANTHROPIC_MODEL", cls.anthropic_model).strip(),
            llm_timeout_seconds=float(os.getenv("LLM_TIMEOUT_SECONDS", "12.0")),
            token_stream_delay_ms=max(0, int(os.getenv("TOKEN_STREAM_DELAY_MS", "28"))),
            enable_demo_simulator=_parse_bool(
                os.getenv("ENABLE_DEMO_SIMULATOR"), True
            ),
        )

    def resolved_llm_backend(self) -> str:
        """Determine the active LLM backend based on config and available API keys."""
        mode = self.llm_provider
        if mode == "deterministic":
            return "deterministic"
        if mode == "gemini" and self.gemini_api_key:
            return "gemini"
        if mode == "openai" and self.openai_api_key:
            return "openai"
        if mode == "anthropic" and self.anthropic_api_key:
            return "anthropic"
        if mode == "auto":
            if self.gemini_api_key:
                return "gemini"
            if self.openai_api_key:
                return "openai"
            if self.anthropic_api_key:
                return "anthropic"
        return "deterministic"
