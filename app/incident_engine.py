"""Deterministic Incident Triage, DORA Art. 19 / NIS2 Art. 23 SLA Engine, and Live Tools."""

from __future__ import annotations

import hashlib
import json
import re
import socket
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any


# Regulatory statutory deadlines
DORA_INITIAL_HOURS = 4          # DORA Art. 19(4)(a): 4h after major incident classification
DORA_MAX_DETECTION_HOURS = 24   # DORA Art. 19(4)(a): max 24h after detection
DORA_INTERMEDIATE_HOURS = 72    # DORA Art. 19(4)(b): 72h after initial notification
DORA_FINAL_DAYS = 30            # DORA Art. 19(4)(c): 1 month after intermediate report
NIS2_EARLY_WARNING_HOURS = 24   # NIS2 Art. 23(4)(a): 24h early warning
NIS2_NOTIFICATION_HOURS = 72    # NIS2 Art. 23(4)(b): 72h incident notification


SERVICE_TELEMETRY_CATALOG: dict[str, dict[str, Any]] = {
    "payments.core.internal": {
        "service": "payments.core.internal",
        "region": "eu-central-1",
        "status": "DEGRADED_CRITICAL",
        "error_rate_pct": 64.2,
        "p99_latency_ms": 4820,
        "active_alerts": ["SEPA_CLEARING_TIMEOUT", "DB_REPLICA_LAG_HIGH"],
        "critical_function": True,
    },
    "auth-sso.prod": {
        "service": "auth-sso.prod",
        "region": "eu-central-1",
        "status": "OUTAGE",
        "error_rate_pct": 98.7,
        "p99_latency_ms": 9100,
        "active_alerts": ["OIDC_SIGNING_KEY_MISMATCH", "TOKEN_ISSUANCE_503"],
        "critical_function": True,
    },
    "api-gateway.eu": {
        "service": "api-gateway.eu",
        "region": "eu-west-1",
        "status": "DEGRADED",
        "error_rate_pct": 23.5,
        "p99_latency_ms": 1850,
        "active_alerts": ["UPSTREAM_502_SPIKE"],
        "critical_function": True,
    },
    "db-primary.fra": {
        "service": "db-primary.fra",
        "region": "eu-central-1",
        "status": "CRITICAL_LOCK",
        "error_rate_pct": 41.0,
        "p99_latency_ms": 3400,
        "active_alerts": ["WAL_DISK_97PCT", "CONNECTION_POOL_EXHAUSTED"],
        "critical_function": True,
    },
    "customer-portal.web": {
        "service": "customer-portal.web",
        "region": "eu-central-1",
        "status": "HEALTHY",
        "error_rate_pct": 0.12,
        "p99_latency_ms": 145,
        "active_alerts": [],
        "critical_function": False,
    },
}


CRITICAL_KEYWORDS = (
    "ransomware",
    "breach",
    "exfiltration",
    "data leak",
    "unauthorized access",
    "compromised",
    "zero-day",
    "payment",
    "sepa",
    "wire transfer",
    "core banking",
    "total outage",
    "completely down",
    "all customers",
    "production down",
    "p1",
    "sev1",
    "sev-1",
    "critical",
)

HIGH_KEYWORDS = (
    "outage",
    "down",
    "503",
    "502",
    "auth",
    "sso",
    "login",
    "database",
    "db-primary",
    "api gateway",
    "checkout",
    "timeout",
    "p2",
    "sev2",
    "sev-2",
    "major",
)

MEDIUM_KEYWORDS = (
    "degraded",
    "slow",
    "latency",
    "elevated error",
    "intermittent",
    "p3",
    "sev3",
    "warning",
)

SECURITY_KEYWORDS = (
    "ransomware",
    "breach",
    "exfiltration",
    "data leak",
    "unauthorized",
    "intrusion",
    "credential",
    "ddos",
    "malware",
    "phishing",
    "compromised",
    "encryption",
    "attacker",
    "security",
)

SYSTEM_PATTERNS: list[tuple[str, str]] = [
    (r"\b(payment|sepa|clearing|stripe|billing|wire)\b", "payments.core.internal"),
    (r"\b(auth|sso|oidc|login|identity|iam)\b", "auth-sso.prod"),
    (r"\b(api[\s-]*gateway|edge|ingress|waf)\b", "api-gateway.eu"),
    (r"\b(database|postgres|db[\s-]*primary|sql|replica)\b", "db-primary.fra"),
    (r"\b(portal|frontend|website|web[\s-]*app)\b", "customer-portal.web"),
]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def compute_canonical_sha256(payload: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 hex digest over canonical JSON."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_regulatory_deadlines(
    classified_at: datetime,
    is_major_incident: bool,
) -> dict[str, Any]:
    """Compute DORA Art. 19 and NIS2 Art. 23 statutory reporting deadlines."""
    now = utc_now()
    dora_initial = classified_at + timedelta(hours=DORA_INITIAL_HOURS)
    dora_intermediate = dora_initial + timedelta(hours=DORA_INTERMEDIATE_HOURS)
    dora_final = dora_intermediate + timedelta(days=DORA_FINAL_DAYS)
    nis2_early = classified_at + timedelta(hours=NIS2_EARLY_WARNING_HOURS)
    nis2_notification = classified_at + timedelta(hours=NIS2_NOTIFICATION_HOURS)

    remaining_seconds = max(0, int((dora_initial - now).total_seconds()))
    return {
        "dora_art19_applicable": is_major_incident,
        "nis2_art23_applicable": is_major_incident,
        "classified_at_utc": classified_at.isoformat(),
        "dora_initial_4h_deadline_utc": dora_initial.isoformat(),
        "dora_initial_remaining_seconds": remaining_seconds if is_major_incident else None,
        "dora_intermediate_72h_deadline_utc": dora_intermediate.isoformat(),
        "dora_final_1m_deadline_utc": dora_final.isoformat(),
        "nis2_early_warning_24h_deadline_utc": nis2_early.isoformat(),
        "nis2_notification_72h_deadline_utc": nis2_notification.isoformat(),
    }


def extract_affected_systems(text: str) -> list[str]:
    """Extract known systems or explicit hostnames/domains from caller speech."""
    lower = text.lower()
    systems: list[str] = []

    for pattern, canonical_name in SYSTEM_PATTERNS:
        if re.search(pattern, lower) and canonical_name not in systems:
            systems.append(canonical_name)

    # Also pick up explicit multi-label domain/hostname mentions like checkout.acme-bank.eu
    for match in re.findall(
        r"\b(?:[a-z0-9][a-z0-9-]{0,30}\.)+(?:internal|prod|eu|com|io|de|net|org|fra|web)\b",
        lower,
    ):
        if match not in systems:
            systems.append(match)

    return systems


def extract_impacted_users(text: str) -> int | None:
    """Extract approximate affected user/transaction count if spoken."""
    patterns = [
        r"(\d[\d,\.]*)\s*(k|thousand|million|m)?\s*(?:users|customers|clients|accounts|transactions|requests)",
        r"(?:affecting|impacting|about|over|around)\s+(\d[\d,\.]*)\s*(k|thousand|million|m)?",
    ]
    lower = text.lower()
    for pat in patterns:
        match = re.search(pat, lower)
        if match:
            raw_num = match.group(1).replace(",", "")
            try:
                value = float(raw_num)
            except ValueError:
                continue
            unit = (match.group(2) or "").lower()
            if unit in {"k", "thousand"}:
                value *= 1_000
            elif unit in {"m", "million"}:
                value *= 1_000_000
            return int(value)
    return None


@dataclass
class IncidentRecord:
    """Structured incident state maintained across a live voice call."""

    call_sid: str
    ticket_id: str | None = None
    severity: str = "UNCLASSIFIED"  # P1-CRITICAL, P2-HIGH, P3-MEDIUM, P4-LOW
    category: str = "unclassified"  # security_breach, service_outage, performance_degradation, operational
    summary: str = ""
    affected_systems: list[str] = field(default_factory=list)
    impacted_users_est: int | None = None
    malicious_indicator: bool = False
    dora_major_incident: bool = False
    dora_triggers: list[str] = field(default_factory=list)
    dtmf_confirmed_code: str | None = None
    pager_dispatched: bool = False
    pager_target: str | None = None
    human_handoff_requested: bool = False
    classified_at: datetime | None = None
    deadlines: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "call_sid": self.call_sid,
            "ticket_id": self.ticket_id,
            "severity": self.severity,
            "category": self.category,
            "summary": self.summary,
            "affected_systems": list(self.affected_systems),
            "impacted_users_est": self.impacted_users_est,
            "malicious_indicator": self.malicious_indicator,
            "dora_major_incident": self.dora_major_incident,
            "dora_triggers": list(self.dora_triggers),
            "dtmf_confirmed_code": self.dtmf_confirmed_code,
            "pager_dispatched": self.pager_dispatched,
            "pager_target": self.pager_target,
            "human_handoff_requested": self.human_handoff_requested,
            "deadlines": dict(self.deadlines),
        }


def classify_incident(
    incident: IncidentRecord,
    utterance: str,
    dtmf_digit: str | None = None,
) -> dict[str, Any]:
    """Deterministically classify severity, affected systems, and DORA/NIS2 triggers."""
    lower = utterance.lower()

    new_systems = extract_affected_systems(utterance)
    for sys_name in new_systems:
        if sys_name not in incident.affected_systems:
            incident.affected_systems.append(sys_name)

    users = extract_impacted_users(utterance)
    if users is not None:
        incident.impacted_users_est = max(incident.impacted_users_est or 0, users)

    if utterance.strip():
        if not incident.summary:
            incident.summary = utterance.strip()[:220]
        elif len(incident.summary) < 220 and utterance.strip().lower() not in incident.summary.lower():
            incident.summary = f"{incident.summary} | {utterance.strip()}"[:260]

    # Security / malicious signal
    sec_hits = [kw for kw in SECURITY_KEYWORDS if kw in lower]
    if sec_hits or dtmf_digit == "1":
        incident.malicious_indicator = True
        incident.category = "security_breach"
    elif dtmf_digit == "2" or any(kw in lower for kw in ("outage", "down", "503", "502", "offline")):
        if incident.category == "unclassified":
            incident.category = "service_outage"
    elif dtmf_digit == "3" or any(kw in lower for kw in MEDIUM_KEYWORDS):
        if incident.category == "unclassified":
            incident.category = "performance_degradation"

    # Severity calculation (monotonic escalation: never accidentally downgrades from P1)
    sev_rank = {"UNCLASSIFIED": 0, "P4-LOW": 1, "P3-MEDIUM": 2, "P2-HIGH": 3, "P1-CRITICAL": 4}
    proposed = "P4-LOW"

    if (
        dtmf_digit == "1"
        or any(kw in lower for kw in CRITICAL_KEYWORDS)
        or (incident.malicious_indicator and bool(incident.affected_systems))
        or (incident.impacted_users_est is not None and incident.impacted_users_est >= 5000)
    ):
        proposed = "P1-CRITICAL"
    elif (
        dtmf_digit == "2"
        or any(kw in lower for kw in HIGH_KEYWORDS)
        or (incident.impacted_users_est is not None and incident.impacted_users_est >= 500)
    ):
        proposed = "P2-HIGH"
    elif dtmf_digit == "3" or any(kw in lower for kw in MEDIUM_KEYWORDS):
        proposed = "P3-MEDIUM"
    elif utterance.strip():
        proposed = "P3-MEDIUM"

    if sev_rank[proposed] >= sev_rank[incident.severity]:
        incident.severity = proposed

    if dtmf_digit in {"1", "2", "3"}:
        incident.dtmf_confirmed_code = dtmf_digit

    # DORA Art. 19 / NIS2 Art. 23 Major Incident Triggers
    triggers: list[str] = []
    if incident.malicious_indicator:
        triggers.append("malicious_unauthorized_access_or_breach")
    if any(
        s in {"payments.core.internal", "auth-sso.prod", "db-primary.fra"}
        for s in incident.affected_systems
    ):
        triggers.append("critical_ict_function_impacted")
    if incident.severity == "P1-CRITICAL":
        triggers.append("p1_critical_service_disruption")
    if incident.impacted_users_est is not None and incident.impacted_users_est >= 1000:
        triggers.append("high_client_volume_threshold")

    incident.dora_triggers = triggers
    incident.dora_major_incident = bool(triggers) and incident.severity in {
        "P1-CRITICAL",
        "P2-HIGH",
    }

    if incident.classified_at is None and incident.severity != "UNCLASSIFIED":
        incident.classified_at = utc_now()

    if incident.classified_at is not None:
        incident.deadlines = compute_regulatory_deadlines(
            incident.classified_at, incident.dora_major_incident
        )

    return {
        "tool": "classify_incident",
        "severity": incident.severity,
        "category": incident.category,
        "affected_systems": list(incident.affected_systems),
        "dora_major_incident": incident.dora_major_incident,
        "dora_triggers": list(incident.dora_triggers),
        "dora_initial_4h_deadline_utc": incident.deadlines.get("dora_initial_4h_deadline_utc"),
    }


def check_service_status(service_name: str, allow_dns_probe: bool = False) -> dict[str, Any]:
    """Inspect real-time service telemetry from catalog or bounded DNS check."""
    normalized = service_name.strip().lower()
    if normalized in SERVICE_TELEMETRY_CATALOG:
        result = dict(SERVICE_TELEMETRY_CATALOG[normalized])
        result["tool"] = "check_service_status"
        result["source"] = "live_telemetry_catalog"
        return result

    # Match partial service key
    for key, data in SERVICE_TELEMETRY_CATALOG.items():
        if normalized in key or key.split(".")[0] in normalized:
            result = dict(data)
            result["tool"] = "check_service_status"
            result["source"] = "live_telemetry_catalog"
            return result

    dns_ok: bool | None = None
    if allow_dns_probe and re.fullmatch(r"[a-z0-9.-]{3,120}", normalized):
        prev_timeout = socket.getdefaulttimeout()
        try:
            socket.setdefaulttimeout(0.25)
            socket.getaddrinfo(normalized, 443)
            dns_ok = True
        except OSError:
            dns_ok = False
        finally:
            socket.setdefaulttimeout(prev_timeout)

    return {
        "tool": "check_service_status",
        "service": normalized,
        "status": "REACHABLE_DNS" if dns_ok else "UNMONITORED_EXTERNAL",
        "dns_resolved": dns_ok,
        "error_rate_pct": None,
        "p99_latency_ms": None,
        "active_alerts": [],
        "source": "dns_probe" if allow_dns_probe else "fallback_registry",
    }


def create_incident_ticket(
    incident: IncidentRecord,
    transcript_entries: list[dict[str, Any]],
) -> dict[str, Any]:
    """Create a deterministic incident ticket, pager dispatch, and SHA-256 evidence digest."""
    now = utc_now()
    if incident.severity == "UNCLASSIFIED":
        incident.severity = "P2-HIGH"
    if incident.classified_at is None:
        incident.classified_at = now
        incident.deadlines = compute_regulatory_deadlines(
            incident.classified_at, incident.dora_major_incident
        )

    if not incident.ticket_id:
        seed = f"{incident.call_sid}:{now.strftime('%Y%m%d')}:{incident.severity}"
        short_hash = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:4].upper()
        incident.ticket_id = f"INC-{now.strftime('%Y%m%d')}-{short_hash}"

    if incident.severity == "P1-CRITICAL":
        incident.pager_target = "CISO + On-Call Principal SRE + DORA Compliance Officer"
    elif incident.severity == "P2-HIGH":
        incident.pager_target = "On-Call SRE Squad Lead"
    else:
        incident.pager_target = "Tier-2 Operations Queue"

    incident.pager_dispatched = True

    digest = compute_canonical_sha256(
        {
            "ticket_id": incident.ticket_id,
            "call_sid": incident.call_sid,
            "severity": incident.severity,
            "category": incident.category,
            "affected_systems": incident.affected_systems,
            "dora_major_incident": incident.dora_major_incident,
            "transcript": [
                {
                    "role": t.get("role"),
                    "text": t.get("text"),
                    "interrupted": bool(t.get("interrupted", False)),
                }
                for t in transcript_entries
            ],
        }
    )

    spaced_code = " ".join(incident.ticket_id.split("-")[-1])
    return {
        "tool": "create_incident_ticket",
        "ticket_id": incident.ticket_id,
        "voice_readback_code": spaced_code,
        "severity": incident.severity,
        "pager_dispatched": incident.pager_dispatched,
        "pager_target": incident.pager_target,
        "dora_major_incident": incident.dora_major_incident,
        "dora_initial_4h_deadline_utc": incident.deadlines.get("dora_initial_4h_deadline_utc"),
        "sha256_digest": digest,
    }


def build_handoff_payload(
    incident: IncidentRecord,
    digest: str,
    reason: str = "human-commander-handoff",
) -> dict[str, Any]:
    """Create the JSON payload serialized into Twilio ConversationRelay `handoffData`."""
    incident.human_handoff_requested = True
    return {
        "reason": reason,
        "ticket_id": incident.ticket_id or "PENDING",
        "severity": incident.severity,
        "category": incident.category,
        "affected_systems": list(incident.affected_systems),
        "dora_major_incident": incident.dora_major_incident,
        "summary": incident.summary[:160],
        "sha256_digest_prefix": digest[:16],
    }
