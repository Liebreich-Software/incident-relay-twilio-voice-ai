"""Unit tests for Incident Classification, DORA Art. 19 / NIS2 Art. 23 SLA math, and SHA-256 Digest."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.incident_engine import (
    IncidentRecord,
    build_handoff_payload,
    check_service_status,
    classify_incident,
    compute_canonical_sha256,
    compute_regulatory_deadlines,
    create_incident_ticket,
    extract_affected_systems,
    extract_impacted_users,
)


def test_classify_p1_ransomware_sepa_triggers_dora_major_incident() -> None:
    inc = IncidentRecord(call_sid="CA_INC_1")
    res = classify_incident(
        inc,
        "Urgent: payments.core.internal is rejecting SEPA clearing with ransomware affecting 18,000 customers.",
    )
    assert res["severity"] == "P1-CRITICAL"
    assert inc.category == "security_breach"
    assert "payments.core.internal" in inc.affected_systems
    assert inc.impacted_users_est == 18000
    assert inc.malicious_indicator is True
    assert inc.dora_major_incident is True
    assert "malicious_unauthorized_access_or_breach" in inc.dora_triggers
    assert inc.deadlines["dora_art19_applicable"] is True


def test_classify_p2_sso_outage() -> None:
    inc = IncidentRecord(call_sid="CA_INC_2")
    classify_incident(inc, "auth-sso.prod is returning 503 errors affecting 1,200 users.")
    assert inc.severity == "P2-HIGH"
    assert inc.category == "service_outage"
    assert "auth-sso.prod" in inc.affected_systems
    assert inc.impacted_users_est == 1200
    assert inc.dora_major_incident is True


def test_classify_p3_degraded_non_critical_not_dora_major() -> None:
    inc = IncidentRecord(call_sid="CA_INC_3")
    classify_incident(inc, "customer-portal.web is slightly slow with intermittent latency.")
    assert inc.severity == "P3-MEDIUM"
    assert inc.category == "performance_degradation"
    assert inc.dora_major_incident is False


def test_severity_escalation_is_monotonic_never_downgrades() -> None:
    inc = IncidentRecord(call_sid="CA_INC_4")
    classify_incident(inc, "Suspected ransomware on payments.core.internal")
    assert inc.severity == "P1-CRITICAL"
    classify_incident(inc, "Just a minor intermittent warning on customer-portal.web")
    assert inc.severity == "P1-CRITICAL"


def test_dtmf_override_forces_p1_and_records_code() -> None:
    inc = IncidentRecord(call_sid="CA_INC_5")
    classify_incident(inc, "DTMF 1 security breach", dtmf_digit="1")
    assert inc.severity == "P1-CRITICAL"
    assert inc.dtmf_confirmed_code == "1"
    assert inc.malicious_indicator is True
    assert inc.dora_major_incident is True


def test_regulatory_deadlines_exact_statutory_math() -> None:
    classified = datetime(2026, 12, 3, 10, 0, 0, tzinfo=timezone.utc)
    dl = compute_regulatory_deadlines(classified, is_major_incident=True)

    assert dl["dora_initial_4h_deadline_utc"] == (classified + timedelta(hours=4)).isoformat()
    assert dl["dora_intermediate_72h_deadline_utc"] == (classified + timedelta(hours=76)).isoformat()
    assert dl["dora_final_1m_deadline_utc"] == (
        classified + timedelta(hours=76, days=30)
    ).isoformat()
    assert dl["nis2_early_warning_24h_deadline_utc"] == (
        classified + timedelta(hours=24)
    ).isoformat()
    assert dl["nis2_notification_72h_deadline_utc"] == (
        classified + timedelta(hours=72)
    ).isoformat()


def test_extract_affected_systems_catalog_and_external_domains() -> None:
    systems = extract_affected_systems(
        "Our postgres database and checkout.acme-bank.eu plus api gateway are failing."
    )
    assert "db-primary.fra" in systems
    assert "api-gateway.eu" in systems
    assert "checkout.acme-bank.eu" in systems


def test_extract_impacted_users_units() -> None:
    assert extract_impacted_users("affecting 4.5k customers right now") == 4500
    assert extract_impacted_users("about 2 million transactions blocked") == 2_000_000
    assert extract_impacted_users("150 accounts locked") == 150
    assert extract_impacted_users("no numbers mentioned") is None


def test_check_service_status_catalog_and_fallback() -> None:
    res = check_service_status("payments.core.internal")
    assert res["status"] == "DEGRADED_CRITICAL"
    assert res["error_rate_pct"] == 64.2
    assert "SEPA_CLEARING_TIMEOUT" in res["active_alerts"]

    partial = check_service_status("auth-sso")
    assert partial["service"] == "auth-sso.prod"
    assert partial["status"] == "OUTAGE"

    unknown = check_service_status("mystery.external.invalid", allow_dns_probe=False)
    assert unknown["status"] == "UNMONITORED_EXTERNAL"


def test_create_incident_ticket_and_pager_routing() -> None:
    inc = IncidentRecord(call_sid="CA_TKT_1")
    classify_incident(inc, "Ransomware on payments.core.internal affecting 10,000 users")
    transcript = [{"role": "caller", "text": "Ransomware on payments.core.internal", "interrupted": False}]

    ticket = create_incident_ticket(inc, transcript)
    assert ticket["ticket_id"].startswith("INC-")
    assert len(ticket["voice_readback_code"].split()) == 4
    assert ticket["pager_dispatched"] is True
    assert "CISO" in ticket["pager_target"]
    assert len(ticket["sha256_digest"]) == 64


def test_canonical_sha256_determinism_and_tamper_sensitivity() -> None:
    a = compute_canonical_sha256({"b": 2, "a": [1, 2, 3]})
    b = compute_canonical_sha256({"a": [1, 2, 3], "b": 2})
    c = compute_canonical_sha256({"a": [1, 2, 4], "b": 2})
    assert a == b
    assert a != c


def test_build_handoff_payload_sets_flag_and_digest_prefix() -> None:
    inc = IncidentRecord(call_sid="CA_HO_1", ticket_id="INC-20261203-AA11", severity="P1-CRITICAL")
    payload = build_handoff_payload(inc, "0123456789abcdef" * 4)
    assert inc.human_handoff_requested is True
    assert payload["reason"] == "human-commander-handoff"
    assert payload["ticket_id"] == "INC-20261203-AA11"
    assert payload["sha256_digest_prefix"] == "0123456789abcdef"
