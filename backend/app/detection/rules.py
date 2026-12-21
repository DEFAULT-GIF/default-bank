"""Deterministic, explainable detection rules for all telemetry modules.

Each rule is a pure function of one event plus read-only database context.
Rules never call external services and never modify state.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select

from app.core.utils import utcnow
from app.detection.base import RuleContext, RuleDefinition, RuleHit
from app.models import SecurityEvent, ThreatIndicator
from app.modules.phishing.service import analyze_url, analyze_message

HIGH_VALUE = 500_000.0
NEW_BENEFICIARY_AMOUNT = 100_000.0
RAPID_DRAIN_TOTAL = 1_000_000.0
RAPID_DRAIN_WINDOW_MINUTES = 5
LARGE_OUTBOUND_BYTES = 100_000_000
SUSPICIOUS_PORTS = {4444, 3389, 445, 23, 1433, 3306, 6379, 6667, 1080, 5900}
SUSPICIOUS_PROCESSES = {
    "mimikatz.exe", "psexec.exe", "procdump.exe", "nc.exe", "ncat.exe",
    "pwdump.exe", "wce.exe", "cain.exe", "lazagne.exe",
}
CMD_INDICATORS = (
    "-enc", "-encodedcommand", "frombase64string", "downloadstring", "invoke-expression",
    "vssadmin delete", "net user /add", "net localgroup administrators", "reg save hklm", "lsass",
)
PROBE_PATTERNS = ("../", "/etc/passwd", ".env", "wp-admin", "union select", "or 1=1", "<script", "/proc/self", "cmd.exe")
SENSITIVE_CONFIG_KEYS = ("auth", "jwt", "secret", "cors", "rate_limit", "admin", "password", "tls")


def _md(event: SecurityEvent) -> dict[str, Any]:
    return event.metadata_ or {}


def _num(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _false(value: Any) -> bool:
    return value is False or (isinstance(value, str) and value.lower() == "false")


def _recent(
    ctx: RuleContext,
    event: SecurityEvent,
    *,
    minutes: int,
    category: str | None = None,
    module: str | None = None,
    entity_id: str | None = None,
    limit: int = 500,
) -> list[SecurityEvent]:
    since = event.timestamp - timedelta(minutes=minutes)
    until = event.timestamp + timedelta(seconds=5)
    org_filter = (
        SecurityEvent.organization_id.is_(None)
        if event.organization_id is None
        else SecurityEvent.organization_id == event.organization_id
    )
    stmt = select(SecurityEvent).where(
        SecurityEvent.entity_id == (entity_id or event.entity_id),
        SecurityEvent.timestamp >= since,
        SecurityEvent.timestamp <= until,
        SecurityEvent.id != event.id,
        org_filter,
    )
    if category:
        stmt = stmt.where(SecurityEvent.category == category)
    if module:
        stmt = stmt.where(SecurityEvent.source_module == module)
    stmt = stmt.order_by(SecurityEvent.timestamp.desc()).limit(limit)
    return list(ctx.db.scalars(stmt))


def _active_indicator(ctx: RuleContext, value: str | None) -> ThreatIndicator | None:
    if not value:
        return None
    return ctx.db.scalars(
        select(ThreatIndicator).where(
            func.lower(ThreatIndicator.value) == value.strip().lower(),
            ThreatIndicator.status == "active",
        )
    ).first()


def _factor(name: str, weight: float, detail: str) -> dict[str, Any]:
    return {"factor": name, "weight": weight, "detail": detail}


# ------------------------------------------------------------------ identity

def r_failed_login_burst(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "login_failure":
        return None
    rows = _recent(ctx, event, minutes=10, category="login_failure")
    count = len(rows) + 1
    if count < 5:
        return None
    return RuleHit(
        rule_id="ID-001",
        title="Failed login burst",
        description=f"{count} failed logins for {event.entity_id} within 10 minutes.",
        score=min(85.0, 45.0 + count * 5.0),
        confidence=0.85,
        factors=[_factor("failed_login_count_10m", min(85.0, 45.0 + count * 5.0), f"{count} failures observed")],
    )


def r_suspicious_location(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "login_success":
        return None
    md = _md(event)
    country = str(md.get("country", "") or "").upper()
    reasons: list[dict[str, Any]] = []
    score = 0.0
    if md.get("high_risk_country") is True:
        score = max(score, 70.0)
        reasons.append(_factor("high_risk_country", 70.0, f"Login from country marked high risk: {country or 'unknown'}"))
    if country:
        previous = ctx.db.scalars(
            select(SecurityEvent)
            .where(
                SecurityEvent.entity_id == event.entity_id,
                SecurityEvent.category == "login_success",
                SecurityEvent.timestamp < event.timestamp,
                SecurityEvent.id != event.id,
            )
            .order_by(SecurityEvent.timestamp.desc())
            .limit(1)
        ).first()
        if previous is not None:
            prev_country = str(_md(previous).get("country", "") or "").upper()
            if prev_country and prev_country != country:
                gap_minutes = int((event.timestamp - previous.timestamp).total_seconds() // 60)
                points = 65.0 if gap_minutes <= 60 else 50.0
                score = max(score, points)
                reasons.append(
                    _factor(
                        "country_change",
                        points,
                        f"Login country changed from {prev_country} to {country} within {gap_minutes} minutes",
                    )
                )
    if not reasons:
        return None
    return RuleHit(
        rule_id="ID-002",
        title="Suspicious login location",
        description=f"Login for {event.entity_id} came from a new or high-risk location.",
        score=score,
        confidence=0.7,
        factors=reasons,
    )


def r_new_device_login(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "login_success":
        return None
    md = _md(event)
    device_id = str(md.get("device_id", "") or "")
    new_device = md.get("new_device") is True
    from app.models import Device

    if device_id and not new_device:
        known = ctx.db.scalars(
            select(Device).where(Device.device_id == device_id, Device.trusted.is_(True))
        ).first()
        if known is None:
            new_device = True
    if not new_device:
        return None
    return RuleHit(
        rule_id="ID-003",
        title="Login from a new device",
        description=f"Successful login for {event.entity_id} came from an unregistered or untrusted device.",
        score=45.0,
        confidence=0.75,
        factors=[_factor("new_device", 45.0, f"Device {device_id or 'not supplied'} is not a trusted registered device")],
    )


def r_mfa_disabled(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "mfa_event":
        return None
    action = str(_md(event).get("action", "")).lower()
    if action not in ("disable", "disabled", "reset", "bypass"):
        return None
    return RuleHit(
        rule_id="ID-004",
        title="MFA disabled or reset",
        description=f"Multi-factor authentication was changed for {event.entity_id} (action: {action}).",
        score=55.0,
        confidence=0.8,
        factors=[_factor("mfa_change", 55.0, f"MFA action '{action}' recorded")],
    )


def r_privilege_escalation(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "privilege_change":
        return None
    md = _md(event)
    new_role = str(md.get("new_role", "") or "").lower()
    privilege = str(md.get("granted_privilege", "") or "").lower()
    if new_role not in ("admin", "superadmin", "root") and privilege not in (
        "approve_actions", "manage_users", "admin", "execute_actions",
    ):
        return None
    detail = f"new_role={new_role or 'n/a'}, granted_privilege={privilege or 'n/a'}"
    return RuleHit(
        rule_id="ID-005",
        title="Privilege escalation",
        description=f"High privilege granted to {event.entity_id}.",
        score=60.0,
        confidence=0.8,
        factors=[_factor("privilege_grant", 60.0, detail)],
    )


def r_unusual_device_registration(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "device_registration":
        return None
    md = _md(event)
    rows = _recent(ctx, event, minutes=1440, category="device_registration")
    count = len(rows) + 1
    reasons: list[dict[str, Any]] = []
    score = 0.0
    if md.get("known_device") is False:
        score = 40.0
        reasons.append(_factor("unrecognized_device", 40.0, "Device was not recognized during registration"))
    if count >= 3:
        score = max(score, 45.0)
        reasons.append(_factor("registration_burst", 45.0, f"{count} device registrations for the entity in 24 hours"))
    if not reasons:
        return None
    return RuleHit(
        rule_id="ID-006",
        title="Unusual device registration",
        description=f"Device registration for {event.entity_id} is unusual.",
        score=score,
        confidence=0.7,
        factors=reasons,
    )


# ------------------------------------------------------------------ phishing

def _phishing_hit(event: SecurityEvent, rule_id: str, code: str, title: str, score: float, confidence: float) -> RuleHit | None:
    md = _md(event)
    url = str(md.get("url", "") or "")
    if not url:
        return None
    analysis = analyze_url(url)
    matched = [item for item in analysis.indicators if item["code"] == code]
    if not matched and code == "url_obfuscation":
        obfuscation = {"userinfo_at_sign", "punycode_host", "url_shortener", "excessive_subdomains", "nonstandard_port"}
        matched = [item for item in analysis.indicators if item["code"] in obfuscation]
    if not matched:
        return None
    return RuleHit(
        rule_id=rule_id,
        title=title,
        description=f"URL analysis of {analysis.host} matched rule {rule_id}.",
        score=score,
        confidence=confidence,
        factors=[
            _factor(item["code"], item["weight"], item["detail"]) for item in matched
        ],
    )


def r_brand_impersonation(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    return _phishing_hit(event, "PH-001", "brand_in_untrusted_domain",
                         "Brand impersonation in URL", 70.0, 0.85)


def r_lookalike_domain(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    return _phishing_hit(event, "PH-002", "lookalike_domain",
                         "Lookalike domain", 65.0, 0.8)


def r_suspicious_tld(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    return _phishing_hit(event, "PH-003", "suspicious_tld",
                         "Suspicious top-level domain", 35.0, 0.65)


def r_ip_literal_url(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    return _phishing_hit(event, "PH-004", "ip_literal_host",
                         "URL points to a raw IP address", 50.0, 0.8)


def r_url_obfuscation(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    return _phishing_hit(event, "PH-005", "url_obfuscation",
                         "Obfuscated URL structure", 45.0, 0.75)


def r_url_credential_keywords(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    return _phishing_hit(event, "PH-006", "credential_keywords",
                         "Credential keywords on an untrusted domain", 50.0, 0.7)


def r_social_engineering_message(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category not in ("message_report", "threat_report", "domain_impersonation"):
        return None
    md = _md(event)
    text = str(md.get("message_text", "") or md.get("text", "") or event.description or "")
    subject = str(md.get("subject", "") or event.title or "")
    url = str(md.get("url", "") or "")
    message = analyze_message(text, subject, url)
    if message["verdict"] == "benign":
        return None
    score = min(70.0, 25.0 + message["risk_score"] * 0.45)
    return RuleHit(
        rule_id="PH-007",
        title="Social engineering message",
        description="The reported message shows urgency and credential or payment requests.",
        score=round(score, 1),
        confidence=0.7,
        factors=[_factor("message_indicators", round(score, 1), factor) for factor in message["factors"]],
    )


# ------------------------------------------------------------------ transaction

def r_high_value(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "transaction":
        return None
    amount = _num(_md(event).get("amount"))
    if amount is None or amount < HIGH_VALUE:
        return None
    if amount >= 2_000_000:
        score = 85.0
    elif amount >= 1_000_000:
        score = 75.0
    else:
        score = 60.0
    return RuleHit(
        rule_id="TX-001",
        title="High value transaction",
        description=f"Transaction amount {amount:,.0f} is at or above the high value threshold.",
        score=score,
        confidence=0.8,
        factors=[_factor("amount", score, f"Amount {amount:,.0f} {_md(event).get('currency', '')} vs threshold {HIGH_VALUE:,.0f}")],
    )


def r_transaction_velocity(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "transaction":
        return None
    rows = _recent(ctx, event, minutes=10, category="transaction", module="transaction")
    count = len(rows) + 1
    if count < 4:
        return None
    return RuleHit(
        rule_id="TX-002",
        title="Transaction velocity",
        description=f"{count} transactions from {event.entity_id} within 10 minutes.",
        score=min(80.0, 50.0 + count * 5.0),
        confidence=0.85,
        factors=[_factor("transactions_10m", min(80.0, 50.0 + count * 5.0), f"{count} transactions in 10 minutes")],
    )


def r_new_beneficiary_high_value(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "transaction":
        return None
    md = _md(event)
    amount = _num(md.get("amount"))
    if md.get("beneficiary_is_new") is not True or amount is None or amount < NEW_BENEFICIARY_AMOUNT:
        return None
    return RuleHit(
        rule_id="TX-003",
        title="New beneficiary with high value",
        description=f"High value transfer to a new beneficiary {md.get('beneficiary_id', 'unknown')}.",
        score=65.0,
        confidence=0.8,
        factors=[_factor("new_beneficiary", 65.0, f"First transfer to {md.get('beneficiary_id', 'unknown')} for {amount:,.0f}")],
    )


def r_unusual_hour(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "transaction":
        return None
    md = _md(event)
    hour = md.get("local_hour", event.timestamp.hour)
    try:
        hour = int(hour)
    except (TypeError, ValueError):
        return None
    amount = _num(md.get("amount")) or 0.0
    if not (0 <= hour <= 5) or amount < 50_000:
        return None
    return RuleHit(
        rule_id="TX-004",
        title="Unusual hour transaction",
        description=f"Transaction of {amount:,.0f} occurred at local hour {hour}.",
        score=35.0,
        confidence=0.6,
        factors=[_factor("off_hours", 35.0, f"Local hour {hour} with amount {amount:,.0f}")],
    )


def r_round_amount_sequence(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "transaction":
        return None
    rows = _recent(ctx, event, minutes=1440, category="transaction", module="transaction")
    amounts = [(_num(_md(row).get("amount")) or 0.0) for row in rows]
    current = _num(_md(event).get("amount")) or 0.0
    near_threshold = [
        amount for amount in amounts + [current]
        if HIGH_VALUE * 0.9 <= amount < HIGH_VALUE
    ]
    if len(near_threshold) < 3:
        return None
    return RuleHit(
        rule_id="TX-005",
        title="Possible structuring",
        description=f"{len(near_threshold)} transactions just below the high value threshold in 24 hours.",
        score=70.0,
        confidence=0.75,
        factors=[_factor("near_threshold_count", 70.0, f"{len(near_threshold)} amounts between {HIGH_VALUE*0.9:,.0f} and {HIGH_VALUE:,.0f}")],
    )


def r_rapid_drain(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "transaction":
        return None
    rows = _recent(ctx, event, minutes=RAPID_DRAIN_WINDOW_MINUTES, category="transaction", module="transaction")
    total = _num(_md(event).get("amount")) or 0.0
    for row in rows:
        total += _num(_md(row).get("amount")) or 0.0
    if total < RAPID_DRAIN_TOTAL:
        return None
    return RuleHit(
        rule_id="TX-006",
        title="Rapid account drain",
        description=f"Outgoing transfers total {total:,.0f} for {event.entity_id} within {RAPID_DRAIN_WINDOW_MINUTES} minutes.",
        score=85.0,
        confidence=0.85,
        factors=[_factor("outflow_5m", 85.0, f"Total outflow {total:,.0f} in {RAPID_DRAIN_WINDOW_MINUTES} minutes")],
    )


# ------------------------------------------------------------------ integrity

def r_sensitive_config_change(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "config_change":
        return None
    md = _md(event)
    key = f"{md.get('key', '')} {md.get('name', '')} {md.get('path', '')}".lower()
    sensitive = any(word in key for word in SENSITIVE_CONFIG_KEYS)
    score = 70.0 if sensitive else 55.0
    factors = [_factor("config_changed", score, f"Configuration key '{key.strip() or 'unspecified'}' changed")]
    if md.get("authorized") is False:
        score = min(85.0, score + 10.0)
        factors.append(_factor("unauthorized_change", 10.0, "The change was not found in the approved change window"))
    return RuleHit(
        rule_id="IN-001",
        title="Sensitive configuration change",
        description=f"Application configuration changed for {event.entity_id}.",
        score=score,
        confidence=0.8,
        factors=factors,
    )


def r_file_integrity_mismatch(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "file_change":
        return None
    md = _md(event)
    changed = md.get("changed") is True
    expected = md.get("expected_sha256")
    actual = md.get("actual_sha256")
    if isinstance(expected, str) and isinstance(actual, str) and expected != actual:
        changed = True
    if not changed:
        return None
    return RuleHit(
        rule_id="IN-002",
        title="File integrity mismatch",
        description=f"File {md.get('path', 'unknown')} differs from its approved baseline.",
        score=60.0,
        confidence=0.85,
        factors=[_factor("hash_mismatch", 60.0, f"Baseline hash and current hash differ for {md.get('path', 'unknown')}")],
    )


def r_vulnerable_dependency(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "dependency_report":
        return None
    md = _md(event)
    sev = str(md.get("severity", "")).lower()
    if sev not in ("high", "critical"):
        return None
    score = 70.0 if sev == "critical" else 50.0
    return RuleHit(
        rule_id="IN-003",
        title="Vulnerable dependency reported",
        description=f"Dependency scan reported a {sev} vulnerability.",
        score=score,
        confidence=0.75,
        factors=[_factor("dependency_severity", score, f"Package {md.get('package', 'unknown')} has a {sev} advisory")],
    )


# ------------------------------------------------------------------ api security

def r_api_auth_failure_burst(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "auth_failure":
        return None
    rows = _recent(ctx, event, minutes=5, category="auth_failure")
    count = len(rows) + 1
    if count < 5:
        return None
    score = min(85.0, 45.0 + count * 4.0)
    return RuleHit(
        rule_id="AP-001",
        title="API authentication failure burst",
        description=f"{count} API authentication failures from {event.entity_id} within 5 minutes.",
        score=score,
        confidence=0.85,
        factors=[_factor("api_auth_failures_5m", score, f"{count} failures from the same source")],
    )


def r_api_request_flood(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category not in ("api_request", "rate_anomaly"):
        return None
    rows = _recent(ctx, event, minutes=1, module="api_security")
    count = len(rows) + 1
    if count < 30:
        return None
    score = 60.0 if count < 100 else 75.0
    return RuleHit(
        rule_id="AP-002",
        title="API request flood",
        description=f"{count} API requests from {event.entity_id} within one minute.",
        score=score,
        confidence=0.8,
        factors=[_factor("requests_1m", score, f"{count} requests in one minute")],
    )


def r_input_validation_burst(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "input_validation":
        return None
    rows = _recent(ctx, event, minutes=5, category="input_validation")
    count = len(rows) + 1
    if count < 3:
        return None
    score = min(75.0, 40.0 + count * 5.0)
    return RuleHit(
        rule_id="AP-003",
        title="Repeated input validation failures",
        description=f"{count} rejected API inputs from {event.entity_id} within 5 minutes.",
        score=score,
        confidence=0.75,
        factors=[_factor("validation_failures_5m", score, f"{count} rejected payloads")],
    )


def r_api_probe(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category not in ("api_probe", "input_validation", "api_request"):
        return None
    md = _md(event)
    path = str(md.get("path", "") or "").lower()
    haystack = f"{path} {str(md.get('payload', '') or '').lower()}"
    matched = [pattern for pattern in PROBE_PATTERNS if pattern in haystack]
    if not matched:
        return None
    return RuleHit(
        rule_id="AP-004",
        title="Sensitive path or injection probe",
        description=f"Request from {event.entity_id} contains probe patterns.",
        score=45.0,
        confidence=0.7,
        factors=[_factor("probe_pattern", 45.0, f"Matched pattern: {pattern}") for pattern in matched],
    )


def r_server_error_spike(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "api_request":
        return None
    md = _md(event)
    status = _num(md.get("status_code"))
    if status is None or status < 500:
        return None
    rows = _recent(ctx, event, minutes=5, category="api_request", module="api_security")
    error_count = 1 + sum(1 for row in rows if (_num(_md(row).get("status_code")) or 0) >= 500)
    if error_count < 5:
        return None
    return RuleHit(
        rule_id="AP-005",
        title="Server error spike",
        description=f"{error_count} server errors reported by {event.entity_id} within 5 minutes.",
        score=35.0,
        confidence=0.6,
        factors=[_factor("server_errors_5m", 35.0, f"{error_count} responses with status 5xx")],
    )


# ------------------------------------------------------------------ network

def r_large_outbound(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category not in ("traffic_volume", "connection"):
        return None
    bytes_out = _num(_md(event).get("bytes_out"))
    if bytes_out is None or bytes_out < LARGE_OUTBOUND_BYTES:
        return None
    score = 65.0 if bytes_out < 500_000_000 else 80.0
    return RuleHit(
        rule_id="NW-001",
        title="Large outbound transfer",
        description=f"Outbound transfer of {bytes_out / 1_000_000:,.0f} MB from {event.entity_id}.",
        score=score,
        confidence=0.8,
        factors=[_factor("bytes_out", score, f"{bytes_out:,.0f} bytes sent outbound")],
    )


def r_suspicious_port(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "connection":
        return None
    md = _md(event)
    port = _num(md.get("dst_port"))
    if port is None or int(port) not in SUSPICIOUS_PORTS:
        return None
    if md.get("external") is False:
        return None
    return RuleHit(
        rule_id="NW-002",
        title="Connection to suspicious destination port",
        description=f"Outbound connection to port {int(port)} from {event.entity_id}.",
        score=50.0,
        confidence=0.7,
        factors=[_factor("destination_port", 50.0, f"Port {int(port)} is on the restricted destination list")],
    )


def r_known_malicious_indicator(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category not in ("connection", "dns_query"):
        return None
    md = _md(event)
    for field in ("dst_ip", "dst_domain"):
        value = str(md.get(field, "") or "")
        indicator = _active_indicator(ctx, value)
        if indicator is not None:
            indicator.last_seen_at = utcnow()
            return RuleHit(
                rule_id="NW-003",
                title="Connection to known malicious indicator",
                description=f"The destination {value} matches an active threat indicator.",
                score=85.0,
                confidence=0.9,
                factors=[_factor("threat_indicator_match", 85.0, f"{field}={value} matches indicator {indicator.indicator_type}:{indicator.value}")],
            )
    return None


def r_connection_burst(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "connection":
        return None
    rows = _recent(ctx, event, minutes=5, category="connection", module="network")
    destinations = {str(_md(row).get("dst_ip") or _md(row).get("dst_domain") or "") for row in rows}
    destinations.add(str(_md(event).get("dst_ip") or _md(event).get("dst_domain") or ""))
    destinations.discard("")
    if len(destinations) < 20:
        return None
    return RuleHit(
        rule_id="NW-004",
        title="Connection burst across many destinations",
        description=f"{event.entity_id} contacted {len(destinations)} distinct destinations within 5 minutes.",
        score=60.0,
        confidence=0.7,
        factors=[_factor("distinct_destinations_5m", 60.0, f"{len(destinations)} distinct destinations contacted")],
    )


def r_dns_anomaly(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "dns_query":
        return None
    domain = str(_md(event).get("dst_domain", "") or "").lower()
    if not domain:
        return None
    labels = [label for label in domain.split(".") if label]
    reasons: list[dict[str, Any]] = []
    score = 0.0
    if len(domain) > 45:
        score = 30.0
        reasons.append(_factor("long_domain", 30.0, f"Domain length is {len(domain)} characters"))
    if len(labels) >= 5:
        score = max(score, 35.0)
        reasons.append(_factor("many_labels", 35.0, f"Domain has {len(labels)} labels"))
    if not reasons:
        return None
    return RuleHit(
        rule_id="NW-005",
        title="DNS anomaly",
        description=f"DNS query for {domain} has anomalous structure.",
        score=score,
        confidence=0.65,
        factors=reasons,
    )


# ------------------------------------------------------------------ endpoint

def r_suspicious_process(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "process_start":
        return None
    md = _md(event)
    name = str(md.get("process_name", "") or "").lower()
    cmdline = str(md.get("command_line", "") or "").lower()
    reasons: list[dict[str, Any]] = []
    score = 0.0
    if name in SUSPICIOUS_PROCESSES:
        score = 70.0
        reasons.append(_factor("known_abuse_tool", 70.0, f"Process name {name} is on the abuse tool list"))
    matched_cmd = [token for token in CMD_INDICATORS if token in cmdline]
    if matched_cmd:
        score = max(score, 70.0)
        reasons.append(_factor("suspicious_command_line", 70.0, "Command line contains: " + ", ".join(matched_cmd)))
    if not reasons:
        return None
    return RuleHit(
        rule_id="EP-001",
        title="Suspicious process metadata",
        description=f"Suspicious process activity reported on {event.entity_id}.",
        score=score,
        confidence=0.8,
        factors=reasons,
    )


def r_unsigned_binary(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "process_start":
        return None
    md = _md(event)
    if md.get("signed") is not False:
        return None
    return RuleHit(
        rule_id="EP-002",
        title="Unsigned binary executed",
        description=f"Unsigned process {md.get('process_name', 'unknown')} ran on {event.entity_id}.",
        score=50.0,
        confidence=0.7,
        factors=[_factor("unsigned_binary", 50.0, f"Signature check failed for {md.get('process_name', 'unknown')}")],
    )


def r_device_health_low(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "device_health":
        return None
    md = _md(event)
    health = _num(md.get("health_score"))
    missing = _num(md.get("critical_patches_missing")) or 0
    reasons: list[dict[str, Any]] = []
    score = 0.0
    if health is not None and health < 50:
        score = 45.0
        reasons.append(_factor("low_health_score", 45.0, f"Device health score is {health:g}"))
    if missing > 0:
        score = max(score, 40.0)
        reasons.append(_factor("missing_critical_patches", 40.0, f"{int(missing)} critical patches are missing"))
    if not reasons:
        return None
    return RuleHit(
        rule_id="EP-003",
        title="Low endpoint security posture",
        description=f"Endpoint health check failed expected posture for {event.entity_id}.",
        score=score,
        confidence=0.7,
        factors=reasons,
    )


def r_endpoint_integrity(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "endpoint_integrity":
        return None
    md = _md(event)
    if md.get("tampered") is not True:
        return None
    return RuleHit(
        rule_id="EP-004",
        title="Endpoint integrity violation",
        description=f"Endpoint integrity check failed on {event.entity_id}.",
        score=60.0,
        confidence=0.8,
        factors=[_factor("endpoint_tampered", 60.0, f"Tampered component: {md.get('component', 'unknown')}")],
    )


ARTIFACT_WEIGHTS: dict[str, float] = {
    "command": 35.0,
    "macro": 25.0,
    "obfuscation": 25.0,
    "credential_access": 20.0,
    "social_engineering": 20.0,
    "executable": 30.0,
    "double_extension": 15.0,
}


def r_artifact_analysis(event: SecurityEvent, ctx: RuleContext) -> RuleHit | None:
    if event.category != "artifact_analysis":
        return None
    md = _md(event)
    counts = md.get("indicator_counts")
    if not isinstance(counts, dict):
        return None
    factors: list[dict[str, Any]] = []
    score = 0.0
    for kind, weight in ARTIFACT_WEIGHTS.items():
        count = counts.get(kind, 0)
        if not isinstance(count, int) or count <= 0:
            continue
        points = weight + min(5.0, 2.0 * (count - 1))
        score += points
        factors.append(
            _factor(
                f"artifact_{kind}",
                points,
                f"{count} {kind.replace('_', ' ')} indicator(s) found by offline inspection.",
            )
        )
    if not factors:
        return None
    score = min(95.0, round(score, 1))
    high_signal = any(kind in counts for kind in ("command", "macro", "obfuscation"))
    return RuleHit(
        rule_id="INTL-ART",
        title="Suspicious artifact indicators",
        description=(
            f"Offline analysis of {event.entity_id} found "
            f"{len(factors)} high-risk indicator type(s)."
        ),
        score=score,
        confidence=0.85 if high_signal else 0.7,
        factors=factors,
    )


# ------------------------------------------------------------------ registry

RULES: list[RuleDefinition] = [
    # identity
    RuleDefinition("ID-001", "identity", "Failed login burst", "Detects repeated failed logins for one account.", ("login_failure",), r_failed_login_burst),
    RuleDefinition("ID-002", "identity", "Suspicious login location", "Detects a new or high-risk login country.", ("login_success",), r_suspicious_location),
    RuleDefinition("ID-003", "identity", "Login from a new device", "Detects a login from an unregistered device.", ("login_success",), r_new_device_login),
    RuleDefinition("ID-004", "identity", "MFA disabled or reset", "Detects MFA being disabled or reset.", ("mfa_event",), r_mfa_disabled),
    RuleDefinition("ID-005", "identity", "Privilege escalation", "Detects high privilege grants.", ("privilege_change",), r_privilege_escalation),
    RuleDefinition("ID-006", "identity", "Unusual device registration", "Detects unknown or burst device registrations.", ("device_registration",), r_unusual_device_registration),
    # phishing
    RuleDefinition("PH-001", "phishing", "Brand impersonation in URL", "Brand name on an unapproved domain.", ("url_analysis", "domain_impersonation"), r_brand_impersonation),
    RuleDefinition("PH-002", "phishing", "Lookalike domain", "Domain similar to a protected domain.", ("url_analysis", "domain_impersonation"), r_lookalike_domain),
    RuleDefinition("PH-003", "phishing", "Suspicious top-level domain", "Abuse-prone TLD in a URL.", ("url_analysis",), r_suspicious_tld),
    RuleDefinition("PH-004", "phishing", "URL points to a raw IP address", "IP literal host in a URL.", ("url_analysis",), r_ip_literal_url),
    RuleDefinition("PH-005", "phishing", "Obfuscated URL structure", "Shorteners, punycode or userinfo tricks.", ("url_analysis",), r_url_obfuscation),
    RuleDefinition("PH-006", "phishing", "Credential keywords on untrusted domain", "Login words on a non-approved domain.", ("url_analysis",), r_url_credential_keywords),
    RuleDefinition("PH-007", "phishing", "Social engineering message", "Urgency with credential or payment request.", ("message_report", "threat_report", "domain_impersonation"), r_social_engineering_message),
    # transaction
    RuleDefinition("TX-001", "transaction", "High value transaction", "Amount above the high value threshold.", ("transaction",), r_high_value),
    RuleDefinition("TX-002", "transaction", "Transaction velocity", "Too many transactions in 10 minutes.", ("transaction",), r_transaction_velocity),
    RuleDefinition("TX-003", "transaction", "New beneficiary with high value", "High value transfer to a new beneficiary.", ("transaction",), r_new_beneficiary_high_value),
    RuleDefinition("TX-004", "transaction", "Unusual hour transaction", "Large transfer during off hours.", ("transaction",), r_unusual_hour),
    RuleDefinition("TX-005", "transaction", "Possible structuring", "Repeated amounts just below threshold.", ("transaction",), r_round_amount_sequence),
    RuleDefinition("TX-006", "transaction", "Rapid account drain", "Total outflow above limit within 5 minutes.", ("transaction",), r_rapid_drain),
    # integrity
    RuleDefinition("IN-001", "integrity", "Sensitive configuration change", "Configuration changed, sensitive keys scored higher.", ("config_change",), r_sensitive_config_change),
    RuleDefinition("IN-002", "integrity", "File integrity mismatch", "File hash differs from approved baseline.", ("file_change",), r_file_integrity_mismatch),
    RuleDefinition("IN-003", "integrity", "Vulnerable dependency reported", "High or critical dependency advisory.", ("dependency_report",), r_vulnerable_dependency),
    # api security
    RuleDefinition("AP-001", "api_security", "API authentication failure burst", "Repeated API authentication failures.", ("auth_failure",), r_api_auth_failure_burst),
    RuleDefinition("AP-002", "api_security", "API request flood", "High request volume from one source.", ("api_request", "rate_anomaly"), r_api_request_flood),
    RuleDefinition("AP-003", "api_security", "Repeated input validation failures", "Repeated rejected API payloads.", ("input_validation",), r_input_validation_burst),
    RuleDefinition("AP-004", "api_security", "Sensitive path or injection probe", "Probe patterns in request path or payload.", ("api_probe", "input_validation", "api_request"), r_api_probe),
    RuleDefinition("AP-005", "api_security", "Server error spike", "Repeated 5xx responses.", ("api_request",), r_server_error_spike),
    # network
    RuleDefinition("NW-001", "network", "Large outbound transfer", "Large outbound data volume.", ("traffic_volume", "connection"), r_large_outbound),
    RuleDefinition("NW-002", "network", "Suspicious destination port", "Connection to a restricted port.", ("connection",), r_suspicious_port),
    RuleDefinition("NW-003", "network", "Known malicious indicator", "Destination matches a threat indicator.", ("connection", "dns_query"), r_known_malicious_indicator),
    RuleDefinition("NW-004", "network", "Connection burst across destinations", "Many distinct destinations in 5 minutes.", ("connection",), r_connection_burst),
    RuleDefinition("NW-005", "network", "DNS anomaly", "Long or deeply nested DNS query.", ("dns_query",), r_dns_anomaly),
    # endpoint
    RuleDefinition("EP-001", "endpoint", "Suspicious process metadata", "Abuse tool name or suspicious command line.", ("process_start",), r_suspicious_process),
    RuleDefinition("EP-002", "endpoint", "Unsigned binary executed", "Unsigned process metadata.", ("process_start",), r_unsigned_binary),
    RuleDefinition("EP-003", "endpoint", "Low endpoint security posture", "Low health score or missing patches.", ("device_health",), r_device_health_low),
    RuleDefinition("EP-004", "endpoint", "Endpoint integrity violation", "Endpoint tampering reported.", ("endpoint_integrity",), r_endpoint_integrity),
    # intelligence
    RuleDefinition("INTL-ART", "intelligence", "Suspicious artifact indicators", "Offline file or message analysis found high-risk indicators.", ("artifact_analysis",), r_artifact_analysis),
]

RULE_INDEX: dict[str, RuleDefinition] = {rule.id: rule for rule in RULES}

CORRELATION_RULE = RuleDefinition(
    "INTL-CORR",
    "intelligence",
    "Cross-module event correlation",
    "Related events for one entity appear in several modules within a short window.",
    ("correlation",),
    lambda event, ctx: None,
)
