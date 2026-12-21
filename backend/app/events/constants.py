"""Shared constants for the event pipeline and all modules."""
from __future__ import annotations

MODULES = (
    "identity",
    "phishing",
    "transaction",
    "integrity",
    "api_security",
    "network",
    "endpoint",
    "intelligence",
    "risk",
    "response",
    "audit",
    "recovery",
)

SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}

INVESTIGATION_STATUSES = ("new", "triaging", "investigating", "escalated", "closed")

EVENT_CATEGORIES = {
    "identity": (
        "login_success",
        "login_failure",
        "mfa_event",
        "device_registration",
        "session_event",
        "privilege_change",
    ),
    "phishing": (
        "url_analysis",
        "message_report",
        "domain_impersonation",
        "threat_report",
    ),
    "transaction": ("transaction", "beneficiary_change"),
    "integrity": ("config_change", "file_change", "dependency_report"),
    "api_security": (
        "api_request",
        "auth_failure",
        "rate_anomaly",
        "input_validation",
        "api_probe",
    ),
    "network": ("connection", "traffic_volume", "dns_query"),
    "endpoint": ("process_start", "device_health", "endpoint_integrity"),
    "intelligence": ("indicator", "correlation", "intel_record", "artifact_analysis"),
    "risk": ("assessment",),
    "response": ("incident",),
    "audit": ("audit_event",),
    "recovery": ("health_check",),
}

ROLES = ("admin", "analyst", "auditor", "viewer")
ORG_ROLES = ("org_admin", "org_analyst", "org_viewer")
ORG_STATUSES = ("pending", "active", "suspended", "rejected")

ROLE_DESCRIPTIONS = {
    "admin": "Full control, user management and approval of consequential actions.",
    "analyst": "Ingest events, run scenarios, triage incidents and request actions.",
    "auditor": "Read-only access to events, risks, incidents and the audit trail.",
    "viewer": "Read-only access to the security operations console data.",
    "org_admin": "Organization portal administrator: manage own organization users.",
    "org_analyst": "Organization portal analyst: ingest and view own organization events.",
    "org_viewer": "Organization portal viewer: read-only access to own organization data.",
}

INCIDENT_STATUSES = ("open", "triaged", "investigating", "contained", "resolved", "closed")
INCIDENT_CLASSIFICATIONS = (
    "account_compromise",
    "phishing_campaign",
    "payment_fraud",
    "malware",
    "configuration_incident",
    "api_abuse",
    "network_anomaly",
    "policy_violation",
    "other",
)
