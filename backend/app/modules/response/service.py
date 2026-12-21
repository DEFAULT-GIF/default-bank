"""Incident management and human-approved response actions."""
from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.utils import iso_z, utcnow
from app.events.constants import SEVERITY_RANK, SEVERITIES
from app.models import Incident, IncidentAction, SecurityEvent

CLASSIFICATION_BY_MODULE = {
    "identity": "account_compromise",
    "phishing": "phishing_campaign",
    "transaction": "payment_fraud",
    "integrity": "configuration_incident",
    "api_security": "api_abuse",
    "network": "network_anomaly",
    "endpoint": "malware",
    "intelligence": "other",
}

RECOMMENDATIONS_BY_MODULE = {
    "identity": [
        "Force a password reset for the affected account after identity verification.",
        "Review active sessions and revoke untrusted devices.",
        "Contact the account holder through a verified channel.",
    ],
    "phishing": [
        "Do not open the reported links. Analysis is offline only.",
        "Add the verified malicious domain to the block list.",
        "Warn users and update the awareness bulletin.",
    ],
    "transaction": [
        "Ask the fraud operations team to review and hold the affected transfers.",
        "Contact the account holder through a verified channel.",
        "Preserve the transaction records as evidence for the investigation.",
    ],
    "integrity": [
        "Compare the changed configuration with the approved baseline.",
        "Revert unauthorized changes after a four-eyes review.",
        "Review access logs for the change window.",
    ],
    "api_security": [
        "Apply rate limits to the source address at the API gateway.",
        "Review authentication logs for the source address.",
        "Confirm that input validation is active on the targeted endpoint.",
    ],
    "network": [
        "Check the destination against threat intelligence records.",
        "Capture flow records and preserve them as evidence.",
        "Confirm with the network team whether the flow is expected.",
    ],
    "endpoint": [
        "Isolate the device from the network only after human approval.",
        "Collect volatile evidence for analysis before cleanup.",
        "Run a full antivirus scan on the device.",
    ],
    "intelligence": [
        "Open a cross-module investigation for the entity.",
        "Collect the correlated events as evidence.",
        "Assign an analyst to the incident.",
    ],
}

CONSEQUENTIAL_ACTION_NOTE = (
    "Simulation only: DEFAULT BANK records the decision and never changes real accounts, "
    "networks or devices."
)


def _next_incident_number(db: Session) -> str:
    prefix = f"INC-{utcnow().strftime('%Y%m%d')}-"
    count = db.scalar(select(func.count()).select_from(Incident).where(Incident.incident_number.like(prefix + "%"))) or 0
    candidate = f"{prefix}{count + 1:04d}"
    while db.scalars(select(Incident).where(Incident.incident_number == candidate)).first() is not None:
        count += 1
        candidate = f"{prefix}{count + 1:04d}"
    return candidate


def recommendations_for(module: str) -> list[str]:
    return list(RECOMMENDATIONS_BY_MODULE.get(module, ["Assign an analyst to review the event."]))


def classification_for(module: str) -> str:
    return CLASSIFICATION_BY_MODULE.get(module, "other")


def create_incident(
    db: Session,
    *,
    title: str,
    description: str,
    severity: str,
    classification: str,
    entity_id: str,
    event_ids: list[str],
    risk_score: float,
    recommendations: list[str],
    evidence: list[dict[str, Any]],
    organization_id: str | None = None,
) -> Incident:
    incident = Incident(
        organization_id=organization_id,
        incident_number=_next_incident_number(db),
        title=title,
        description=description,
        severity=severity,
        classification=classification,
        entity_id=entity_id,
        status="open",
        risk_score=risk_score,
        event_ids=event_ids,
        recommendations=recommendations,
        evidence=evidence,
    )
    db.add(incident)
    db.flush()
    return incident


def handle_event_incident(db: Session, event: SecurityEvent) -> Incident | None:
    """Auto-create or update an incident for a high-risk event."""
    settings = get_settings()
    if event.risk_score < settings.incident_auto_threshold:
        return None
    cutoff = utcnow() - timedelta(minutes=30)
    open_statuses = ("open", "triaged", "investigating", "contained")
    org_filter = (
        Incident.organization_id.is_(None)
        if event.organization_id is None
        else Incident.organization_id == event.organization_id
    )
    existing = db.scalars(
        select(Incident)
        .where(
            Incident.entity_id == event.entity_id,
            Incident.status.in_(open_statuses),
            Incident.updated_at >= cutoff,
            org_filter,
        )
        .order_by(Incident.updated_at.desc())
        .limit(1)
    ).first()

    evidence_item = {
        "event_id": event.id,
        "title": event.title,
        "category": event.category,
        "source_module": event.source_module,
        "risk_score": event.risk_score,
        "rule_id": event.rule_id,
        "timestamp": iso_z(event.timestamp),
        "is_synthetic": event.is_synthetic,
    }
    if existing is not None:
        if event.id not in existing.event_ids:
            existing.event_ids = [*existing.event_ids, event.id][-100:]
            existing.evidence = [*existing.evidence, evidence_item][-100:]
        existing.risk_score = max(existing.risk_score, event.risk_score)
        if SEVERITY_RANK.get(event.severity, 0) > SEVERITY_RANK.get(existing.severity, 0):
            existing.severity = SEVERITIES[SEVERITY_RANK[event.severity]]
        for rec in recommendations_for(event.source_module):
            if rec not in existing.recommendations:
                existing.recommendations = [*existing.recommendations, rec]
        existing.updated_at = utcnow()
        db.flush()
        return existing

    incident = create_incident(
        db,
        title=event.title or f"High risk {event.source_module} event",
        description=event.description or event.title,
        severity=event.severity,
        classification=classification_for(event.source_module),
        entity_id=event.entity_id,
        event_ids=[event.id],
        risk_score=event.risk_score,
        recommendations=recommendations_for(event.source_module),
        evidence=[evidence_item],
        organization_id=event.organization_id,
    )
    return incident


def request_action(db: Session, incident: Incident, *, action_type: str, description: str, actor: str) -> IncidentAction:
    action = IncidentAction(
        incident_id=incident.id,
        action_type=action_type,
        description=description,
        status="pending_approval",
        requested_by=actor,
    )
    db.add(action)
    db.flush()
    return action


def decide_action(db: Session, action: IncidentAction, *, approve: bool, note: str, approver: str) -> IncidentAction:
    if action.status != "pending_approval":
        raise ValueError("Action is not waiting for approval.")
    action.status = "approved" if approve else "rejected"
    action.approved_by = approver
    action.decision_note = note
    action.decided_at = utcnow()
    db.flush()
    return action


def execute_action(db: Session, action: IncidentAction, *, executor: str) -> IncidentAction:
    if action.status != "approved":
        raise ValueError("Only approved actions can be executed.")
    action.status = "executed"
    action.executed_at = utcnow()
    db.flush()
    return action
