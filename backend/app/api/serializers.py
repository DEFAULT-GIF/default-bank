"""Response serializers (consistent JSON representation for the frontend)."""
from __future__ import annotations

from typing import Any

from app.core.utils import iso_z, utcnow
from app.models import (
    AuditLog,
    BackupRecord,
    Device,
    DrTestRecord,
    Incident,
    IncidentAction,
    Organization,
    OrganizationApp,
    RiskAssessment,
    SecurityEvent,
    SessionRecord,
    ThreatIndicator,
    User,
)


def user_out(user: User) -> dict[str, Any]:
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "organization_id": user.organization_id,
        "is_active": user.is_active,
        "mfa_enabled": user.mfa_enabled,
        "last_login_at": iso_z(user.last_login_at),
        "created_at": iso_z(user.created_at),
    }


def organization_out(organization: Organization) -> dict[str, Any]:
    return {
        "id": organization.id,
        "name": organization.name,
        "slug": organization.slug,
        "contact_email": organization.contact_email,
        "status": organization.status,
        "notes": organization.notes,
        "created_at": iso_z(organization.created_at),
        "updated_at": iso_z(organization.updated_at),
        "approved_at": iso_z(organization.approved_at),
        "approved_by": organization.approved_by,
    }


def org_app_out(app: OrganizationApp) -> dict[str, Any]:
    return {
        "id": app.id,
        "organization_id": app.organization_id,
        "name": app.name,
        "slug": app.slug,
        "description": app.description,
        "embed_url": app.embed_url,
        "is_active": app.is_active,
        "has_bundle": bool(app.bundle_sha256),
        "bundle_sha256": app.bundle_sha256,
        "bundle_size_bytes": app.bundle_size_bytes,
        "bundle_file_count": app.bundle_file_count,
        "bundle_uploaded_by": app.bundle_uploaded_by,
        "bundle_uploaded_at": iso_z(app.bundle_uploaded_at),
        "bundle_status": app.bundle_status,
        "bundle_approved_by": app.bundle_approved_by,
        "bundle_approved_at": iso_z(app.bundle_approved_at),
        "bundle_review_note": app.bundle_review_note,
        "bundle_scan_summary": app.bundle_scan_summary or {},
        "is_demo": bool(app.is_demo),
        "created_by": app.created_by,
        "created_at": iso_z(app.created_at),
        "updated_at": iso_z(app.updated_at),
    }


def event_out(event: SecurityEvent) -> dict[str, Any]:
    return {
        "id": event.id,
        "event_id": event.id,
        "timestamp": iso_z(event.timestamp),
        "received_at": iso_z(event.received_at),
        "source_module": event.source_module,
        "category": event.category,
        "severity": event.severity,
        "entity_id": event.entity_id,
        "title": event.title,
        "description": event.description,
        "metadata": event.metadata_ or {},
        "rule_id": event.rule_id,
        "risk_score": event.risk_score,
        "confidence": event.confidence,
        "investigation_status": event.investigation_status,
        "is_synthetic": event.is_synthetic,
        "organization_id": event.organization_id,
        "detection_factors": event.detection_factors or [],
        "created_by": event.created_by,
    }


def assessment_out(assessment: RiskAssessment) -> dict[str, Any]:
    return {
        "id": assessment.id,
        "event_id": assessment.event_id,
        "score": assessment.score,
        "level": assessment.level,
        "confidence": assessment.confidence,
        "factors": assessment.factors or [],
        "rule_ids": assessment.rule_ids or [],
        "is_false_positive": assessment.is_false_positive,
        "feedback_note": assessment.feedback_note,
        "feedback_by": assessment.feedback_by,
        "created_at": iso_z(assessment.created_at),
    }


def action_out(action: IncidentAction) -> dict[str, Any]:
    return {
        "id": action.id,
        "incident_id": action.incident_id,
        "action_type": action.action_type,
        "description": action.description,
        "status": action.status,
        "requested_by": action.requested_by,
        "approved_by": action.approved_by,
        "decision_note": action.decision_note,
        "created_at": iso_z(action.created_at),
        "decided_at": iso_z(action.decided_at),
        "executed_at": iso_z(action.executed_at),
    }


def incident_out(
    incident: Incident,
    *,
    actions: list[IncidentAction] | None = None,
    events: list[SecurityEvent] | None = None,
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": incident.id,
        "incident_number": incident.incident_number,
        "title": incident.title,
        "description": incident.description,
        "classification": incident.classification,
        "severity": incident.severity,
        "status": incident.status,
        "assigned_to": incident.assigned_to,
        "entity_id": incident.entity_id,
        "risk_score": incident.risk_score,
        "organization_id": incident.organization_id,
        "created_at": iso_z(incident.created_at),
        "updated_at": iso_z(incident.updated_at),
        "closed_at": iso_z(incident.closed_at),
        "event_ids": incident.event_ids or [],
        "recommendations": incident.recommendations or [],
        "evidence": incident.evidence or [],
        "actions": [action_out(item) for item in actions] if actions is not None else [],
    }
    if events is not None:
        data["events"] = [event_out(item) for item in events]
    return data


def audit_out(entry: AuditLog) -> dict[str, Any]:
    return {
        "id": entry.id,
        "timestamp": iso_z(entry.timestamp),
        "actor": entry.actor,
        "actor_role": entry.actor_role,
        "action": entry.action,
        "resource_type": entry.resource_type,
        "resource_id": entry.resource_id,
        "details": entry.details or {},
        "ip_address": entry.ip_address,
        "prev_hash": entry.prev_hash,
        "entry_hash": entry.entry_hash,
    }


def indicator_out(indicator: ThreatIndicator) -> dict[str, Any]:
    return {
        "id": indicator.id,
        "indicator_type": indicator.indicator_type,
        "value": indicator.value,
        "source": indicator.source,
        "confidence": indicator.confidence,
        "description": indicator.description,
        "tags": indicator.tags or [],
        "status": indicator.status,
        "created_at": iso_z(indicator.created_at),
        "last_seen_at": iso_z(indicator.last_seen_at),
    }


def device_out(device: Device) -> dict[str, Any]:
    return {
        "id": device.id,
        "device_id": device.device_id,
        "entity_id": device.entity_id,
        "hostname": device.hostname,
        "os_name": device.os_name,
        "trusted": device.trusted,
        "notes": device.notes,
        "registered_at": iso_z(device.registered_at),
        "last_seen_at": iso_z(device.last_seen_at),
    }


def session_out(session: SessionRecord) -> dict[str, Any]:
    return {
        "id": session.id,
        "user_id": session.user_id,
        "ip_address": session.ip_address,
        "user_agent": session.user_agent,
        "created_at": iso_z(session.created_at),
        "expires_at": iso_z(session.expires_at),
        "revoked_at": iso_z(session.revoked_at),
        "last_seen_at": iso_z(session.last_seen_at),
        "active": session.revoked_at is None and session.expires_at >= utcnow(),
    }


def backup_out(record: BackupRecord) -> dict[str, Any]:
    return {
        "id": record.id,
        "label": record.label,
        "filename": record.filename,
        "status": record.status,
        "size_bytes": record.size_bytes,
        "sha256": record.sha256,
        "notes": record.notes,
        "created_by": record.created_by,
        "started_at": iso_z(record.started_at),
        "completed_at": iso_z(record.completed_at),
        "restore_tested_at": iso_z(record.restore_tested_at),
        "restore_result": record.restore_result,
    }


def dr_out(record: DrTestRecord) -> dict[str, Any]:
    return {
        "id": record.id,
        "test_name": record.test_name,
        "result": record.result,
        "rto_minutes": record.rto_minutes,
        "notes": record.notes,
        "performed_by": record.performed_by,
        "performed_at": iso_z(record.performed_at),
    }
