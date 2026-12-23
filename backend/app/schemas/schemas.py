"""Pydantic request schemas (input validation at the API boundary)."""
from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from app.core.config import get_settings
from app.services.org_apps import normalize_embed_url
from app.events.constants import (
    EVENT_CATEGORIES,
    INCIDENT_CLASSIFICATIONS,
    INCIDENT_STATUSES,
    MODULES,
    ORG_ROLES,
    ORG_STATUSES,
    ROLES,
    SEVERITIES,
)

MODULE_LITERAL = Literal[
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
]
SEVERITY_LITERAL = Literal["low", "medium", "high", "critical"]
ROLE_LITERAL = Literal["admin", "analyst", "auditor", "viewer"]
ORG_ROLE_LITERAL = Literal["org_admin", "org_analyst", "org_viewer"]
ORG_STATUS_LITERAL = Literal["pending", "active", "suspended", "rejected"]

ENTITY_RE = re.compile(r"^[A-Za-z0-9_.:@\-]{1,128}$")


def _clean_email(value: str) -> str:
    value = value.strip().lower()
    if "@" not in value or " " in value or len(value) < 5 or value.startswith("@") or value.endswith("@"):
        raise ValueError("invalid email address")
    return value


class EventIn(BaseModel):
    event_id: str | None = Field(default=None, max_length=64)
    timestamp: datetime | None = None
    source_module: MODULE_LITERAL
    category: str = Field(min_length=2, max_length=64)
    severity: SEVERITY_LITERAL = "low"
    entity_id: str = Field(min_length=1, max_length=128)
    title: str = Field(default="", max_length=255)
    description: str = Field(default="", max_length=4000)
    metadata: dict[str, Any] = Field(default_factory=dict)
    is_synthetic: bool = True

    @field_validator("entity_id")
    @classmethod
    def _entity_charset(cls, value: str) -> str:
        if not ENTITY_RE.match(value):
            raise ValueError("entity_id contains unsupported characters")
        return value

    @field_validator("category")
    @classmethod
    def _category_slug(cls, value: str) -> str:
        value = value.strip().lower()
        if not re.match(r"^[a-z0-9_]+$", value):
            raise ValueError("category must be a lowercase slug")
        return value

    @field_validator("metadata")
    @classmethod
    def _metadata_limits(cls, value: dict[str, Any]) -> dict[str, Any]:
        size = len(json.dumps(value, default=str).encode("utf-8"))
        if size > get_settings().max_metadata_bytes:
            raise ValueError("metadata is too large")
        return value

    @model_validator(mode="after")
    def _category_for_module(self) -> "EventIn":
        allowed = EVENT_CATEGORIES.get(self.source_module, ())
        if self.category not in allowed:
            raise ValueError(
                f"category '{self.category}' is not valid for module '{self.source_module}'"
            )
        return self


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=256)
    totp_code: str | None = Field(default=None, max_length=10)


class MfaEnableRequest(BaseModel):
    code: str = Field(min_length=6, max_length=6)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)


class MfaDisableRequest(BaseModel):
    password: str = Field(min_length=1, max_length=256)


class PasskeyRegisterOptionsRequest(BaseModel):
    label: str = Field(default="Security key", max_length=128)


class PasskeyRegisterVerifyRequest(BaseModel):
    challenge_id: str = Field(min_length=1, max_length=64)
    credential_id: str = Field(min_length=1, max_length=1400)
    client_data_json: str = Field(min_length=1, max_length=8192)
    attestation_object: str = Field(min_length=1, max_length=16384)
    label: str = Field(default="Security key", max_length=128)
    transports: list[str] = Field(default_factory=list, max_length=8)
    current_password: str | None = Field(default=None, max_length=256)
    totp_code: str | None = Field(default=None, max_length=10)


class PasskeyLoginOptionsRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)


class PasskeyLoginVerifyRequest(BaseModel):
    challenge_id: str = Field(min_length=1, max_length=64)
    credential_id: str = Field(min_length=1, max_length=1400)
    client_data_json: str = Field(min_length=1, max_length=8192)
    authenticator_data: str = Field(min_length=1, max_length=8192)
    signature: str = Field(min_length=1, max_length=4096)


class PasskeyRevokeRequest(BaseModel):
    current_password: str | None = Field(default=None, max_length=256)
    totp_code: str | None = Field(default=None, max_length=10)


class RegisterRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    full_name: str = Field(default="", max_length=255)
    password: str = Field(min_length=12, max_length=256)

    @field_validator("email")
    @classmethod
    def _email(cls, value: str) -> str:
        return _clean_email(value)


class OrganizationApplyRequest(BaseModel):
    organization_name: str = Field(min_length=2, max_length=160)
    contact_email: str = Field(min_length=5, max_length=255)
    admin_full_name: str = Field(default="", max_length=255)
    admin_email: str = Field(min_length=5, max_length=255)
    admin_password: str = Field(min_length=12, max_length=256)
    notes: str = Field(default="", max_length=500)

    @field_validator("organization_name")
    @classmethod
    def _org_name(cls, value: str) -> str:
        value = " ".join(value.split())
        if len(value) < 2:
            raise ValueError("organization name is too short")
        return value

    @field_validator("contact_email", "admin_email")
    @classmethod
    def _emails(cls, value: str) -> str:
        return _clean_email(value)


class OrganizationUpdate(BaseModel):
    status: ORG_STATUS_LITERAL | None = None
    notes: str | None = Field(default=None, max_length=500)


class OrgUserCreate(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    full_name: str = Field(default="", max_length=255)
    password: str = Field(min_length=12, max_length=256)
    role: ORG_ROLE_LITERAL = "org_viewer"

    @field_validator("email")
    @classmethod
    def _email(cls, value: str) -> str:
        return _clean_email(value)


class OrgUserUpdate(BaseModel):
    role: ORG_ROLE_LITERAL | None = None
    is_active: bool | None = None
    full_name: str | None = Field(default=None, max_length=255)
    current_password: str | None = Field(default=None, max_length=256)
    totp_code: str | None = Field(default=None, max_length=10)


class OrgAppCreate(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    embed_url: str | None = Field(default=None, max_length=2048)
    description: str = Field(default="", max_length=500)
    is_active: bool = True

    @field_validator("name")
    @classmethod
    def _app_name(cls, value: str) -> str:
        value = " ".join(value.split())
        if len(value) < 2:
            raise ValueError("app name is too short")
        return value

    @field_validator("embed_url")
    @classmethod
    def _app_url(cls, value: str | None) -> str:
        if value is None or value.strip() == "":
            return ""
        return normalize_embed_url(value)


class OrgAppUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=80)
    embed_url: str | None = Field(default=None, max_length=2048)
    description: str | None = Field(default=None, max_length=500)
    is_active: bool | None = None

    @field_validator("name")
    @classmethod
    def _app_name(cls, value: str | None) -> str | None:
        if value is None:
            return value
        value = " ".join(value.split())
        if len(value) < 2:
            raise ValueError("app name is too short")
        return value

    @field_validator("embed_url")
    @classmethod
    def _app_url(cls, value: str | None) -> str | None:
        if value is None:
            return value
        if value.strip() == "":
            return ""
        return normalize_embed_url(value)

    @model_validator(mode="after")
    def _at_least_one_field(self) -> "OrgAppUpdate":
        if all(
            value is None
            for value in (self.name, self.embed_url, self.description, self.is_active)
        ):
            raise ValueError("Provide at least one field to update.")
        return self


class OrgAppReviewRequest(BaseModel):
    note: str = Field(default="", max_length=500)


class UserCreate(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    full_name: str = Field(default="", max_length=255)
    password: str = Field(min_length=12, max_length=256)
    role: ROLE_LITERAL = "viewer"

    @field_validator("email")
    @classmethod
    def _email_basic(cls, value: str) -> str:
        return _clean_email(value)


class UserUpdate(BaseModel):
    role: ROLE_LITERAL | None = None
    is_active: bool | None = None
    full_name: str | None = Field(default=None, max_length=255)
    current_password: str | None = Field(default=None, max_length=256)
    totp_code: str | None = Field(default=None, max_length=10)


class UrlAnalysisRequest(BaseModel):
    url: str = Field(min_length=4, max_length=4096)


class ThreatReportIn(BaseModel):
    subject: str = Field(default="", max_length=255)
    message_text: str = Field(default="", max_length=10000)
    url: str = Field(default="", max_length=4096)
    reporter_email: str = Field(default="", max_length=255)
    entity_id: str = Field(default="report", max_length=128)


class DeviceCreate(BaseModel):
    device_id: str = Field(min_length=1, max_length=128)
    entity_id: str = Field(min_length=1, max_length=128)
    hostname: str = Field(default="", max_length=128)
    os_name: str = Field(default="", max_length=64)
    trusted: bool = False
    notes: str = Field(default="", max_length=1000)


class TransactionSimulationIn(BaseModel):
    entity_id: str = Field(min_length=1, max_length=128)
    amount: float = Field(gt=0, le=1_000_000_000)
    currency: str = Field(default="BDT", max_length=8)
    beneficiary_id: str = Field(default="beneficiary-unknown", max_length=128)
    beneficiary_is_new: bool = False
    channel: str = Field(default="mobile_app", max_length=32)
    local_hour: int = Field(default=12, ge=0, le=23)
    transaction_type: str = Field(default="transfer", max_length=32)


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    description: str = Field(default="", max_length=4000)
    severity: SEVERITY_LITERAL = "medium"
    classification: Literal[
        "account_compromise",
        "phishing_campaign",
        "payment_fraud",
        "malware",
        "configuration_incident",
        "api_abuse",
        "network_anomaly",
        "policy_violation",
        "other",
    ] = "other"
    entity_id: str = Field(default="", max_length=128)
    event_ids: list[str] = Field(default_factory=list)


class IncidentUpdate(BaseModel):
    status: Literal["open", "triaged", "investigating", "contained", "resolved", "closed"] | None = None
    severity: Literal["low", "medium", "high", "critical"] | None = None
    assigned_to: str | None = Field(default=None, max_length=128)
    description: str | None = Field(default=None, max_length=4000)


class ActionCreate(BaseModel):
    action_type: Literal[
        "block_account",
        "reset_credentials",
        "block_ip",
        "block_indicator",
        "isolate_device",
        "freeze_beneficiary",
        "notify_customer",
        "preserve_evidence",
    ]
    description: str = Field(default="", max_length=2000)


class ActionDecision(BaseModel):
    approve: bool
    note: str = Field(default="", max_length=2000)


class FeedbackIn(BaseModel):
    is_false_positive: bool
    note: str = Field(default="", max_length=2000)


class RuleWeightUpdate(BaseModel):
    weight: float | None = Field(default=None, ge=0.0, le=3.0)
    enabled: bool | None = None


class IndicatorCreate(BaseModel):
    indicator_type: Literal["domain", "url", "ip", "hash", "email", "other"]
    value: str = Field(min_length=2, max_length=512)
    source: str = Field(default="manual", max_length=128)
    confidence: float = Field(default=0.6, ge=0.0, le=1.0)
    description: str = Field(default="", max_length=1000)
    tags: list[str] = Field(default_factory=list)


class EmergencyRevokeRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=300)
    organization_id: str | None = Field(default=None, max_length=36)
    current_password: str | None = Field(default=None, max_length=256)
    totp_code: str | None = Field(default=None, max_length=10)


class BackupCreate(BaseModel):
    label: str = Field(min_length=1, max_length=128)
    notes: str = Field(default="", max_length=1000)


class DrTestCreate(BaseModel):
    test_name: str = Field(min_length=2, max_length=255)
    result: Literal["passed", "failed"] = "passed"
    rto_minutes: int = Field(default=0, ge=0, le=100000)
    notes: str = Field(default="", max_length=2000)


class ScenarioRunRequest(BaseModel):
    scenario: str = Field(min_length=2, max_length=64)
    entity_id: str | None = Field(default=None, max_length=64, pattern=r"^[A-Za-z0-9_.:@\-]{1,64}$")


class AttackPatternReplayRequest(BaseModel):
    entity_id: str | None = Field(default=None, max_length=64, pattern=r"^[A-Za-z0-9_.:@\-]{1,64}$")


class ArtifactAnalyzeRequest(BaseModel):
    filename: str | None = Field(default=None, max_length=255)
    content: str | None = Field(default=None, max_length=120000)
    content_base64: str | None = Field(default=None, max_length=180000)
    content_type: Literal["auto", "message", "script", "file"] = "auto"
    is_synthetic: bool = True

    @model_validator(mode="after")
    def _one_content_source(self) -> "ArtifactAnalyzeRequest":
        has_text = self.content is not None and self.content != ""
        has_base64 = self.content_base64 is not None and self.content_base64.strip() != ""
        if has_text and has_base64:
            raise ValueError("Provide content or content_base64, not both.")
        if not has_text and not has_base64:
            raise ValueError("Provide content or content_base64.")
        return self


class EventStatusUpdate(BaseModel):
    investigation_status: Literal["new", "triaging", "investigating", "escalated", "closed"]


class IntegrityCheckRequest(BaseModel):
    paths: list[str] | None = None

# Keep constants referenced so lint tools see the single source of truth.
__all__ = [
    "ActionCreate",
    "ActionDecision",
    "ArtifactAnalyzeRequest",
    "AttackPatternReplayRequest",
    "BackupCreate",
    "DeviceCreate",
    "DrTestCreate",
    "EmergencyRevokeRequest",
    "EventIn",
    "EventStatusUpdate",
    "FeedbackIn",
    "IncidentCreate",
    "IncidentUpdate",
    "IndicatorCreate",
    "IntegrityCheckRequest",
    "LoginRequest",
    "MfaDisableRequest",
    "MfaEnableRequest",
    "OrgAppCreate",
    "OrgAppReviewRequest",
    "OrgAppUpdate",
    "OrganizationApplyRequest",
    "OrganizationUpdate",
    "OrgUserCreate",
    "OrgUserUpdate",
    "RegisterRequest",
    "RuleWeightUpdate",
    "ScenarioRunRequest",
    "ThreatReportIn",
    "TransactionSimulationIn",
    "UrlAnalysisRequest",
    "UserCreate",
    "UserUpdate",
    "INCIDENT_CLASSIFICATIONS",
    "INCIDENT_STATUSES",
    "MODULES",
    "ORG_ROLES",
    "ORG_STATUSES",
    "ROLES",
    "SEVERITIES",
]
