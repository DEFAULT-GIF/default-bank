"""Common Event Format (CEF) encoding for security events."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.models import SecurityEvent
from app.modules.recovery.service import APP_VERSION

VENDOR = "DEFAULT BANK"
PRODUCT = "DEFAULT BANK Security Platform"
DEVICE_VERSION = APP_VERSION

CEF_SEVERITY = {"low": 3, "medium": 5, "high": 7, "critical": 10}


def escape_cef_header(value: Any) -> str:
    """Escape a CEF header value: backslash, pipe, equals and line breaks."""
    text = "" if value is None else str(value)
    return (
        text.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("=", "\\=")
        .replace("\r", "\\r")
        .replace("\n", "\\n")
    )


def escape_cef_extension(value: Any) -> str:
    """Escape a CEF extension value: backslash, equals and line breaks."""
    text = "" if value is None else str(value)
    return (
        text.replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\r", "\\r")
        .replace("\n", "\\n")
    )


def _epoch_ms(value: datetime | None) -> str:
    if value is None:
        return ""
    moment = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    return str(int(moment.timestamp() * 1000))


def event_to_cef(event: SecurityEvent) -> str:
    """Convert one stored event to a single CEF line."""
    signature_id = event.rule_id or event.category
    name = event.title or event.category
    severity = CEF_SEVERITY.get((event.severity or "low").lower(), 3)
    header = "|".join(
        [
            "CEF:0",
            escape_cef_header(VENDOR),
            escape_cef_header(PRODUCT),
            escape_cef_header(DEVICE_VERSION),
            escape_cef_header(signature_id),
            escape_cef_header(name),
            str(severity),
        ]
    )
    extension = {
        "rt": _epoch_ms(event.timestamp),
        "externalId": event.id,
        "cat": event.category,
        "entity_id": event.entity_id,
        "module": event.source_module,
        "risk_score": f"{float(event.risk_score or 0.0):.2f}",
        "confidence": f"{float(event.confidence or 0.0):.2f}",
        "is_synthetic": "true" if event.is_synthetic else "false",
        "investigation_status": event.investigation_status,
        "msg": (event.description or "")[:1024],
    }
    pairs = " ".join(
        f"{key}={escape_cef_extension(value)}" for key, value in extension.items()
    )
    return f"{header}|{pairs}"
