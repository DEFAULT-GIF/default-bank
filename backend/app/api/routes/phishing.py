"""PHISHING module routes: offline URL analysis and message reports."""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.api.deps import require_analyst
from app.api.serializers import assessment_out, event_out, incident_out
from app.core.database import get_db
from app.core.client_ip import get_client_ip
from app.events.pipeline import ingest_event
from app.models import User
from app.modules.audit.service import record_audit
from app.modules.phishing.service import analyze_message, analyze_url
from app.schemas.schemas import EventIn, ThreatReportIn, UrlAnalysisRequest

router = APIRouter(prefix="/phishing", tags=["phishing"])


def _entity_for_host(host: str) -> str:
    cleaned = re.sub(r"[^a-z0-9_.:\-]", "_", host.lower())[:100]
    return f"domain:{cleaned or 'unknown'}"


def _ip(request: Request) -> str:
    return get_client_ip(request)


@router.post("/analyze-url")
def analyze_url_endpoint(
    payload: UrlAnalysisRequest,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    analysis = analyze_url(payload.url)
    if not analysis.host:
        raise HTTPException(status_code=422, detail="The URL must include a host name.")
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="phishing.url_analyzed",
        resource_type="domain",
        resource_id=analysis.host,
        details={"verdict": analysis.verdict, "risk_score": analysis.risk_score},
        ip_address=_ip(request),
    )
    result = ingest_event(
        db,
        EventIn(
            source_module="phishing",
            category="url_analysis",
            severity="low",
            entity_id=_entity_for_host(analysis.host),
            title=f"URL analysis: {analysis.host} ({analysis.verdict})",
            description="; ".join(analysis.explanation[:6]) or "No phishing indicators found.",
            metadata={
                "url": payload.url[:2048],
                "host": analysis.host,
                "verdict": analysis.verdict,
                "risk_score": analysis.risk_score,
                "indicator_codes": [item["code"] for item in analysis.indicators],
            },
            is_synthetic=True,
        ),
        actor=user.email,
    )
    return {
        "analysis": analysis.to_dict(),
        "event": event_out(result.event),
        "assessment": assessment_out(result.assessment),
        "incident": incident_out(result.incident) if result.incident else None,
    }


@router.post("/reports")
def submit_report(
    payload: ThreatReportIn,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    message = analyze_message(payload.message_text, payload.subject, payload.url)
    entity = re.sub(r"[^A-Za-z0-9_.:@\-]", "_", payload.entity_id.lower())[:100] or "report"
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="phishing.report_submitted",
        resource_type="report",
        resource_id=entity,
        details={"verdict": message["verdict"], "risk_score": message["risk_score"]},
        ip_address=_ip(request),
    )
    result = ingest_event(
        db,
        EventIn(
            source_module="phishing",
            category="message_report",
            severity="low",
            entity_id=f"report:{entity}",
            title=f"Phishing report: {payload.subject or 'no subject'}"[:250],
            description="; ".join(message["factors"][:6]) or "No phishing indicators found.",
            metadata={
                "subject": payload.subject,
                "message_text": payload.message_text[:8000],
                "url": payload.url[:2048],
                "message_verdict": message["verdict"],
                "message_score": message["risk_score"],
            },
            is_synthetic=True,
        ),
        actor=user.email,
    )
    return {
        "report_analysis": message,
        "event": event_out(result.event),
        "assessment": assessment_out(result.assessment),
        "incident": incident_out(result.incident) if result.incident else None,
    }
