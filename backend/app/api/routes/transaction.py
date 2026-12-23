"""TRANSACTION module routes: synthetic monitoring and simulation."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.api.deps import require_analyst
from app.api.serializers import assessment_out, event_out, incident_out
from app.core.database import get_db
from app.core.client_ip import get_client_ip
from app.models import User
from app.modules.audit.service import record_audit
from app.modules.transaction.service import simulate_transaction
from app.schemas.schemas import TransactionSimulationIn

router = APIRouter(prefix="/transactions", tags=["transaction"])


@router.post("/simulate", status_code=201)
def simulate(
    payload: TransactionSimulationIn,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    result = simulate_transaction(db, payload, user.email)
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="transaction.simulated",
        resource_type="event",
        resource_id=result.event.id,
        details={
            "amount": payload.amount,
            "currency": payload.currency,
            "beneficiary_is_new": payload.beneficiary_is_new,
            "risk_score": result.event.risk_score,
            "simulated": True,
        },
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {
        "event": event_out(result.event),
        "assessment": assessment_out(result.assessment),
        "incident": incident_out(result.incident) if result.incident else None,
    }
