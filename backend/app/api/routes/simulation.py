"""Controlled security testing: run synthetic scenarios."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.api.deps import require_analyst, require_any
from app.core.database import get_db
from app.models import User
from app.modules.audit.service import record_audit
from app.schemas.schemas import AttackPatternReplayRequest, ScenarioRunRequest
from app.services.attack_replay import pattern_catalog, replay_all, replay_pattern
from app.services.simulation import run_scenario, scenario_catalog

router = APIRouter(prefix="/simulation", tags=["simulation"])


@router.get("/scenarios")
def list_scenarios(user: User = Depends(require_any)) -> dict[str, Any]:
    return {"items": scenario_catalog()}


@router.get("/attack-patterns")
def list_attack_patterns(user: User = Depends(require_any)) -> dict[str, Any]:
    return {"items": pattern_catalog()}


@router.post("/attack-patterns/replay-all")
def replay_all_patterns(
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    result = replay_all(db, user.email)
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="attack_pattern.replay_all",
        resource_type="attack_pattern",
        resource_id="all",
        details={
            "patterns": result["patterns"],
            "coverage": result["coverage"],
            "gaps": len(result["gaps"]),
            "synthetic": True,
            "offline_only": True,
        },
        ip_address=request.client.host if request.client else "unknown",
    )
    db.commit()
    return result


@router.post("/attack-patterns/{pattern_id}/replay")
def replay_attack_pattern(
    pattern_id: str,
    request: Request,
    payload: AttackPatternReplayRequest | None = None,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        result = replay_pattern(
            db,
            pattern_id,
            user.email,
            payload.entity_id if payload else None,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="attack_pattern.replay",
        resource_type="attack_pattern",
        resource_id=pattern_id,
        details={
            "scenario": result["scenario"],
            "coverage": result["coverage"],
            "expected_rules": result["expected_rules"],
            "detected_rules": result["detected_rules"],
            "missed_rules": result["missed_rules"],
            "ingested": result["ingested"],
            "synthetic": True,
            "offline_only": True,
        },
        ip_address=request.client.host if request.client else "unknown",
    )
    db.commit()
    return result


@router.post("/run")
def run(
    payload: ScenarioRunRequest,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        result = run_scenario(db, payload.scenario, user.email, payload.entity_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="simulation.run",
        resource_type="scenario",
        resource_id=payload.scenario,
        details={
            "ingested": result["ingested"],
            "flagged": result["flagged"],
            "max_risk_score": result["max_risk_score"],
            "synthetic": True,
        },
        ip_address=request.client.host if request.client else "unknown",
    )
    db.commit()
    return result
