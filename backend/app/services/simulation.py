"""Scenario loader used by the simulation API and the CLI runner."""
from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import REPO_DIR
from app.core.utils import utcnow
from app.events.pipeline import ingest_event
from app.schemas.schemas import EventIn

SCENARIOS_FILE = REPO_DIR / "simulation" / "scenarios.json"


def load_scenarios() -> dict[str, dict[str, Any]]:
    if not SCENARIOS_FILE.is_file():
        return {}
    data = json.loads(SCENARIOS_FILE.read_text(encoding="utf-8"))
    return {item["name"]: item for item in data.get("scenarios", [])}


def scenario_catalog() -> list[dict[str, Any]]:
    catalog = []
    for name, scenario in load_scenarios().items():
        catalog.append(
            {
                "name": name,
                "title": scenario.get("title", name),
                "description": scenario.get("description", ""),
                "module": scenario.get("module", ""),
                "event_count": sum(int(event.get("repeat", 1)) for event in scenario.get("events", [])),
            }
        )
    return catalog


def run_scenario(
    db: Session, name: str, actor: str, entity_override: str | None = None
) -> dict[str, Any]:
    scenarios = load_scenarios()
    if name not in scenarios:
        raise ValueError(f"Unknown scenario '{name}'.")
    scenario = scenarios[name]
    now = utcnow()
    ingested: list[dict[str, Any]] = []
    incidents: dict[str, str] = {}
    correlated: list[str] = []
    for template in scenario.get("events", []):
        raw = dict(template)
        repeat = int(raw.pop("repeat", 1))
        offset = float(raw.pop("offset_seconds", 0))
        for index in range(repeat):
            payload = dict(raw)
            entity = str(payload.get("entity_id", "sim:{entity}"))
            payload["entity_id"] = entity.replace("{entity}", entity_override or "sim-entity")
            payload["timestamp"] = now - timedelta(seconds=offset) + timedelta(milliseconds=index)
            payload["is_synthetic"] = True
            result = ingest_event(db, EventIn(**payload), actor=actor)
            ingested.append(
                {
                    "event_id": result.event.id,
                    "source_module": result.event.source_module,
                    "category": result.event.category,
                    "entity_id": result.event.entity_id,
                    "severity": result.event.severity,
                    "risk_score": result.event.risk_score,
                    "rule_id": result.event.rule_id,
                    "is_synthetic": result.event.is_synthetic,
                    "correlated": result.correlated is not None,
                }
            )
            if result.correlated is not None:
                correlated.append(result.correlated.id)
                ingested.append(
                    {
                        "event_id": result.correlated.id,
                        "source_module": result.correlated.source_module,
                        "category": result.correlated.category,
                        "entity_id": result.correlated.entity_id,
                        "severity": result.correlated.severity,
                        "risk_score": result.correlated.risk_score,
                        "rule_id": result.correlated.rule_id,
                        "is_synthetic": result.correlated.is_synthetic,
                        "correlated": True,
                    }
                )
            if result.incident is not None:
                incidents[result.incident.incident_number] = result.incident.id
    flagged = sum(1 for item in ingested if item["risk_score"] >= 50)
    return {
        "scenario": name,
        "title": scenario.get("title", name),
        "ingested": len(ingested),
        "flagged": flagged,
        "max_risk_score": max((item["risk_score"] for item in ingested), default=0.0),
        "correlated_events": correlated,
        "incidents": [{"incident_number": number, "id": incident_id} for number, incident_id in incidents.items()],
        "events": ingested,
    }
