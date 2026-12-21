"""Defensive attack-pattern replay.

Maps known attacker techniques (MITRE ATT&CK style) to the existing synthetic
lab scenarios, replays those scenarios locally, and compares expected detection
rules with the rules that actually fired. It never touches a real system, never
sends network traffic, and never runs offensive tools.
"""
from __future__ import annotations

import json
from typing import Any
from uuid import uuid4

from sqlalchemy.orm import Session

from app.core.config import REPO_DIR
from app.services.simulation import run_scenario

PATTERNS_FILE = REPO_DIR / "simulation" / "attack_patterns.json"


def _raw_patterns() -> list[dict[str, Any]]:
    if not PATTERNS_FILE.is_file():
        return []
    data = json.loads(PATTERNS_FILE.read_text(encoding="utf-8"))
    return list(data.get("patterns", []))


def pattern_catalog() -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for pattern in _raw_patterns():
        items.append(
            {
                "id": pattern["id"],
                "name": pattern["name"],
                "scenario": pattern["scenario"],
                "description": pattern.get("description", ""),
                "defensive_goal": pattern.get("defensive_goal", ""),
                "tactics": pattern.get("tactics", []),
                "techniques": pattern.get("techniques", []),
                "expected_rules": pattern.get("expected_rules", []),
            }
        )
    return items


def get_pattern(pattern_id: str) -> dict[str, Any] | None:
    for pattern in _raw_patterns():
        if pattern.get("id") == pattern_id:
            return pattern
    return None


def compare_replay(expected_rules: list[str], events: list[dict[str, Any]]) -> dict[str, Any]:
    """Compare expected detection rules with the rules produced by a replay."""
    expected = sorted({str(rule) for rule in expected_rules})
    actual = sorted({str(item["rule_id"]) for item in events if item.get("rule_id")})
    detected = sorted(set(expected) & set(actual))
    missed = sorted(set(expected) - set(actual))
    unexpected = sorted(set(actual) - set(expected))
    coverage = round(100.0 * len(detected) / len(expected), 1) if expected else 100.0
    return {
        "expected_rules": expected,
        "actual_rules": actual,
        "detected_rules": detected,
        "missed_rules": missed,
        "unexpected_rules": unexpected,
        "coverage_percent": coverage,
        "gaps": [
            {
                "rule_id": rule_id,
                "note": "No event in this replay triggered this expected detection rule.",
            }
            for rule_id in missed
        ],
    }


def replay_pattern(
    db: Session,
    pattern_id: str,
    actor: str,
    entity_override: str | None = None,
) -> dict[str, Any]:
    pattern = get_pattern(pattern_id)
    if pattern is None:
        raise ValueError(f"Unknown attack pattern '{pattern_id}'.")
    override = entity_override or f"replay-{pattern_id.lower()}-{uuid4().hex[:8]}"
    result = run_scenario(db, pattern["scenario"], actor, override)
    comparison = compare_replay(pattern.get("expected_rules", []), result["events"])
    return {
        "pattern": {
            "id": pattern["id"],
            "name": pattern["name"],
            "description": pattern.get("description", ""),
            "defensive_goal": pattern.get("defensive_goal", ""),
            "tactics": pattern.get("tactics", []),
            "techniques": pattern.get("techniques", []),
        },
        "scenario": result["scenario"],
        "title": result["title"],
        "entity_id": override,
        "coverage": comparison["coverage_percent"],
        "expected_rules": comparison["expected_rules"],
        "detected_rules": comparison["detected_rules"],
        "missed_rules": comparison["missed_rules"],
        "unexpected_rules": comparison["unexpected_rules"],
        "gaps": comparison["gaps"],
        "ingested": result["ingested"],
        "flagged": result["flagged"],
        "max_risk_score": result["max_risk_score"],
        "correlated_events": result["correlated_events"],
        "incidents": result["incidents"],
        "events": result["events"],
        "synthetic": True,
        "offline_only": True,
    }


def replay_all(db: Session, actor: str) -> dict[str, Any]:
    patterns = _raw_patterns()
    batch = uuid4().hex[:6]
    items: list[dict[str, Any]] = []
    total_expected = 0
    total_detected = 0
    gaps: list[dict[str, str]] = []
    for pattern in patterns:
        override = f"replay-{pattern['id'].lower()}-{batch}"
        item = replay_pattern(db, pattern["id"], actor, override)
        items.append(item)
        total_expected += len(item["expected_rules"])
        total_detected += len(item["detected_rules"])
        for rule_id in item["missed_rules"]:
            gaps.append({"pattern_id": pattern["id"], "rule_id": rule_id})
    coverage = round(100.0 * total_detected / total_expected, 1) if total_expected else 100.0
    return {
        "patterns": len(items),
        "coverage": coverage,
        "gaps": gaps,
        "items": items,
        "synthetic": True,
        "offline_only": True,
    }
