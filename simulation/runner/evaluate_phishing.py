"""Evaluate the offline phishing analyzer against the labeled dataset.

Run from the repository root:
    python simulation/runner/evaluate_phishing.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_DIR / "backend"))

from app.modules.phishing.service import analyze_url  # noqa: E402

DATASET = REPO_DIR / "simulation" / "datasets" / "phishing_urls.jsonl"
THRESHOLD = 25.0


def evaluate() -> dict:
    rows = [json.loads(line) for line in DATASET.read_text(encoding="utf-8").splitlines() if line.strip()]
    tp = fp = fn = tn = 0
    details = []
    for row in rows:
        analysis = analyze_url(row["url"])
        flagged = analysis.risk_score >= THRESHOLD
        actual = row["label"] == "phishing"
        if flagged and actual:
            tp += 1
        elif flagged and not actual:
            fp += 1
        elif not flagged and actual:
            fn += 1
        else:
            tn += 1
        details.append(
            {
                "url": row["url"],
                "label": row["label"],
                "risk_score": analysis.risk_score,
                "verdict": analysis.verdict,
                "flagged": flagged,
                "indicators": [item["code"] for item in analysis.indicators],
            }
        )
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {
        "dataset": str(DATASET.name),
        "rows": len(rows),
        "threshold": THRESHOLD,
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "false_positive_rate": round(fpr, 4),
        "details": details,
    }


if __name__ == "__main__":
    result = evaluate()
    print(json.dumps({key: value for key, value in result.items() if key != "details"}, indent=2))
    for item in result["details"]:
        status = "FLAG" if item["flagged"] else "ok  "
        print(f"{status} score={item['risk_score']:>5} label={item['label']:<8} {item['url']}")
