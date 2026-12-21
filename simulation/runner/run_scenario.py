"""Run DEFAULT BANK simulation scenarios against a running backend.

Usage:
    python simulation/runner/run_scenario.py --list
    python simulation/runner/run_scenario.py --scenario suspicious_login
    python simulation/runner/run_scenario.py --scenario all --entity sim-demo
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request


def request_json(base_url: str, path: str, method: str = "GET", body: dict | None = None, token: str | None = None) -> dict:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(f"{base_url.rstrip('/')}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise SystemExit(f"HTTP {exc.code} on {path}: {detail}") from exc


def main() -> int:
    parser = argparse.ArgumentParser(description="DEFAULT BANK scenario runner")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--email", default="admin@defaultbank.local")
    parser.add_argument("--password", default="ChangeMe!DefaultBank1")
    parser.add_argument("--scenario", default="all")
    parser.add_argument("--entity", default=None, help="Override the {entity} placeholder")
    parser.add_argument("--list", action="store_true")
    args = parser.parse_args()

    login = request_json(
        args.base_url,
        "/api/v1/auth/login",
        "POST",
        {"email": args.email, "password": args.password},
    )
    token = login["access_token"]
    catalog = request_json(args.base_url, "/api/v1/simulation/scenarios", token=token)["items"]

    if args.list:
        for item in catalog:
            print(f"{item['name']:<28} {item['event_count']:>3} events  {item['title']}")
        return 0

    names = [item["name"] for item in catalog]
    targets = names if args.scenario == "all" else [args.scenario]
    for index, name in enumerate(targets):
        if name not in names:
            print(f"Unknown scenario: {name}")
            return 2
        entity = args.entity or f"sim-run-{index + 1}"
        result = request_json(
            args.base_url,
            "/api/v1/simulation/run",
            "POST",
            {"scenario": name, "entity_id": entity},
            token=token,
        )
        print(
            f"[{name}] ingested={result['ingested']} flagged={result['flagged']} "
            f"max_risk={result['max_risk_score']} correlated={len(result['correlated_events'])} "
            f"incidents={[item['incident_number'] for item in result['incidents']]}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
