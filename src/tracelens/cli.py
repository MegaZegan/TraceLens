from __future__ import annotations

import argparse
import json

from .analyzer import analyze
from .io import load_events


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Defensive local log triage CLI.")
    parser.add_argument("command", choices=["scan"])
    parser.add_argument("paths", nargs="+")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--fail-on-high", action="store_true")
    args = parser.parse_args(argv)

    events = load_events(args.paths)
    findings = analyze(events)

    if args.json:
        print(json.dumps([finding.__dict__ for finding in findings], indent=2))
    else:
        print(f"TraceLens analyzed {len(events)} events and found {len(findings)} issue(s).")
        print()
        for finding in findings:
            entities = ", ".join(f"{key}={value}" for key, value in finding.entities.items() if value)
            print(f"[{finding.severity.upper()}] {finding.title} risk={finding.risk}")
            if entities:
                print(f"  {entities}")
            print(f"  {finding.summary}")
            print()

    return 1 if args.fail_on_high and any(item.severity == "high" for item in findings) else 0
