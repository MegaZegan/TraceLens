from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from .models import Event, Finding


SUSPICIOUS_DOMAIN_TOKENS = ("command", "drop", "paste", "free-update", "login-secure")


def analyze(events: list[Event]) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(_auth_findings(events))
    findings.extend(_firewall_findings(events))
    findings.extend(_dns_findings(events))
    findings.extend(_egress_findings(events))
    return sorted(findings, key=lambda item: item.sort_key(), reverse=True)


def _auth_findings(events: list[Event]) -> list[Finding]:
    findings: list[Finding] = []
    grouped: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for event in events:
        if event.event_type.startswith("login") and event.user and event.src_ip:
            grouped[(event.user, event.src_ip)].append(event)

    for (user, src_ip), rows in grouped.items():
        failures: list[Event] = []
        for event in rows:
            if event.event_type == "login_failed":
                failures.append(event)
                failures = [item for item in failures if event.timestamp - item.timestamp <= timedelta(minutes=10)]
            if event.event_type == "login_success":
                recent = [item for item in failures if event.timestamp - item.timestamp <= timedelta(minutes=10)]
                if len(recent) >= 4:
                    findings.append(
                        Finding(
                            title="Login success after repeated failures",
                            severity="high",
                            risk=min(95, 70 + len(recent) * 3),
                            summary=f"{user} had {len(recent)} failures from {src_ip}, then a success.",
                            evidence=tuple(item.timestamp.isoformat() for item in recent[-4:]) + (event.timestamp.isoformat(),),
                            entities={"user": user, "src_ip": src_ip},
                        )
                    )
    return findings


def _firewall_findings(events: list[Event]) -> list[Finding]:
    denied: dict[str, set[int]] = defaultdict(set)
    for event in events:
        if event.event_type in {"firewall", "network"} and event.action in {"deny", "blocked"} and event.src_ip:
            denied[event.src_ip].add(event.port)

    return [
        Finding(
            title="Denied connection sweep",
            severity="medium",
            risk=min(88, 45 + len(ports) * 5),
            summary=f"{src_ip} hit {len(ports)} denied destination ports.",
            evidence=tuple(str(port) for port in sorted(ports)),
            entities={"src_ip": src_ip},
        )
        for src_ip, ports in denied.items()
        if len(ports) >= 5
    ]


def _dns_findings(events: list[Event]) -> list[Finding]:
    findings: list[Finding] = []
    for event in events:
        if event.event_type == "dns" and any(token in event.domain for token in SUSPICIOUS_DOMAIN_TOKENS):
            findings.append(
                Finding(
                    title="Suspicious DNS query",
                    severity="medium",
                    risk=62,
                    summary=f"{event.src_ip or event.user or 'unknown'} queried {event.domain}.",
                    evidence=(event.timestamp.isoformat(),),
                    entities={"src_ip": event.src_ip, "domain": event.domain},
                )
            )
    return findings


def _egress_findings(events: list[Event]) -> list[Finding]:
    totals: dict[tuple[str, str], int] = defaultdict(int)
    for event in events:
        if event.bytes_out > 0:
            key = (event.src_ip or event.user or "unknown", event.domain or event.dst_ip or "unknown")
            totals[key] += event.bytes_out

    return [
        Finding(
            title="Large outbound transfer",
            severity="medium",
            risk=67,
            summary=f"{identity} sent {total:,} bytes to {destination}.",
            evidence=(f"bytes_out={total}",),
            entities={"identity": identity, "destination": destination},
        )
        for (identity, destination), total in totals.items()
        if total >= 40_000_000
    ]
