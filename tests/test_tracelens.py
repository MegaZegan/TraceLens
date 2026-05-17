from __future__ import annotations

from tracelens.analyzer import analyze
from tracelens.io import load_events


def test_sample_logs_raise_expected_findings() -> None:
    findings = analyze(load_events(["samples"]))
    titles = {finding.title for finding in findings}

    assert "Login success after repeated failures" in titles
    assert "Denied connection sweep" in titles
    assert "Suspicious DNS query" in titles
    assert "Large outbound transfer" in titles


def test_findings_are_ranked_by_risk() -> None:
    findings = analyze(load_events(["samples"]))

    assert findings[0].risk >= findings[-1].risk
