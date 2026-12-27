"""Tests for splitsieve reporters including HTML escaping and SARIF structure."""

from __future__ import annotations

import json

import pytest

from splitsieve.models import AuditReport, DatasetSummary, Finding, Severity
from splitsieve.reporters import render_html, render_report, render_rules, render_sarif


def _sample_report(xss_payload: str = "<script>alert(1)</script>") -> AuditReport:
    return AuditReport(
        mode="compare",
        tool_version="0.1.0",
        datasets=[
            DatasetSummary("train.csv", "csv", 10, 3, False, ["a", "b", "y"]),
            DatasetSummary("test.csv", "csv", 5, 3, False, ["a", "b", "y"]),
        ],
        findings=[
            Finding(
                rule_id="SSV-001",
                severity=Severity.CRITICAL,
                category="leakage",
                title=f"Leak {xss_payload}",
                message=f"Msg with pipe | and {xss_payload}",
                remediation="Deduplicate before splitting.",
                column="col<bad>",
                metric_name="overlapping_rows",
                metric_value=2,
                location="train.csv <-> test.csv",
                samples=(xss_payload,),
            )
        ],
        exit_code=2,
        generated_at="2026-12-27T00:00:00Z",
    )


def test_all_report_formats() -> None:
    report = _sample_report()

    term = render_report(report, "terminal", use_color=False)
    assert "SSV-001" in term
    assert "\033[" not in term

    data = json.loads(render_report(report, "json"))
    assert data["status"] == "FAIL"
    assert data["summary"]["critical"] == 1
    assert data["findings"][0]["rule_id"] == "SSV-001"

    md = render_report(report, "markdown")
    assert "## splitsieve Audit Report (`FAIL`)" in md
    assert "\\|" in md

    sarif = json.loads(render_sarif(report))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "splitsieve"
    assert sarif["runs"][0]["results"][0]["level"] == "error"
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 14


def test_html_report_escapes_untrusted_content_and_has_no_cdns() -> None:
    payload = "<img src=x onerror=alert('xss')>"
    html_out = render_html(_sample_report(xss_payload=payload))
    assert payload not in html_out
    assert "&lt;img src=x onerror=alert(&#x27;xss&#x27;)&gt;" in html_out
    assert "col&lt;bad&gt;" in html_out
    assert "https://" not in html_out
    assert "http://" not in html_out


def test_render_rules_and_invalid_format() -> None:
    assert "SSV-001" in render_rules("terminal")
    assert len(json.loads(render_rules("json"))) == 14
    assert "| `SSV-014` |" in render_rules("markdown")

    with pytest.raises(ValueError, match="Unsupported format"):
        render_report(_sample_report(), "xml")

    with pytest.raises(ValueError, match="Unsupported rules format"):
        render_rules("yaml")
