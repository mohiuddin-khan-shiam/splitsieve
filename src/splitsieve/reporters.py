"""Output reporters for splitsieve: terminal, JSON, Markdown, SARIF 2.1.0, and HTML."""

from __future__ import annotations

import html
import json
import os
import sys
from pathlib import Path
from typing import Any

from splitsieve.checks import RULES
from splitsieve.models import AuditReport, Severity


def _supports_color(use_color: bool | None) -> bool:
    if use_color is False:
        return False
    if os.environ.get("NO_COLOR"):
        return False
    if use_color is True:
        return True
    return sys.stdout.isatty()


def _ansi(text: str, code: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"\033[{code}m{text}\033[0m"


def _severity_color(severity: Severity) -> str:
    if severity is Severity.CRITICAL:
        return "1;31"
    if severity is Severity.WARN:
        return "1;33"
    return "1;36"


def render_terminal(report: AuditReport, *, use_color: bool | None = None) -> str:
    """Render an ANSI-safe terminal summary table using zero third-party packages."""
    color = _supports_color(use_color)
    sep = "=" * 78
    sub = "-" * 78
    lines: list[str] = [
        sep,
        _ansi(f"splitsieve v{report.tool_version}  |  mode: {report.mode}", "1;37", color),
        sep,
    ]
    for idx, ds in enumerate(report.datasets):
        label = (
            "train" if report.mode == "compare" and idx == 0 else ("test" if idx == 1 else "file")
        )
        trunc = " [TRUNCATED]" if ds.truncated else ""
        lines.append(
            f"  {label:<6}: {ds.path} ({ds.format.upper()}, "
            f"{ds.row_count} rows, {ds.col_count} cols){trunc}"
        )
    lines.append(sub)

    status_code = (
        "1;31" if report.status == "FAIL" else ("1;33" if report.status == "WARN" else "1;32")
    )
    status_badge = _ansi(report.status, status_code, color)
    lines.append(
        f"  Status: {status_badge}  |  "
        f"CRITICAL: {report.critical_count}  |  "
        f"WARN: {report.warn_count}  |  "
        f"INFO: {report.info_count}  |  "
        f"Exit code: {report.exit_code}"
    )
    lines.append(sep)

    if not report.findings:
        lines.append(_ansi("  No leakage, integrity, shift, or PII issues detected.", "32", color))
        lines.append(sep)
        return "\n".join(lines)

    header = f"  {'RULE':<8} {'SEVERITY':<10} {'COLUMN':<18} {'SUMMARY'}"
    lines.append(_ansi(header, "1", color))
    lines.append(sub)
    for finding in report.findings:
        sev_label = _ansi(
            f"{finding.severity.value:<10}",
            _severity_color(finding.severity),
            color,
        )
        col_display = (finding.column or "-")[:18]
        lines.append(f"  {finding.rule_id:<8} {sev_label} {col_display:<18} {finding.title}")
        lines.append(f"           {finding.message}")
        if finding.samples:
            sample_preview = ", ".join(finding.samples[:3])
            lines.append(f"           samples: {sample_preview}")
        lines.append(f"           fix: {finding.remediation}")
    lines.append(sep)
    return "\n".join(lines)


def render_json(report: AuditReport) -> str:
    """Render report as formatted UTF-8 JSON."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").replace("\r", "")


def render_markdown(report: AuditReport) -> str:
    """Render GitHub Actions Job Summary compatible Markdown."""
    lines: list[str] = [
        f"## splitsieve Audit Report (`{report.status}`)",
        "",
        f"- **Version:** `v{report.tool_version}`",
        f"- **Mode:** `{report.mode}`",
        f"- **Exit code:** `{report.exit_code}`",
        f"- **Findings:** `{report.critical_count}` CRITICAL | "
        f"`{report.warn_count}` WARN | `{report.info_count}` INFO",
        "",
        "### Datasets",
        "",
        "| Role | Path | Format | Rows | Columns |",
        "| --- | --- | --- | ---: | ---: |",
    ]
    for idx, ds in enumerate(report.datasets):
        role = (
            "train"
            if report.mode == "compare" and idx == 0
            else ("test" if idx == 1 else "dataset")
        )
        lines.append(
            f"| {role} | `{_md_escape(ds.path)}` | `{ds.format.upper()}` | "
            f"{ds.row_count} | {ds.col_count} |"
        )
    lines.append("")

    if not report.findings:
        lines.append("> No leakage, integrity, shift, or PII findings were detected.")
        return "\n".join(lines)

    lines.extend(
        [
            "### Findings",
            "",
            "| Rule | Severity | Column | Finding | Remediation |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for finding in report.findings:
        col = f"`{_md_escape(finding.column)}`" if finding.column else "—"
        lines.append(
            f"| `{finding.rule_id}` | **{finding.severity.value}** | {col} | "
            f"**{_md_escape(finding.title)}** — {_md_escape(finding.message)} | "
            f"{_md_escape(finding.remediation)} |"
        )
    return "\n".join(lines)


def _to_uri(path_str: str) -> str:
    p = Path(path_str)
    # Normalize slashes for portable SARIF artifact URIs
    return p.as_posix()


def render_sarif(report: AuditReport) -> str:
    """Render SARIF 2.1.0 JSON suitable for GitHub Code Scanning."""
    driver_rules: list[dict[str, Any]] = [
        {
            "id": spec.rule_id,
            "name": spec.name,
            "shortDescription": {"text": spec.name.replace("-", " ").title()},
            "fullDescription": {"text": spec.description},
            "help": {"text": spec.remediation},
            "defaultConfiguration": {"level": spec.default_severity.sarif_level},
            "properties": {"category": spec.category},
        }
        for spec in RULES
    ]

    primary_uri = _to_uri(report.datasets[-1].path) if report.datasets else "dataset"
    results: list[dict[str, Any]] = []
    for finding in report.findings:
        artifact_uri = primary_uri
        if finding.location and "<->" not in finding.location:
            artifact_uri = _to_uri(finding.location)
        elif report.datasets:
            artifact_uri = _to_uri(report.datasets[-1].path)

        result_entry: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": finding.severity.sarif_level,
            "message": {"text": f"{finding.title}: {finding.message}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": artifact_uri},
                        "region": {"startLine": 1},
                    }
                }
            ],
            "properties": {
                "category": finding.category,
                "column": finding.column,
                "metric_name": finding.metric_name,
                "metric_value": finding.metric_value,
                "remediation": finding.remediation,
                "samples": list(finding.samples),
            },
        }
        results.append(result_entry)

    sarif: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "splitsieve",
                        "version": report.tool_version,
                        "informationUri": "https://github.com/mohiuddin-khan-shiam/splitsieve",
                        "rules": driver_rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def render_html(report: AuditReport) -> str:
    """Render a self-contained dark-mode HTML report with zero external CDNs."""
    esc = html.escape
    dataset_rows = []
    for idx, ds in enumerate(report.datasets):
        role = (
            "train"
            if report.mode == "compare" and idx == 0
            else ("test" if idx == 1 else "dataset")
        )
        trunc_badge = ' <span class="badge warn">TRUNCATED</span>' if ds.truncated else ""
        dataset_rows.append(
            f"<tr>"
            f"<td><span class='pill'>{esc(role)}</span></td>"
            f"<td class='mono'>{esc(ds.path)}{trunc_badge}</td>"
            f"<td>{esc(ds.format.upper())}</td>"
            f"<td class='num'>{ds.row_count}</td>"
            f"<td class='num'>{ds.col_count}</td>"
            f"</tr>"
        )

    finding_cards = []
    for f in report.findings:
        sev_cls = f.severity.value.lower()
        col_html = f"<span class='chip'>col: {esc(f.column)}</span>" if f.column else ""
        metric_html = (
            f"<span class='chip'>{esc(f.metric_name)}: {esc(str(f.metric_value))}</span>"
            if f.metric_name is not None and f.metric_value is not None
            else ""
        )
        sample_html = ""
        if f.samples:
            sample_items = "".join(f"<li><code>{esc(s)}</code></li>" for s in f.samples)
            sample_html = f"<ul class='samples'>{sample_items}</ul>"
        finding_cards.append(
            f"<article class='card finding {sev_cls}' data-severity='{sev_cls}'>"
            f"<div class='finding-head'>"
            f"<span class='badge {sev_cls}'>{esc(f.severity.value)}</span>"
            f"<span class='rule-id'>{esc(f.rule_id)}</span>"
            f"<h3>{esc(f.title)}</h3>"
            f"</div>"
            f"<div class='chips'>{col_html}{metric_html}"
            f"<span class='chip'>{esc(f.category)}</span></div>"
            f"<p>{esc(f.message)}</p>"
            f"{sample_html}"
            f"<p class='fix'><strong>Remediation:</strong> {esc(f.remediation)}</p>"
            f"</article>"
        )

    findings_section = (
        "\n".join(finding_cards)
        if finding_cards
        else (
            "<div class='card clean'>No leakage, integrity, shift, or PII findings detected.</div>"
        )
    )
    status_cls = report.status.lower()

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>splitsieve Audit Report — {esc(report.status)}</title>
  <style>
    :root {{
      --bg: #0b1120;
      --surface: #111827;
      --surface-alt: #1f2937;
      --border: #334155;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --pass: #10b981;
      --warn: #f59e0b;
      --critical: #ef4444;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .wrap {{ max-width: 1080px; margin: 0 auto; padding: 28px 20px 60px; }}
    header {{
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
      gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 18px; margin-bottom: 24px;
    }}
    h1 {{ margin: 0; font-size: 1.6rem; letter-spacing: -0.02em; }}
    .meta {{ color: var(--muted); font-size: 0.9rem; margin-top: 4px; }}
    .status-pill {{
      padding: 6px 14px; border-radius: 999px; font-weight: 700; font-size: 0.85rem;
      letter-spacing: 0.04em; border: 1px solid transparent;
    }}
    .status-pill.pass {{ background: rgba(16,185,129,.15); color: #34d399; border-color: #10b981; }}
    .status-pill.warn {{ background: rgba(245,158,11,.15); color: #fbbf24; border-color: #f59e0b; }}
    .status-pill.fail {{ background: rgba(239,68,68,.15); color: #f87171; border-color: #ef4444; }}
    .grid {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 14px; margin-bottom: 24px;
    }}
    .card {{
      background: var(--surface); border: 1px solid var(--border);
      border-radius: 12px; padding: 16px 18px;
    }}
    .kpi-label {{ color: var(--muted); font-size: 0.8rem; text-transform: uppercase; }}
    .kpi-val {{ font-size: 1.9rem; font-weight: 700; margin-top: 4px; }}
    .kpi-val.critical {{ color: var(--critical); }}
    .kpi-val.warn {{ color: var(--warn); }}
    .kpi-val.info {{ color: var(--accent); }}
    h2 {{ font-size: 1.15rem; margin: 26px 0 12px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
    th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); }}
    th {{ color: var(--muted); font-weight: 600; font-size: 0.8rem; text-transform: uppercase; }}
    td.num, th.num {{ text-align: right; }}
    .mono, code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
    .pill {{
      display: inline-block; padding: 2px 8px; border-radius: 6px;
      background: var(--surface-alt); color: var(--accent); font-size: 0.8rem;
    }}
    .filters {{ display: flex; gap: 8px; margin-bottom: 14px; flex-wrap: wrap; }}
    .filter-btn {{
      background: var(--surface); color: var(--text); border: 1px solid var(--border);
      border-radius: 999px; padding: 5px 12px; font-size: 0.82rem; cursor: pointer;
    }}
    .filter-btn.active {{ border-color: var(--accent); color: var(--accent); }}
    .finding {{ margin-bottom: 12px; border-left: 4px solid var(--border); }}
    .finding.critical {{ border-left-color: var(--critical); }}
    .finding.warn {{ border-left-color: var(--warn); }}
    .finding.info {{ border-left-color: var(--accent); }}
    .finding-head {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
    .finding-head h3 {{ margin: 0; font-size: 1rem; }}
    .rule-id {{ color: var(--muted); font-family: monospace; font-size: 0.85rem; }}
    .badge {{
      padding: 2px 8px; border-radius: 6px; font-size: 0.72rem; font-weight: 700;
      letter-spacing: 0.04em;
    }}
    .badge.critical {{ background: rgba(239,68,68,.2); color: #f87171; }}
    .badge.warn {{ background: rgba(245,158,11,.2); color: #fbbf24; }}
    .badge.info {{ background: rgba(56,189,248,.2); color: #7dd3fc; }}
    .chips {{ display: flex; gap: 8px; flex-wrap: wrap; margin: 10px 0 6px; }}
    .chip {{
      background: var(--surface-alt); border: 1px solid var(--border);
      border-radius: 6px; padding: 2px 8px; font-size: 0.78rem; color: var(--muted);
    }}
    .samples {{ margin: 8px 0; padding-left: 18px; color: var(--muted); font-size: 0.85rem; }}
    .fix {{ color: #cbd5e1; font-size: 0.9rem; margin-bottom: 0; }}
    .clean {{ border-color: var(--pass); color: #34d399; font-weight: 600; }}
    footer {{ margin-top: 32px; color: var(--muted); font-size: 0.82rem; text-align: center; }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>splitsieve Audit Report</h1>
        <div class="meta">
          v{esc(report.tool_version)} &middot; mode: {esc(report.mode)} &middot;
          generated: {esc(report.generated_at)} &middot; exit code: {report.exit_code}
        </div>
      </div>
      <span class="status-pill {status_cls}">{esc(report.status)}</span>
    </header>

    <section class="grid" aria-label="Summary metrics">
      <div class="card"><div class="kpi-label">Critical</div>
        <div class="kpi-val critical">{report.critical_count}</div></div>
      <div class="card"><div class="kpi-label">Warnings</div>
        <div class="kpi-val warn">{report.warn_count}</div></div>
      <div class="card"><div class="kpi-label">Info</div>
        <div class="kpi-val info">{report.info_count}</div></div>
      <div class="card"><div class="kpi-label">Total Findings</div>
        <div class="kpi-val">{len(report.findings)}</div></div>
    </section>

    <section>
      <h2>Datasets</h2>
      <div class="card" style="padding:0; overflow-x:auto;">
        <table>
          <thead><tr><th>Role</th><th>Path</th><th>Format</th>
            <th class="num">Rows</th><th class="num">Columns</th></tr></thead>
          <tbody>{"".join(dataset_rows)}</tbody>
        </table>
      </div>
    </section>

    <section>
      <h2>Findings</h2>
      <div class="filters">
        <button class="filter-btn active" type="button" data-filter="all">All</button>
        <button class="filter-btn" type="button" data-filter="critical">Critical</button>
        <button class="filter-btn" type="button" data-filter="warn">Warn</button>
        <button class="filter-btn" type="button" data-filter="info">Info</button>
      </div>
      {findings_section}
    </section>

    <footer>
      Generated by splitsieve v{esc(report.tool_version)} (zero external dependencies)
    </footer>
  </div>
  <script>
    (function () {{
      var buttons = document.querySelectorAll('.filter-btn');
      var cards = document.querySelectorAll('.finding');
      buttons.forEach(function (btn) {{
        btn.addEventListener('click', function () {{
          buttons.forEach(function (b) {{ b.classList.remove('active'); }});
          btn.classList.add('active');
          var target = btn.getAttribute('data-filter');
          cards.forEach(function (card) {{
            var show = target === 'all' || card.getAttribute('data-severity') === target;
            card.style.display = show ? '' : 'none';
          }});
        }});
      }});
    }})();
  </script>
</body>
</html>
"""


def render_report(
    report: AuditReport,
    fmt: str,
    *,
    use_color: bool | None = None,
) -> str:
    """Dispatch report rendering by format name."""
    normalized = fmt.lower()
    if normalized == "terminal":
        return render_terminal(report, use_color=use_color)
    if normalized == "json":
        return render_json(report)
    if normalized == "markdown":
        return render_markdown(report)
    if normalized == "sarif":
        return render_sarif(report)
    if normalized == "html":
        return render_html(report)
    raise ValueError(
        f"Unsupported format '{fmt}'. Choose from: terminal, json, markdown, sarif, html."
    )


def render_rules(fmt: str = "terminal") -> str:
    """Render the static registry of splitsieve audit rules."""
    normalized = fmt.lower()
    if normalized == "json":
        return json.dumps([spec.to_dict() for spec in RULES], indent=2, ensure_ascii=False)
    if normalized == "markdown":
        lines = [
            "| Rule ID | Name | Severity | Category | Description | Remediation |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for spec in RULES:
            lines.append(
                f"| `{spec.rule_id}` | `{spec.name}` | **{spec.default_severity.value}** | "
                f"{spec.category} | {_md_escape(spec.description)} | "
                f"{_md_escape(spec.remediation)} |"
            )
        return "\n".join(lines)
    if normalized == "terminal":
        sep = "=" * 78
        lines = [sep, "splitsieve Registered Audit Rules", sep]
        for spec in RULES:
            lines.append(
                f"{spec.rule_id:<8} [{spec.default_severity.value:<8}] "
                f"{spec.name} ({spec.category})"
            )
            lines.append(f"         {spec.description}")
            lines.append(f"         fix: {spec.remediation}")
        lines.append(sep)
        return "\n".join(lines)
    raise ValueError(f"Unsupported rules format '{fmt}'. Choose from: terminal, json, markdown.")
