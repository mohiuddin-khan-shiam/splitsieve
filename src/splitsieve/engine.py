"""Audit orchestration and exit-code policy engine for splitsieve."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from splitsieve.checks import (
    RULES,
    check_cross_split_duplicates,
    check_distribution_shifts,
    check_group_overlap,
    check_hygiene,
    check_id_proxy_columns,
    check_near_duplicate_text,
    check_pii,
    check_target_leakage,
    check_temporal_leakage,
    check_within_split_duplicates,
)
from splitsieve.models import (
    AuditReport,
    CheckSpec,
    DatasetSummary,
    DatasetTable,
    Finding,
    Severity,
)

TOOL_VERSION = "0.1.0"


def get_rules() -> tuple[CheckSpec, ...]:
    """Return all registered audit rule specifications."""
    return RULES


def _summarize(table: DatasetTable) -> DatasetSummary:
    return DatasetSummary(
        path=table.path,
        format=table.format,
        row_count=table.row_count,
        col_count=table.col_count,
        truncated=table.truncated,
        columns=list(table.columns),
    )


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (-f.severity.rank, f.rule_id, f.column or "", f.location or ""),
    )


def compute_exit_code(findings: list[Finding], fail_on: str = "warn") -> int:
    """Compute deterministic CLI exit code: 0 clean, 1 warn, 2 critical."""
    has_critical = any(f.severity is Severity.CRITICAL for f in findings)
    has_warn = any(f.severity is Severity.WARN for f in findings)

    if fail_on == "critical":
        return 2 if has_critical else 0
    if has_critical:
        return 2
    if has_warn:
        return 1
    return 0


def _validate_optional_column(
    table: DatasetTable,
    col_name: str | None,
    flag_label: str,
) -> None:
    if col_name is not None and col_name not in table.columns:
        raise ValueError(
            f"Column '{col_name}' specified via {flag_label} was not found in '{table.path}'. "
            f"Available columns: {', '.join(table.columns)}"
        )


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def audit_dataset(
    table: DatasetTable,
    *,
    target_col: str | None = None,
    group_col: str | None = None,
    time_col: str | None = None,
    text_col: str | None = None,
    fail_on: str = "warn",
) -> AuditReport:
    """Run all applicable single-dataset integrity, leakage, hygiene, and PII checks."""
    _validate_optional_column(table, target_col, "--target-col")
    _validate_optional_column(table, group_col, "--group-col")
    _validate_optional_column(table, time_col, "--time-col")
    _validate_optional_column(table, text_col, "--text-col")

    excluded_from_id_proxy = {
        c for c in (target_col, group_col, time_col, text_col) if c is not None
    }
    excluded_from_target = {c for c in (group_col, time_col, text_col) if c is not None}

    findings: list[Finding] = []
    findings.extend(check_within_split_duplicates(table, split_label="dataset"))
    if target_col is not None:
        findings.extend(
            check_target_leakage(
                table,
                target_col=target_col,
                excluded_cols=excluded_from_target,
                split_label="dataset",
            )
        )
    findings.extend(
        check_id_proxy_columns(table, excluded_cols=excluded_from_id_proxy, split_label="dataset")
    )
    findings.extend(check_hygiene(table, split_label="dataset"))
    findings.extend(check_pii(table, split_label="dataset"))

    ordered = _sort_findings(findings)
    config: dict[str, Any] = {
        "target_col": target_col,
        "group_col": group_col,
        "time_col": time_col,
        "text_col": text_col,
        "fail_on": fail_on,
    }
    return AuditReport(
        mode="audit",
        tool_version=TOOL_VERSION,
        datasets=[_summarize(table)],
        findings=ordered,
        config=config,
        exit_code=compute_exit_code(ordered, fail_on=fail_on),
        generated_at=_utc_now_iso(),
    )


def compare_datasets(
    train: DatasetTable,
    test: DatasetTable,
    *,
    target_col: str | None = None,
    group_col: str | None = None,
    time_col: str | None = None,
    text_col: str | None = None,
    jaccard_threshold: float = 0.8,
    max_pairs: int = 50_000,
    fail_on: str = "warn",
) -> AuditReport:
    """Run all cross-split leakage, shift, integrity, hygiene, and PII checks."""
    if not (0.0 < jaccard_threshold <= 1.0):
        raise ValueError("jaccard_threshold must be in the interval (0.0, 1.0].")
    if max_pairs <= 0:
        raise ValueError("max_pairs must be a positive integer.")

    for tbl in (train, test):
        _validate_optional_column(tbl, target_col, "--target-col")
        _validate_optional_column(tbl, group_col, "--group-col")
        _validate_optional_column(tbl, time_col, "--time-col")
        _validate_optional_column(tbl, text_col, "--text-col")

    excluded_declared = {c for c in (target_col, group_col, time_col, text_col) if c is not None}
    excluded_from_target = {c for c in (group_col, time_col, text_col) if c is not None}

    findings: list[Finding] = []
    # Cross-split leakage checks
    findings.extend(check_cross_split_duplicates(train, test))
    findings.extend(
        check_near_duplicate_text(
            train,
            test,
            text_col=text_col,
            threshold=jaccard_threshold,
            max_pairs=max_pairs,
        )
    )
    if group_col is not None:
        findings.extend(check_group_overlap(train, test, group_col=group_col))
    if time_col is not None:
        findings.extend(check_temporal_leakage(train, test, time_col=time_col))

    # Distribution & schema shifts
    findings.extend(
        check_distribution_shifts(
            train,
            test,
            target_col=target_col,
            excluded_cat_cols=excluded_declared,
        )
    )

    # Within-split integrity & leakage checks
    findings.extend(check_within_split_duplicates(train, split_label="train"))
    findings.extend(check_within_split_duplicates(test, split_label="test"))
    if target_col is not None:
        findings.extend(
            check_target_leakage(
                train,
                target_col=target_col,
                excluded_cols=excluded_from_target,
                split_label="train",
            )
        )
    findings.extend(
        check_id_proxy_columns(train, excluded_cols=excluded_declared, split_label="train")
    )
    findings.extend(check_hygiene(train, split_label="train"))
    findings.extend(check_hygiene(test, split_label="test"))
    findings.extend(check_pii(train, split_label="train"))
    findings.extend(check_pii(test, split_label="test"))

    ordered = _sort_findings(findings)
    config: dict[str, Any] = {
        "target_col": target_col,
        "group_col": group_col,
        "time_col": time_col,
        "text_col": text_col,
        "jaccard_threshold": jaccard_threshold,
        "max_pairs": max_pairs,
        "fail_on": fail_on,
    }
    return AuditReport(
        mode="compare",
        tool_version=TOOL_VERSION,
        datasets=[_summarize(train), _summarize(test)],
        findings=ordered,
        config=config,
        exit_code=compute_exit_code(ordered, fail_on=fail_on),
        generated_at=_utc_now_iso(),
    )
