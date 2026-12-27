"""Data models for splitsieve datasets, checks, findings, and audit reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Severity level assigned to an audit finding or rule."""

    INFO = "INFO"
    WARN = "WARN"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        if self is Severity.INFO:
            return 0
        if self is Severity.WARN:
            return 1
        return 2

    @property
    def sarif_level(self) -> str:
        if self is Severity.CRITICAL:
            return "error"
        if self is Severity.WARN:
            return "warning"
        return "note"


@dataclass(frozen=True, slots=True)
class CheckSpec:
    """Static metadata describing a registered audit rule."""

    rule_id: str
    name: str
    default_severity: Severity
    category: str
    description: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "default_severity": self.default_severity.value,
            "category": self.category,
            "description": self.description,
            "remediation": self.remediation,
        }


@dataclass(frozen=True, slots=True)
class DatasetTable:
    """In-memory tabular representation of a loaded CSV, TSV, or JSONL dataset."""

    path: str
    format: str
    columns: list[str]
    rows: list[dict[str, str | None]]
    truncated: bool = False
    delimiter: str | None = None

    @property
    def row_count(self) -> int:
        return len(self.rows)

    @property
    def col_count(self) -> int:
        return len(self.columns)


@dataclass(frozen=True, slots=True)
class DatasetSummary:
    """Summary metadata describing an audited dataset."""

    path: str
    format: str
    row_count: int
    col_count: int
    truncated: bool
    columns: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "format": self.format,
            "row_count": self.row_count,
            "col_count": self.col_count,
            "truncated": self.truncated,
            "columns": list(self.columns),
        }


@dataclass(frozen=True, slots=True)
class Finding:
    """A single audit finding emitted by a detector."""

    rule_id: str
    severity: Severity
    category: str
    title: str
    message: str
    remediation: str
    column: str | None = None
    metric_name: str | None = None
    metric_value: float | int | str | None = None
    location: str | None = None
    samples: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "category": self.category,
            "title": self.title,
            "message": self.message,
            "remediation": self.remediation,
            "column": self.column,
            "metric_name": self.metric_name,
            "metric_value": self.metric_value,
            "location": self.location,
            "samples": list(self.samples),
        }


@dataclass(frozen=True, slots=True)
class AuditReport:
    """Complete output of an `audit` or `compare` run."""

    mode: str
    tool_version: str
    datasets: list[DatasetSummary]
    findings: list[Finding]
    config: dict[str, Any] = field(default_factory=dict)
    exit_code: int = 0
    generated_at: str = ""

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is Severity.CRITICAL)

    @property
    def warn_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is Severity.WARN)

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is Severity.INFO)

    @property
    def status(self) -> str:
        if self.critical_count > 0:
            return "FAIL"
        if self.warn_count > 0:
            return "WARN"
        return "PASS"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0.0",
            "tool": {
                "name": "splitsieve",
                "version": self.tool_version,
            },
            "mode": self.mode,
            "generated_at": self.generated_at,
            "status": self.status,
            "exit_code": self.exit_code,
            "summary": {
                "total_findings": len(self.findings),
                "critical": self.critical_count,
                "warn": self.warn_count,
                "info": self.info_count,
            },
            "datasets": [d.to_dict() for d in self.datasets],
            "config": self.config,
            "findings": [f.to_dict() for f in self.findings],
        }
