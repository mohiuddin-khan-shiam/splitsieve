"""splitsieve: zero-infrastructure ML dataset leakage and split integrity auditor."""

from splitsieve.engine import audit_dataset, compare_datasets, get_rules
from splitsieve.loaders import LoaderError, load_dataset
from splitsieve.models import (
    AuditReport,
    CheckSpec,
    DatasetSummary,
    DatasetTable,
    Finding,
    Severity,
)

__version__ = "0.1.0"

__all__ = [
    "AuditReport",
    "CheckSpec",
    "DatasetSummary",
    "DatasetTable",
    "Finding",
    "LoaderError",
    "Severity",
    "__version__",
    "audit_dataset",
    "compare_datasets",
    "get_rules",
    "load_dataset",
]
