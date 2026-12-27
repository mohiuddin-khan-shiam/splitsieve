"""Tests for the splitsieve policy engine."""

from __future__ import annotations

from pathlib import Path

import pytest

from splitsieve.engine import audit_dataset, compare_datasets, compute_exit_code, get_rules
from splitsieve.loaders import load_dataset
from splitsieve.models import Finding, Severity

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


def test_rules_registry_complete() -> None:
    rules = get_rules()
    assert len(rules) == 14
    ids = [r.rule_id for r in rules]
    assert ids == sorted(ids)
    assert len(set(ids)) == len(ids)


def test_compute_exit_code_policies() -> None:
    info = Finding("SSV-000", Severity.INFO, "c", "t", "m", "r")
    warn = Finding("SSV-009", Severity.WARN, "c", "t", "m", "r")
    crit = Finding("SSV-001", Severity.CRITICAL, "c", "t", "m", "r")

    assert compute_exit_code([], fail_on="warn") == 0
    assert compute_exit_code([info], fail_on="warn") == 0
    assert compute_exit_code([warn], fail_on="warn") == 1
    assert compute_exit_code([warn], fail_on="critical") == 0
    assert compute_exit_code([crit], fail_on="warn") == 2
    assert compute_exit_code([crit], fail_on="critical") == 2


def test_clean_examples_pass() -> None:
    train = load_dataset(EXAMPLES_DIR / "train_clean.csv")
    test = load_dataset(EXAMPLES_DIR / "test_clean.csv")
    report = compare_datasets(
        train,
        test,
        target_col="churn",
        group_col="account_group",
        time_col="signup_date",
        text_col="review_text",
    )
    assert report.exit_code == 0, [f.to_dict() for f in report.findings]
    assert report.status == "PASS"


def test_leaky_examples_fail_with_expected_rules() -> None:
    train = load_dataset(EXAMPLES_DIR / "train_leaky.csv")
    test = load_dataset(EXAMPLES_DIR / "test_leaky.csv")
    report = compare_datasets(
        train,
        test,
        target_col="outcome",
        group_col="patient_id",
        time_col="event_date",
        text_col="clinical_note",
    )
    assert report.exit_code == 2
    assert report.status == "FAIL"
    found_ids = {f.rule_id for f in report.findings}
    expected = {"SSV-001", "SSV-002", "SSV-003", "SSV-004", "SSV-005", "SSV-006", "SSV-014"}
    assert expected.issubset(found_ids)


def test_invalid_columns_and_params_raise() -> None:
    train = load_dataset(EXAMPLES_DIR / "train_clean.csv")
    test = load_dataset(EXAMPLES_DIR / "test_clean.csv")

    with pytest.raises(ValueError, match="missing_col"):
        audit_dataset(train, target_col="missing_col")

    with pytest.raises(ValueError, match="jaccard_threshold"):
        compare_datasets(train, test, jaccard_threshold=1.5)

    with pytest.raises(ValueError, match="max_pairs"):
        compare_datasets(train, test, max_pairs=0)
