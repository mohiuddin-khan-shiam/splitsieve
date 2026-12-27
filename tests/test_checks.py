"""Unit tests for individual splitsieve detectors."""

from __future__ import annotations

from splitsieve.checks import (
    _luhn_valid,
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
from splitsieve.models import DatasetTable, Severity


def _table(path: str, rows: list[dict[str, str | None]]) -> DatasetTable:
    cols = list(rows[0].keys())
    return DatasetTable(path=path, format="csv", columns=cols, rows=rows)


def test_exact_duplicate_detectors() -> None:
    train = _table("train.csv", [{"a": "1", "b": "x"}, {"a": "1", "b": "x"}, {"a": "2", "b": "y"}])
    test = _table("test.csv", [{"a": "2", "b": "y"}, {"a": "3", "b": "z"}])

    within = check_within_split_duplicates(train, "train")
    assert len(within) == 1
    assert within[0].rule_id == "SSV-002"
    assert within[0].metric_value == 1

    cross = check_cross_split_duplicates(train, test)
    assert len(cross) == 1
    assert cross[0].rule_id == "SSV-001"
    assert cross[0].severity is Severity.CRITICAL


def test_near_duplicate_text_and_budget() -> None:
    train = _table(
        "train.csv",
        [
            {"text": "the quick brown fox jumps over the lazy dog near the river bank"},
            {"text": "completely unrelated finance quarterly summary report text here"},
        ],
    )
    test = _table(
        "test.csv",
        [{"text": "the quick brown fox jumps over the lazy dog near the river side"}],
    )
    findings = check_near_duplicate_text(train, test, text_col="text", threshold=0.6)
    assert len(findings) == 1
    assert findings[0].rule_id == "SSV-003"

    # Tight budget still handles cleanly without crash
    budgeted = check_near_duplicate_text(train, test, text_col="text", threshold=0.5, max_pairs=1)
    assert isinstance(budgeted, list)


def test_group_overlap_and_temporal_leakage() -> None:
    train = _table(
        "train.csv",
        [
            {"uid": "u1", "ts": "2025-01-01"},
            {"uid": "u2", "ts": "2025-03-01"},
        ],
    )
    test = _table(
        "test.csv",
        [
            {"uid": "u2", "ts": "2025-02-15"},
            {"uid": "u3", "ts": "2025-04-01"},
        ],
    )
    g = check_group_overlap(train, test, group_col="uid")
    assert len(g) == 1 and g[0].rule_id == "SSV-004"

    t = check_temporal_leakage(train, test, time_col="ts")
    assert len(t) == 1 and t[0].rule_id == "SSV-005"
    assert t[0].metric_value == 1


def test_target_leakage_numeric_and_purity() -> None:
    rows: list[dict[str, str | None]] = []
    for i in range(12):
        y = "1" if i % 2 == 0 else "0"
        leak_num = str(10.0 + (100.0 if y == "1" else 0.0) + i * 0.1)
        leak_cat = "pos_flag" if y == "1" else "neg_flag"
        # Nonlinear threshold proxy with lower correlation? Use extreme values on one side
        rows.append({"y": y, "leak_num": leak_num, "leak_cat": leak_cat})
    table = _table("t.csv", rows)
    findings = check_target_leakage(table, target_col="y", excluded_cols=set(), split_label="train")
    rule_ids = {f.rule_id for f in findings}
    assert "SSV-006" in rule_ids
    assert "SSV-007" in rule_ids


def test_id_proxy_hygiene_and_shifts() -> None:
    train = _table(
        "train.csv",
        [
            {"row_id": f"r{i}", "const": "v1", "sparse": None, "cat": "a", "y": "0"}
            if i < 8
            else {"row_id": f"r{i}", "const": "v1", "sparse": "ok", "cat": "b", "y": "1"}
            for i in range(12)
        ],
    )
    test = _table(
        "test.csv",
        [
            {"row_id": "t1", "const": "v1", "sparse": "ok", "cat": "c", "y": "1"},
            {"row_id": "t2", "const": "v1", "sparse": "ok", "cat": "a", "y": "1"},
            {"row_id": "t3", "const": "v1", "sparse": "ok", "cat": "b", "y": "1"},
            {"row_id": "t4", "const": "v1", "sparse": "ok", "cat": "b", "y": "0"},
        ],
    )
    id_f = check_id_proxy_columns(train, excluded_cols=set(), split_label="train")
    assert any(f.rule_id == "SSV-008" and f.column == "row_id" for f in id_f)

    hyg = check_hygiene(train, split_label="train")
    hyg_ids = {f.rule_id for f in hyg}
    assert "SSV-009" in hyg_ids
    assert "SSV-010" in hyg_ids

    shifts = check_distribution_shifts(train, test, target_col="y", excluded_cat_cols=set())
    shift_ids = {f.rule_id for f in shifts}
    assert "SSV-011" in shift_ids
    assert "SSV-012" in shift_ids
    assert "SSV-013" in shift_ids


def test_pii_and_luhn_validation() -> None:
    assert _luhn_valid("4111111111111111")
    assert not _luhn_valid("4111111111111112")
    assert not _luhn_valid("0000000000000000")

    table = _table(
        "pii.csv",
        [
            {"note": "email fake@example.com"},
            {"note": "ssn 123-45-6789"},
            {"note": "phone 555-010-1234"},
            {"note": "card 4111-1111-1111-1111"},
            {"note": "not a card 4111-1111-1111-1112"},
        ],
    )
    findings = check_pii(table, split_label="dataset")
    assert len(findings) == 1
    assert findings[0].rule_id == "SSV-014"
    assert findings[0].metric_value == 4
    # Ensure raw sensitive strings are masked in samples
    joined = " ".join(findings[0].samples)
    assert "fake@example.com" not in joined
    assert "123-45-6789" not in joined
    assert "4111-1111-1111-1111" not in joined
