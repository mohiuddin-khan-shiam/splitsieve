"""Tests for splitsieve data loaders."""

from __future__ import annotations

from pathlib import Path

import pytest

from splitsieve.loaders import (
    LoaderError,
    infer_column_type,
    is_null,
    load_dataset,
    parse_float,
    parse_timestamp,
)


def test_load_csv_and_max_rows(tmp_path: Path) -> None:
    csv_file = tmp_path / "sample.csv"
    csv_file.write_text("a,b,c\n1,hello,2025-01-01\n2,world,2025-01-02\n3,foo,2025-01-03\n")
    table = load_dataset(csv_file)
    assert table.format == "csv"
    assert table.columns == ["a", "b", "c"]
    assert table.row_count == 3
    assert table.truncated is False

    capped = load_dataset(csv_file, max_rows=2)
    assert capped.row_count == 2
    assert capped.truncated is True


def test_load_tsv(tmp_path: Path) -> None:
    tsv_file = tmp_path / "sample.tsv"
    tsv_file.write_text("col_x\tcol_y\n10\talpha\n20\tbeta\n")
    table = load_dataset(tsv_file)
    assert table.format == "tsv"
    assert table.row_count == 2
    assert table.rows[1]["col_y"] == "beta"


def test_load_jsonl(tmp_path: Path) -> None:
    jsonl_file = tmp_path / "sample.jsonl"
    jsonl_file.write_text(
        '{"id": 1, "label": true, "meta": {"k": "v"}}\n{"id": 2, "label": false, "extra": "ok"}\n'
    )
    table = load_dataset(jsonl_file)
    assert table.format == "jsonl"
    assert table.columns == ["id", "label", "meta", "extra"]
    assert table.rows[0]["label"] == "true"
    assert table.rows[0]["meta"] == '{"k":"v"}'
    assert table.rows[1]["extra"] == "ok"


def test_load_duplicate_headers_are_renamed(tmp_path: Path) -> None:
    csv_file = tmp_path / "dup_headers.csv"
    csv_file.write_text("x,x,\n1,2,3\n")
    table = load_dataset(csv_file)
    assert table.columns == ["x", "x_1", "col_2"]


def test_loader_error_cases(tmp_path: Path) -> None:
    with pytest.raises(LoaderError, match="not found"):
        load_dataset(tmp_path / "missing.csv")

    with pytest.raises(LoaderError, match="not a regular file"):
        load_dataset(tmp_path)

    with pytest.raises(LoaderError, match="positive integer"):
        load_dataset(tmp_path / "x.csv", max_rows=0)

    empty = tmp_path / "empty.csv"
    empty.write_text("   \n\n")
    with pytest.raises(LoaderError, match="empty"):
        load_dataset(empty)

    header_only = tmp_path / "header.csv"
    header_only.write_text("a,b\n")
    with pytest.raises(LoaderError, match="zero data rows"):
        load_dataset(header_only)

    bad_json = tmp_path / "bad.jsonl"
    bad_json.write_text("{not valid json}\n")
    with pytest.raises(LoaderError, match="Invalid JSON"):
        load_dataset(bad_json)

    array_json = tmp_path / "arr.jsonl"
    array_json.write_text("[1, 2, 3]\n")
    with pytest.raises(LoaderError, match="Expected JSON object"):
        load_dataset(array_json)

    plain_json = tmp_path / "data.json"
    plain_json.write_text('{"a": 1}\n')
    with pytest.raises(LoaderError, match=r"Unsupported '\.json'"):
        load_dataset(plain_json)


def test_type_helpers() -> None:
    assert is_null(None)
    assert is_null("")
    assert is_null(" NaN ")
    assert not is_null("hello")

    assert parse_float("3.14") == pytest.approx(3.14)
    assert parse_float("nan") is None
    assert parse_float("inf") is None

    ts1 = parse_timestamp("2025-01-10")
    ts2 = parse_timestamp("2025-01-11T00:00:00Z")
    assert ts1 is not None and ts2 is not None and ts2 > ts1
    assert parse_timestamp("1700000000") == pytest.approx(1700000000.0)
    assert parse_timestamp("1700000000000") == pytest.approx(1700000000.0)
    assert parse_timestamp("42") is None

    assert infer_column_type(["1", "2", "3"]) == "numeric"
    assert infer_column_type(["2025-01-01", "2025-01-02"]) == "datetime"
    assert infer_column_type(["true", "false", "yes"]) == "boolean"
    assert infer_column_type(["alpha", "beta", "gamma"]) == "text"
    assert infer_column_type([None, ""]) == "empty"
