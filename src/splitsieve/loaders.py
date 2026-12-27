"""Resilient CSV, TSV, and JSONL loaders using only the Python standard library."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from splitsieve.models import DatasetTable

_NULL_TOKENS = frozenset({"", "null", "none", "nan", "na", "n/a", "nil"})
_BOOL_TRUE = frozenset({"true", "yes", "1"})
_BOOL_FALSE = frozenset({"false", "no", "0"})


class LoaderError(ValueError):
    """Raised when a dataset file cannot be safely loaded or parsed."""


def is_null(value: str | None) -> bool:
    """Return True if a cell value represents a missing/null entry."""
    if value is None:
        return True
    return value.strip().lower() in _NULL_TOKENS


def parse_float(value: str | None) -> float | None:
    """Parse a value into a finite float if possible, else return None."""
    if is_null(value):
        return None
    assert value is not None
    cleaned = value.strip()
    try:
        num = float(cleaned)
    except ValueError:
        return None
    # Reject NaN and infinities
    if num != num or num in (float("inf"), float("-inf")):
        return None
    return num


def parse_timestamp(value: str | None) -> float | None:
    """Parse an ISO-8601 date/datetime or epoch timestamp into UTC epoch seconds."""
    if is_null(value):
        return None
    assert value is not None
    text = value.strip()
    # Direct numeric epoch handling (ignore tiny integers unlikely to be epochs unless huge)
    try:
        numeric = float(text)
    except ValueError:
        numeric = None
    if numeric is not None and numeric == numeric:
        # Accept Unix epoch seconds (>= 1e8, ~1973) or milliseconds (>= 1e11)
        if abs(numeric) >= 1e11:
            return numeric / 1000.0
        if abs(numeric) >= 1e8:
            return numeric
        return None

    iso_candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        dt = datetime.fromisoformat(iso_candidate)
    except ValueError:
        dt = None
    if dt is None:
        for fmt in (
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d %H:%M",
            "%Y/%m/%d %H:%M:%S",
            "%Y/%m/%d",
            "%Y-%m-%d",
        ):
            try:
                dt = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def infer_column_type(values: list[str | None]) -> str:
    """Infer coarse logical type: 'empty', 'numeric', 'datetime', 'boolean', or 'text'."""
    non_null = [v.strip() for v in values if not is_null(v) and v is not None]
    if not non_null:
        return "empty"

    sample = non_null[:500]
    total = len(sample)

    num_hits = sum(1 for v in sample if parse_float(v) is not None)
    if num_hits / total >= 0.9:
        return "numeric"

    dt_hits = sum(1 for v in sample if parse_timestamp(v) is not None)
    if dt_hits / total >= 0.9:
        return "datetime"

    bool_hits = sum(1 for v in sample if v.strip().lower() in (_BOOL_TRUE | _BOOL_FALSE))
    if bool_hits / total >= 0.95:
        return "boolean"

    return "text"


def _detect_format(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix == ".csv":
        return "csv"
    if suffix in {".tsv", ".tab"}:
        return "tsv"
    if suffix in {".jsonl", ".ndjson"}:
        return "jsonl"
    if suffix == ".json":
        raise LoaderError(
            f"Unsupported '.json' extension for '{path}'. Convert to JSONL (.jsonl), CSV, or TSV."
        )
    # Fallback sniff from first non-empty line
    try:
        with path.open("r", encoding="utf-8-sig", errors="replace") as handle:
            for line in handle:
                stripped = line.strip()
                if stripped:
                    if stripped.startswith("{"):
                        return "jsonl"
                    if "\t" in stripped and "," not in stripped:
                        return "tsv"
                    return "csv"
    except OSError as exc:
        raise LoaderError(f"Unable to read '{path}': {exc}") from exc
    return "csv"


def _normalize_cell(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    text = str(value)
    return text if text != "" else None


def _sniff_delimiter(sample: str, default: str) -> str:
    if not sample.strip():
        return default
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",\t;|")
        return dialect.delimiter
    except csv.Error:
        return default


def _load_delimited(
    path: Path,
    fmt: str,
    max_rows: int | None,
) -> DatasetTable:
    default_delim = "\t" if fmt == "tsv" else ","
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            sample = handle.read(8192)
            if not sample.strip():
                raise LoaderError(f"Dataset file '{path}' is empty.")
            handle.seek(0)
            delimiter = default_delim if fmt == "tsv" else _sniff_delimiter(sample, default_delim)
            reader = csv.reader(handle, delimiter=delimiter)
            try:
                raw_header = next(reader)
            except StopIteration as exc:
                raise LoaderError(f"Dataset file '{path}' has no header row.") from exc

            columns = [col.strip() for col in raw_header]
            if not columns or all(c == "" for c in columns):
                raise LoaderError(f"Dataset file '{path}' contains an empty header row.")

            # Deduplicate duplicate column names deterministically
            seen: dict[str, int] = {}
            unique_columns: list[str] = []
            for idx, col in enumerate(columns):
                base = col if col else f"col_{idx}"
                count = seen.get(base, 0)
                seen[base] = count + 1
                unique_columns.append(base if count == 0 else f"{base}_{count}")

            rows: list[dict[str, str | None]] = []
            truncated = False
            for raw_row in reader:
                if not raw_row or all(cell.strip() == "" for cell in raw_row):
                    continue
                if max_rows is not None and len(rows) >= max_rows:
                    truncated = True
                    break
                row: dict[str, str | None] = {}
                for idx, col_name in enumerate(unique_columns):
                    cell = raw_row[idx] if idx < len(raw_row) else None
                    row[col_name] = cell if (cell is not None and cell != "") else None
                rows.append(row)
    except UnicodeDecodeError as exc:
        raise LoaderError(f"Dataset file '{path}' is not valid UTF-8: {exc}") from exc
    except OSError as exc:
        raise LoaderError(f"Unable to read '{path}': {exc}") from exc

    if not rows:
        raise LoaderError(f"Dataset file '{path}' contains a header but zero data rows.")

    return DatasetTable(
        path=str(path),
        format=fmt,
        columns=unique_columns,
        rows=rows,
        truncated=truncated,
        delimiter=delimiter,
    )


def _load_jsonl(path: Path, max_rows: int | None) -> DatasetTable:
    raw_records: list[dict[str, str | None]] = []
    columns_order: list[str] = []
    seen_cols: set[str] = set()
    truncated = False

    try:
        with path.open("r", encoding="utf-8-sig") as handle:
            for line_no, line in enumerate(handle, start=1):
                stripped = line.strip()
                if not stripped:
                    continue
                if max_rows is not None and len(raw_records) >= max_rows:
                    truncated = True
                    break
                try:
                    parsed = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    raise LoaderError(
                        f"Invalid JSON on line {line_no} of '{path}': {exc.msg}"
                    ) from exc
                if not isinstance(parsed, dict):
                    raise LoaderError(
                        f"Expected JSON object on line {line_no} of '{path}', "
                        f"got {type(parsed).__name__}."
                    )
                record: dict[str, str | None] = {}
                for key, val in parsed.items():
                    col = str(key).strip()
                    if col not in seen_cols:
                        seen_cols.add(col)
                        columns_order.append(col)
                    record[col] = _normalize_cell(val)
                raw_records.append(record)
    except UnicodeDecodeError as exc:
        raise LoaderError(f"Dataset file '{path}' is not valid UTF-8: {exc}") from exc
    except OSError as exc:
        raise LoaderError(f"Unable to read '{path}': {exc}") from exc

    if not raw_records:
        raise LoaderError(f"Dataset file '{path}' is empty or contains zero JSONL records.")

    # Align all rows to full column set
    rows: list[dict[str, str | None]] = []
    for rec in raw_records:
        rows.append({col: rec.get(col) for col in columns_order})

    return DatasetTable(
        path=str(path),
        format="jsonl",
        columns=columns_order,
        rows=rows,
        truncated=truncated,
        delimiter=None,
    )


def load_dataset(path: str | Path, max_rows: int | None = None) -> DatasetTable:
    """Load a CSV, TSV, or JSONL dataset safely into a DatasetTable."""
    if max_rows is not None and max_rows <= 0:
        raise LoaderError("max_rows must be a positive integer.")

    file_path = Path(path)
    if not file_path.exists():
        raise LoaderError(f"Dataset file not found: '{file_path}'.")
    if not file_path.is_file():
        raise LoaderError(f"Dataset path is not a regular file: '{file_path}'.")

    fmt = _detect_format(file_path)
    if fmt == "jsonl":
        return _load_jsonl(file_path, max_rows=max_rows)
    return _load_delimited(file_path, fmt=fmt, max_rows=max_rows)
