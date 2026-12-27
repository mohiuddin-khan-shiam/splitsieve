"""Command-line interface for splitsieve."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from splitsieve import __version__
from splitsieve.engine import audit_dataset, compare_datasets
from splitsieve.loaders import LoaderError, load_dataset
from splitsieve.reporters import render_report, render_rules

_REPORT_FORMATS = ("terminal", "json", "markdown", "sarif", "html")
_RULES_FORMATS = ("terminal", "json", "markdown")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="splitsieve",
        description=(
            "Zero-infrastructure ML dataset leakage, split integrity, and target-signal auditor."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"splitsieve {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # audit subcommand
    audit_cmd = subparsers.add_parser(
        "audit",
        help="Audit a single CSV, TSV, or JSONL dataset.",
    )
    audit_cmd.add_argument("file", help="Path to CSV, TSV, or JSONL dataset file.")
    audit_cmd.add_argument("--target-col", default=None, help="Target/label column name.")
    audit_cmd.add_argument(
        "--group-col",
        default=None,
        help="Entity/group column name (excluded from ID-proxy warnings).",
    )
    audit_cmd.add_argument(
        "--time-col",
        default=None,
        help="Timestamp column name (excluded from ID-proxy warnings).",
    )
    audit_cmd.add_argument(
        "--text-col",
        default=None,
        help="Free-text column name (excluded from ID-proxy warnings).",
    )
    audit_cmd.add_argument(
        "--format",
        dest="output_format",
        choices=_REPORT_FORMATS,
        default="terminal",
        help="Output format (default: terminal).",
    )
    audit_cmd.add_argument(
        "--out",
        default=None,
        help="Optional file path to write the rendered report instead of stdout.",
    )
    audit_cmd.add_argument(
        "--fail-on",
        choices=("warn", "critical"),
        default="warn",
        help="Severity threshold for non-zero exit code (default: warn).",
    )
    audit_cmd.add_argument(
        "--max-rows",
        type=int,
        default=None,
        help="Maximum number of rows to load from the dataset.",
    )
    audit_cmd.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color escapes in terminal output.",
    )

    # compare subcommand
    cmp_cmd = subparsers.add_parser(
        "compare",
        help="Compare train and test splits for leakage, overlap, and distribution shift.",
    )
    cmp_cmd.add_argument("train", help="Path to training split (CSV, TSV, or JSONL).")
    cmp_cmd.add_argument("test", help="Path to test/validation split (CSV, TSV, or JSONL).")
    cmp_cmd.add_argument("--target-col", default=None, help="Target/label column name.")
    cmp_cmd.add_argument("--group-col", default=None, help="Entity/group column name.")
    cmp_cmd.add_argument("--time-col", default=None, help="Timestamp column name.")
    cmp_cmd.add_argument(
        "--text-col",
        default=None,
        help="Explicit text column for near-duplicate Jaccard checks.",
    )
    cmp_cmd.add_argument(
        "--jaccard-threshold",
        type=float,
        default=0.8,
        help="Token-shingle Jaccard threshold for near-duplicates (default: 0.8).",
    )
    cmp_cmd.add_argument(
        "--max-pairs",
        type=int,
        default=50_000,
        help="Maximum candidate pair comparisons per text column (default: 50000).",
    )
    cmp_cmd.add_argument(
        "--format",
        dest="output_format",
        choices=_REPORT_FORMATS,
        default="terminal",
        help="Output format (default: terminal).",
    )
    cmp_cmd.add_argument(
        "--out",
        default=None,
        help="Optional file path to write the rendered report instead of stdout.",
    )
    cmp_cmd.add_argument(
        "--fail-on",
        choices=("warn", "critical"),
        default="warn",
        help="Severity threshold for non-zero exit code (default: warn).",
    )
    cmp_cmd.add_argument(
        "--max-rows",
        type=int,
        default=None,
        help="Maximum number of rows to load from each split.",
    )
    cmp_cmd.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color escapes in terminal output.",
    )

    # rules subcommand
    rules_cmd = subparsers.add_parser(
        "rules",
        help="List all registered audit rule IDs, severities, and remediations.",
    )
    rules_cmd.add_argument(
        "--format",
        dest="output_format",
        choices=_RULES_FORMATS,
        default="terminal",
        help="Output format (default: terminal).",
    )

    return parser


def _emit_output(content: str, out_path: str | None) -> None:
    if out_path is None:
        sys.stdout.write(content + "\n")
        return
    dest = Path(out_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(content + "\n", encoding="utf-8")


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning process exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "rules":
            _emit_output(render_rules(args.output_format), None)
            return 0

        use_color: bool | None = False if args.no_color else None
        if args.out is not None:
            use_color = False

        if args.command == "audit":
            table = load_dataset(args.file, max_rows=args.max_rows)
            report = audit_dataset(
                table,
                target_col=args.target_col,
                group_col=args.group_col,
                time_col=args.time_col,
                text_col=args.text_col,
                fail_on=args.fail_on,
            )
            rendered = render_report(report, args.output_format, use_color=use_color)
            _emit_output(rendered, args.out)
            return report.exit_code

        if args.command == "compare":
            train_table = load_dataset(args.train, max_rows=args.max_rows)
            test_table = load_dataset(args.test, max_rows=args.max_rows)
            report = compare_datasets(
                train_table,
                test_table,
                target_col=args.target_col,
                group_col=args.group_col,
                time_col=args.time_col,
                text_col=args.text_col,
                jaccard_threshold=args.jaccard_threshold,
                max_pairs=args.max_pairs,
                fail_on=args.fail_on,
            )
            rendered = render_report(report, args.output_format, use_color=use_color)
            _emit_output(rendered, args.out)
            return report.exit_code

    except (LoaderError, ValueError, OSError) as exc:
        sys.stderr.write(f"splitsieve error: {exc}\n")
        return 3

    return 0
