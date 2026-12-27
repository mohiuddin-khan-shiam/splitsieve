"""End-to-end CLI tests verifying subcommands, formats, and exit codes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from splitsieve.cli import main

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


def test_cli_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert "splitsieve 0.1.0" in capsys.readouterr().out


def test_cli_rules(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["rules", "--format", "json"])
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data) == 14


def test_cli_compare_clean_and_leaky(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    clean_code = main(
        [
            "compare",
            str(EXAMPLES_DIR / "train_clean.csv"),
            str(EXAMPLES_DIR / "test_clean.csv"),
            "--target-col",
            "churn",
            "--group-col",
            "account_group",
            "--time-col",
            "signup_date",
            "--text-col",
            "review_text",
            "--no-color",
        ]
    )
    assert clean_code == 0
    assert "PASS" in capsys.readouterr().out

    out_html = tmp_path / "report.html"
    leaky_code = main(
        [
            "compare",
            str(EXAMPLES_DIR / "train_leaky.csv"),
            str(EXAMPLES_DIR / "test_leaky.csv"),
            "--target-col",
            "outcome",
            "--group-col",
            "patient_id",
            "--time-col",
            "event_date",
            "--text-col",
            "clinical_note",
            "--format",
            "html",
            "--out",
            str(out_html),
        ]
    )
    assert leaky_code == 2
    assert out_html.exists()
    content = out_html.read_text(encoding="utf-8")
    assert "splitsieve Audit Report" in content


def test_cli_audit_and_error_exit_code(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = main(
        [
            "audit",
            str(EXAMPLES_DIR / "train_clean.csv"),
            "--target-col",
            "churn",
            "--group-col",
            "account_group",
            "--time-col",
            "signup_date",
            "--text-col",
            "review_text",
            "--format",
            "json",
        ]
    )
    assert code == 0
    assert json.loads(capsys.readouterr().out)["status"] == "PASS"

    err_code = main(["audit", str(tmp_path / "nonexistent.csv")])
    assert err_code == 3
    assert "splitsieve error:" in capsys.readouterr().err
