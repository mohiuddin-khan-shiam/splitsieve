<p align="center">
  <img src="assets/logo.svg" alt="splitsieve logo" width="96" height="96">
</p>

<h1 align="center">splitsieve</h1>

<p align="center">
  <strong>Zero-infrastructure ML dataset leakage, split integrity, and target-signal auditor for CSV, TSV, and JSONL pipelines.</strong>
</p>

<p align="center">
  <a href="https://github.com/mohiuddin-khan-shiam/splitsieve/actions/workflows/ci.yml">
    <img src="https://github.com/mohiuddin-khan-shiam/splitsieve/actions/workflows/ci.yml/badge.svg" alt="CI">
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License">
  </a>
  <img src="https://img.shields.io/badge/python-3.10%2B-3776AB.svg" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/runtime%20deps-0-10b981.svg" alt="Zero runtime dependencies">
</p>

---

`splitsieve` catches silent machine-learning split bugs **before** they inflate your validation score or leak sensitive records into benchmarks. It runs anywhere Python 3.10+ is installed with **zero third-party runtime dependencies**, emitting human-readable terminal tables, JSON, GitHub Actions Markdown summaries, SARIF 2.1.0 for GitHub Code Scanning, and self-contained dark-mode HTML reports.

## What It Checks

`splitsieve` registers 14 deterministic audit rules (`SSV-001`–`SSV-014`):

| Rule | Severity | Category | Check |
| --- | --- | --- | --- |
| `SSV-001` | `CRITICAL` | Leakage | Cross-split exact duplicate rows (canonical SHA-256) |
| `SSV-002` | `WARN` | Integrity | Within-split exact duplicate rows |
| `SSV-003` | `CRITICAL` | Leakage | Cross-split near-duplicate text (token-shingle Jaccard with bounded pair budget) |
| `SSV-004` | `CRITICAL` | Leakage | Group / entity overlap across splits (`--group-col`) |
| `SSV-005` | `CRITICAL` | Leakage | Timestamp boundary inversion / future leakage (`--time-col`) |
| `SSV-006` | `CRITICAL`/`WARN` | Target leakage | Suspicious numeric Pearson / point-biserial correlation (`--target-col`) |
| `SSV-007` | `CRITICAL`/`WARN` | Target leakage | Single-feature purity / threshold accuracy proxy (`--target-col`) |
| `SSV-008` | `WARN` | Target leakage | Undeclared ID or 100%-unique categorical proxy columns |
| `SSV-009` | `WARN` | Hygiene | Constant / zero-variance columns |
| `SSV-010` | `WARN` | Hygiene | High-null columns (>= 50% missing) |
| `SSV-011` | `WARN` | Shift | Null-rate spike between splits (>= 20 percentage points) |
| `SSV-012` | `WARN` | Shift | Target class imbalance shift between splits (>= 15 percentage points) |
| `SSV-013` | `WARN` | Shift | Unseen categorical labels in test split |
| `SSV-014` | `CRITICAL` | Privacy | PII pattern exposure (emails, SSN-like, formatted phones, Luhn-valid cards) |

## Installation

From a local clone (recommended with `uv`):

```bash
uv sync --extra dev
uv run splitsieve --version
```

Or with standard `pip`:

```bash
pip install -e .
splitsieve --version
```

## Quick Start

### Compare a train/test split

```bash
splitsieve compare examples/train_clean.csv examples/test_clean.csv \
  --target-col churn \
  --group-col account_group \
  --time-col signup_date \
  --text-col review_text
```

Detect intentionally seeded leakage, temporal inversion, target proxy, and synthetic PII issues:

```bash
splitsieve compare examples/train_leaky.csv examples/test_leaky.csv \
  --target-col outcome \
  --group-col patient_id \
  --time-col event_date \
  --text-col clinical_note \
  --format html \
  --out audit-report.html
```

### Audit a single dataset

```bash
splitsieve audit examples/train_leaky.csv --target-col outcome --format json
```

### List registered rules

```bash
splitsieve rules
splitsieve rules --format markdown
```

## Output Formats & CI Integration

- `--format terminal` (default): ANSI-safe ASCII table summary (auto-disables color when piped or with `--no-color` / `NO_COLOR`).
- `--format json`: Structured machine-readable report (`schema_version: "1.0.0"`).
- `--format markdown`: GitHub Actions `$GITHUB_STEP_SUMMARY`-ready Markdown.
- `--format sarif`: SARIF 2.1.0 JSON for GitHub Code Scanning (`error`, `warning`, `note`).
- `--format html`: Self-contained dark-mode HTML report with zero external CDNs and strict HTML escaping.

### Exit Codes

| Code | Meaning |
| ---: | --- |
| `0` | Clean (`PASS`) or `INFO`-only findings (or `WARN` only when `--fail-on critical` is set) |
| `1` | Warning findings (`WARN`) with zero critical findings (default `--fail-on warn`) |
| `2` | At least one `CRITICAL` finding |
| `3` | Invalid arguments, missing file, missing column, or malformed CSV/TSV/JSONL |

## Development

```bash
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy src
```

## Documentation

- [Project Identity](PROJECT_IDENTITY.md)
- [Verification & Final Report](FINAL_REPORT.md)
- [Roadmap](ROADMAP.md)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)

## License

MIT License © 2026 S. M. Mohiuddin Khan Shiam. See [LICENSE](LICENSE).
