# Final Verification Report — `splitsieve` v0.1.0

**Date:** 2026-12-27  
**Environment:** Windows (`win32`), Python `3.12.13` (via `uv 0.11.25`), zero third-party runtime dependencies  
**Repository:** `https://github.com/mohiuddin-khan-shiam/splitsieve`

---

## 1. Automated Quality Checks

| Check | Command | Result |
| --- | --- | --- |
| Unit, security & CLI tests | `uv run pytest -v` | **24 passed in 0.42s** (0 failed) |
| Linter | `uv run ruff check .` | **All checks passed!** (0 errors) |
| Formatter check | `uv run ruff format --check .` | **21 files already formatted** |
| Strict typecheck | `uv run mypy src` | **Success: no issues found in 8 source files** |

### Test Breakdown

- `tests/test_checks.py`: 6 passed
- `tests/test_cli.py`: 4 passed
- `tests/test_engine.py`: 5 passed
- `tests/test_loaders.py`: 6 passed
- `tests/test_reporters.py`: 3 passed

---

## 2. CLI Verification Matrix

| Command / Dataset | Format | Exit Code | Key Output |
| --- | --- | ---: | --- |
| `splitsieve --version` | text | `0` | `splitsieve 0.1.0` |
| `compare train_clean.csv test_clean.csv` (with `--target-col`, `--group-col`, `--time-col`, `--text-col`) | `terminal` | `0` | `Status: PASS \| CRITICAL: 0 \| WARN: 0 \| INFO: 0` |
| `compare train_clean.csv test_clean.csv` (no column flags) | `terminal` | `1` | `SSV-013` WARN on undeclared `account_group` (expected) |
| `compare train_leaky.csv test_leaky.csv` | `terminal` | `2` | `Status: FAIL \| CRITICAL: 7 \| WARN: 11 \| INFO: 0` |
| `compare train_leaky.csv test_leaky.csv` | `markdown` | `2` | GitHub Actions Markdown table (18 findings) |
| `compare train_leaky.csv test_leaky.csv` | `json` | `2` | `audit-report.json` (`12,113` bytes) |
| `compare train_leaky.csv test_leaky.csv` | `sarif` | `2` | `audit-report.sarif` (`28,300` bytes, SARIF 2.1.0) |
| `compare train_leaky.csv test_leaky.csv` | `html` | `2` | `audit-report.html` (`19,369` bytes, dark-mode, zero CDNs) |

*(Generated temporary `audit-report.*` artifacts were deleted after verification.)*

---

## 3. Recorded CLI Outputs

### Clean Example (`exit 0`)

```text
==============================================================================
splitsieve v0.1.0  |  mode: compare
==============================================================================
  train : examples\train_clean.csv (CSV, 16 rows, 8 cols)
  test  : examples\test_clean.csv (CSV, 8 rows, 8 cols)
------------------------------------------------------------------------------
  Status: PASS  |  CRITICAL: 0  |  WARN: 0  |  INFO: 0  |  Exit code: 0
==============================================================================
  No leakage, integrity, shift, or PII issues detected.
==============================================================================
```

### Leaky Example Summary (`exit 2`)

Detected across `examples/train_leaky.csv` (14 rows, 10 cols) and `examples/test_leaky.csv` (8 rows, 10 cols):

- **7 `CRITICAL` findings:**
  - `SSV-001`: 1 exact cross-split duplicate row (`train#11==test#2`, 12.5% of test)
  - `SSV-003`: 2 near-duplicate text matches in `clinical_note` (`sim=1.00`, `sim=0.88`)
  - `SSV-004`: 2 shared `patient_id` groups (`pat_104`, `pat_111`, 25.0% of test rows)
  - `SSV-005`: 2/8 test rows earlier than `max(train)='2025-06-15'` (earliest `'2025-02-14'`)
  - `SSV-006`: `post_outcome_score` Pearson `r=0.9981` with `outcome`
  - `SSV-014` (test): masked PII match (`email=1`) in `contact_info`
  - `SSV-014` (train): masked PII matches (`credit_card=1, email=1, phone=1, ssn=1`) in `contact_info`
- **11 `WARN` findings:**
  - `SSV-002`: 1 redundant duplicate row within `train`
  - `SSV-006`: `age` Pearson `r=0.8703` with `outcome`
  - `SSV-009` (x4): constant/single-value non-null columns (`dataset_version`, `legacy_notes` in train, `contact_info` in test)
  - `SSV-010` (x3): high-null columns (`legacy_notes` train 92.9%, `contact_info` train 71.4% / test 87.5%)
  - `SSV-011`: null-rate spike on `legacy_notes` (`92.9% -> 25.0%`, delta `67.9%`)
  - `SSV-013`: unseen category in test `segment` (1 label affecting 2/8 rows)

---

## 4. Known Limitations

- Heuristic detectors (`SSV-006`, `SSV-007`, `SSV-014`) may produce false positives on domain-specific datasets (e.g., strong legitimate predictors like `age` or synthetic placeholders) and false negatives on obfuscated PII or nonlinear multi-feature leakage.
- Near-duplicate text detection (`SSV-003`) bounds pair comparisons via `--max-pairs` (default `50000`); when hit, reported counts are explicitly flagged as a lower bound.
- Current loaders hold datasets in memory; streaming duplicate checks for multi-GB files are planned on the [Roadmap](ROADMAP.md).
- Relative Markdown link check and GitHub Actions CI/Maintenance workflows are authored for GitHub runners; live remote workflow runs will execute once pushed to GitHub.
