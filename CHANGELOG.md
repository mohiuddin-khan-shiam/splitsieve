# Changelog

All notable changes to `splitsieve` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-27

### Added
- Zero-dependency Python 3.10+ CLI and library (`src/splitsieve/` layout, `hatchling` build).
- Resilient loaders for CSV, TSV, and JSONL with delimiter sniffing, type inference, row limits, duplicate-header deduplication, and empty/malformed-file guards.
- 14 audit rules (`SSV-001` through `SSV-014`) covering exact duplicate leakage, near-duplicate text Jaccard leakage with bounded comparison budget, group overlap, temporal boundary inversion, univariate target correlation, single-feature purity proxy, ID/unique proxy columns, constant columns, high-null columns, split null-rate spikes, target class imbalance shifts, unseen test categories, and masked PII detection (email, SSN-like, formatted phone, Luhn-validated credit cards).
- Policy engine with `INFO`, `WARN`, and `CRITICAL` severities and deterministic exit codes (`0`, `1`, `2`, `3`).
- Five output reporters: ANSI-safe terminal, JSON, GitHub Actions Markdown, SARIF 2.1.0, and self-contained escaped dark-mode HTML.
- CLI subcommands: `audit`, `compare`, `rules`, and `--version`.
- Synthetic clean and leaky example datasets in `examples/`.
- Unit, edge-case, security, and CLI test suite, plus CI and weekly maintenance GitHub Actions workflows.
