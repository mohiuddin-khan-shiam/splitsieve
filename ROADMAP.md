# Roadmap

Planned improvements after `v0.1.0` (subject to community feedback):

## v0.2.0 — Scale & Configurability
- Optional configuration file (`splitsieve.toml` / `pyproject.toml [tool.splitsieve]`) for per-project rule enables/disables, threshold overrides, and column allowlists.
- Streaming / chunked SHA-256 duplicate checks for multi-gigabyte CSV/JSONL files.
- Additional date/timestamp formats and explicit `--timezone` normalization.

## v0.3.0 — Statistical & Multimodal Extensions
- Mutual-information / Cramér's V proxy checks for multi-class nonlinear target leakage.
- Numeric feature drift detection (quantile / KS-style distribution shift alerts between splits).
- Optional Parquet/Arrow loader via an opt-in extra (`splitsieve[parquet]`) while keeping the core install strictly zero-dependency.

## v0.4.0 — Suppression & Baseline Workflows
- Baseline snapshot generation (`--baseline` / `--write-baseline`) so teams can track only newly introduced findings in pull requests.
- Inline rule justification comments and structured waiver tracking.
