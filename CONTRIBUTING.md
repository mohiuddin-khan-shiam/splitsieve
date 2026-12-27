# Contributing to splitsieve

Thank you for contributing to `splitsieve`!

## Development Setup

```bash
git clone https://github.com/mohiuddin-khan-shiam/splitsieve.git
cd splitsieve
uv sync --extra dev
```

## Quality Gates

Before opening a pull request, run all checks:

```bash
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy src
```

## Design Principles

1. **Zero mandatory runtime dependencies:** Use Python 3.10+ standard library modules only inside `src/splitsieve/`.
2. **Deterministic, bounded execution:** Avoid unbounded `O(N^2)` scans without configurable budgets.
3. **Safe output by default:** Escape untrusted dataset values in HTML/Markdown reporters and mask raw PII samples.
4. **Honest heuristics:** Document thresholds and known limitations clearly; never claim zero false positives or zero false negatives.

## Adding a New Rule

1. Register a `CheckSpec` in `src/splitsieve/checks.py` with the next sequential `SSV-XXX` ID.
2. Implement the detector and wire it into `audit_dataset` and/or `compare_datasets` in `src/splitsieve/engine.py`.
3. Add positive and negative unit tests in `tests/test_checks.py`.
4. Update `README.md` and `CHANGELOG.md`.
