# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability (for example, HTML/XSS escaping bypasses, unsafe path handling, denial-of-service regex backtracking, or unintended raw PII leakage in reports), please **do not** open a public issue.

Instead, report it privately using **GitHub Security Advisories** on:
`https://github.com/mohiuddin-khan-shiam/splitsieve/security/advisories/new`

Include:
1. Description of the issue and affected component (`loaders.py`, `checks.py`, `reporters.py`, etc.).
2. Minimal reproduction steps using synthetic data.
3. Expected vs. observed behavior.

## Security Design Notes

- `splitsieve` processes local dataset files offline and performs no network requests.
- HTML reports escape all dataset values, filenames, column names, messages, and sample previews using `html.escape()`.
- PII samples emitted by `SSV-014` are masked (e.g., `al***@example.com`, `***-**-6789`, `****-****-****-1111`) so audit logs do not re-expose raw values.
- Near-duplicate text checks enforce a configurable `--max-pairs` comparison budget.
