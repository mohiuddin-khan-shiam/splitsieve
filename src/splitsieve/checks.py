"""Leakage, split-integrity, data-hygiene, and PII detectors for splitsieve."""

from __future__ import annotations

import hashlib
import math
import re
import statistics
from collections import Counter, defaultdict

from splitsieve.loaders import infer_column_type, is_null, parse_float, parse_timestamp
from splitsieve.models import CheckSpec, DatasetTable, Finding, Severity

RULES: tuple[CheckSpec, ...] = (
    CheckSpec(
        rule_id="SSV-001",
        name="cross-split-exact-duplicate",
        default_severity=Severity.CRITICAL,
        category="leakage",
        description="Detects exact canonicalized row duplicates shared between train and test.",
        remediation="Deduplicate the full dataset before splitting into train and test partitions.",
    ),
    CheckSpec(
        rule_id="SSV-002",
        name="within-split-exact-duplicate",
        default_severity=Severity.WARN,
        category="integrity",
        description="Detects exact canonicalized row duplicates repeated inside a single split.",
        remediation="Verify whether duplicate rows are intentional weighting or ingestion errors.",
    ),
    CheckSpec(
        rule_id="SSV-003",
        name="cross-split-near-duplicate-text",
        default_severity=Severity.CRITICAL,
        category="leakage",
        description=(
            "Detects near-duplicate text values across splits via normalized token-shingle "
            "Jaccard similarity with a bounded comparison budget."
        ),
        remediation=(
            "Cluster or deduplicate near-identical documents prior to splitting, "
            "or split by document family."
        ),
    ),
    CheckSpec(
        rule_id="SSV-004",
        name="group-overlap",
        default_severity=Severity.CRITICAL,
        category="leakage",
        description="Detects shared entity/group identifiers between train and test splits.",
        remediation=(
            "Use grouped splitting (e.g., GroupKFold or entity-level hash partitioning) "
            "so each entity belongs to exactly one split."
        ),
    ),
    CheckSpec(
        rule_id="SSV-005",
        name="temporal-leakage",
        default_severity=Severity.CRITICAL,
        category="leakage",
        description=(
            "Detects test rows whose timestamp precedes the maximum training timestamp "
            "(future-to-past leakage or overlapping temporal windows)."
        ),
        remediation=(
            "Apply chronological splitting with an optional embargo gap between "
            "train and evaluation windows."
        ),
    ),
    CheckSpec(
        rule_id="SSV-006",
        name="univariate-numeric-target-leakage",
        default_severity=Severity.CRITICAL,
        category="target-leakage",
        description=(
            "Flags numeric features exhibiting unusually high absolute Pearson or "
            "point-biserial correlation with the target column."
        ),
        remediation=(
            "Audit whether the feature encodes post-outcome information or is derived "
            "from the target variable."
        ),
    ),
    CheckSpec(
        rule_id="SSV-007",
        name="single-feature-purity-proxy",
        default_severity=Severity.CRITICAL,
        category="target-leakage",
        description=(
            "Flags individual numeric thresholds or categorical features whose standalone "
            "classification accuracy strongly exceeds the majority-class baseline."
        ),
        remediation=(
            "Inspect feature lineage and remove proxy columns that trivialize prediction."
        ),
    ),
    CheckSpec(
        rule_id="SSV-008",
        name="id-or-unique-proxy-column",
        default_severity=Severity.WARN,
        category="target-leakage",
        description=(
            "Flags non-declared identifier columns or 100%-unique categorical columns that "
            "can induce memorization or implicit split leakage."
        ),
        remediation=(
            "Drop row identifiers before training, or explicitly pass them via "
            "--group-col / --time-col / --text-col."
        ),
    ),
    CheckSpec(
        rule_id="SSV-009",
        name="constant-column",
        default_severity=Severity.WARN,
        category="hygiene",
        description="Detects columns containing zero or only one distinct non-null value.",
        remediation="Remove zero-variance columns or verify upstream ETL extraction.",
    ),
    CheckSpec(
        rule_id="SSV-010",
        name="high-null-column",
        default_severity=Severity.WARN,
        category="hygiene",
        description="Detects columns where at least 50% of values are missing or null.",
        remediation="Drop sparse columns or document an explicit imputation strategy.",
    ),
    CheckSpec(
        rule_id="SSV-011",
        name="null-rate-spike",
        default_severity=Severity.WARN,
        category="shift",
        description=(
            "Detects columns whose missing-value rate shifts by at least 20 percentage "
            "points between train and test splits."
        ),
        remediation=(
            "Investigate schema drift, feature-logging outages, or inconsistent "
            "preprocessing across splits."
        ),
    ),
    CheckSpec(
        rule_id="SSV-012",
        name="class-imbalance-shift",
        default_severity=Severity.WARN,
        category="shift",
        description=(
            "Detects target class proportion shifts of at least 15 percentage points "
            "between train and test splits."
        ),
        remediation=(
            "Use stratified splitting or confirm whether the shift reflects intentional "
            "distribution change."
        ),
    ),
    CheckSpec(
        rule_id="SSV-013",
        name="unseen-categorical-labels",
        default_severity=Severity.WARN,
        category="shift",
        description=(
            "Detects low/medium-cardinality categorical values present in the test split "
            "that never appeared in the training split."
        ),
        remediation=(
            "Ensure encoders handle unknown categories cleanly or stratify rare categories."
        ),
    ),
    CheckSpec(
        rule_id="SSV-014",
        name="pii-exposure",
        default_severity=Severity.CRITICAL,
        category="privacy",
        description=(
            "Scans string values for email addresses, SSN-like tokens, formatted phone "
            "numbers, and Luhn-validated credit card numbers."
        ),
        remediation=(
            "Redact, tokenize, or remove sensitive personal identifiers before publishing "
            "or sharing the dataset."
        ),
    ),
)

RULE_MAP: dict[str, CheckSpec] = {spec.rule_id: spec for spec in RULES}

_ID_NAME_RE = re.compile(
    r"(?:^id$|_id$|^uuid$|^guid$|^row_id$|^record_id$|^sample_id$|^index$|^row_num$)",
    re.IGNORECASE,
)
_TOKEN_RE = re.compile(r"[a-z0-9]+")

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_PHONE_RE = re.compile(r"(?<!\w)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\w)")
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")


def _column_values(table: DatasetTable, col: str) -> list[str | None]:
    return [row.get(col) for row in table.rows]


def _canonical_row_hash(row: dict[str, str | None], columns: list[str]) -> str:
    payload_parts = ["" if row.get(col) is None else str(row.get(col)).strip() for col in columns]
    digest = hashlib.sha256("\x1f".join(payload_parts).encode("utf-8", errors="replace"))
    return digest.hexdigest()


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    # Reject trivial repeated digits like 0000... or 1111...
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        num = ord(ch) - 48
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def _mask_sample(kind: str, value: str) -> str:
    if kind == "email" and "@" in value:
        local, domain = value.split("@", 1)
        prefix = local[:2] if len(local) >= 2 else local[:1]
        return f"{prefix}***@{domain}"
    if kind == "ssn" and len(value) >= 4:
        return f"***-**-{value[-4:]}"
    if kind == "credit_card":
        digits = re.sub(r"\D", "", value)
        return f"****-****-****-{digits[-4:]}" if len(digits) >= 4 else "****"
    if kind == "phone" and len(value) >= 4:
        return f"***-***-{value[-4:]}"
    return value[:4] + "***"


def _token_shingles(text: str, shingle_size: int = 3) -> frozenset[str]:
    tokens = _TOKEN_RE.findall(text.lower())
    if not tokens:
        return frozenset()
    if len(tokens) < shingle_size:
        return frozenset({" ".join(tokens)})
    return frozenset(
        " ".join(tokens[i : i + shingle_size]) for i in range(len(tokens) - shingle_size + 1)
    )


def _jaccard(a: frozenset[str], b: frozenset[str]) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    if inter == 0:
        return 0.0
    return inter / (len(a) + len(b) - inter)


def _pearson(xs: list[float], ys: list[float]) -> float | None:
    n = len(xs)
    if n < 5:
        return None
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n
    var_x = sum((x - mean_x) ** 2 for x in xs)
    var_y = sum((y - mean_y) ** 2 for y in ys)
    if var_x <= 0.0 or var_y <= 0.0:
        return None
    cov = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys, strict=True))
    return cov / math.sqrt(var_x * var_y)


def _best_numeric_threshold_accuracy(pairs: list[tuple[float, str]]) -> float:
    """Compute optimal 1-split threshold accuracy for a numeric feature vs discrete target."""
    if not pairs:
        return 0.0
    sorted_pairs = sorted(pairs, key=lambda p: p[0])
    total = len(sorted_pairs)
    right_counts: Counter[str] = Counter(label for _, label in sorted_pairs)
    left_counts: Counter[str] = Counter()
    best_correct = max(right_counts.values())

    for idx in range(total - 1):
        val, label = sorted_pairs[idx]
        left_counts[label] += 1
        right_counts[label] -= 1
        if sorted_pairs[idx + 1][0] == val:
            continue
        left_best = max(left_counts.values())
        right_best = max(right_counts.values()) if right_counts else 0
        if left_best + right_best > best_correct:
            best_correct = left_best + right_best

    return best_correct / total


def check_within_split_duplicates(table: DatasetTable, split_label: str) -> list[Finding]:
    """SSV-002: exact duplicate rows within a single dataset split."""
    spec = RULE_MAP["SSV-002"]
    counts: Counter[str] = Counter()
    for row in table.rows:
        counts[_canonical_row_hash(row, table.columns)] += 1
    dup_groups = sum(1 for c in counts.values() if c > 1)
    dup_rows = sum(c - 1 for c in counts.values() if c > 1)
    if dup_rows == 0:
        return []
    ratio = dup_rows / table.row_count
    samples = tuple(h[:12] for h, c in counts.items() if c > 1)[:5]
    return [
        Finding(
            rule_id=spec.rule_id,
            severity=spec.default_severity,
            category=spec.category,
            title=f"Within-split exact duplicate rows in {split_label}",
            message=(
                f"Found {dup_rows} redundant duplicate row(s) across {dup_groups} "
                f"unique hash group(s) ({ratio:.1%} of {table.row_count} rows)."
            ),
            remediation=spec.remediation,
            metric_name="duplicate_rows",
            metric_value=dup_rows,
            location=table.path,
            samples=samples,
        )
    ]


def check_cross_split_duplicates(train: DatasetTable, test: DatasetTable) -> list[Finding]:
    """SSV-001: exact duplicate rows shared between train and test."""
    spec = RULE_MAP["SSV-001"]
    common_cols = [c for c in train.columns if c in test.columns]
    if not common_cols:
        return []
    train_hashes: dict[str, int] = {}
    for idx, row in enumerate(train.rows):
        h = _canonical_row_hash(row, common_cols)
        train_hashes.setdefault(h, idx + 1)

    overlap_test_rows = 0
    overlap_hashes: set[str] = set()
    sample_refs: list[str] = []
    for t_idx, row in enumerate(test.rows):
        h = _canonical_row_hash(row, common_cols)
        if h in train_hashes:
            overlap_test_rows += 1
            if h not in overlap_hashes:
                overlap_hashes.add(h)
                if len(sample_refs) < 5:
                    sample_refs.append(f"train#{train_hashes[h]}==test#{t_idx + 1} ({h[:10]})")

    if overlap_test_rows == 0:
        return []
    ratio = overlap_test_rows / test.row_count
    return [
        Finding(
            rule_id=spec.rule_id,
            severity=spec.default_severity,
            category=spec.category,
            title="Exact duplicate rows leaked across train/test splits",
            message=(
                f"Found {overlap_test_rows} test row(s) ({ratio:.1%} of test) matching "
                f"{len(overlap_hashes)} unique row(s) from train across {len(common_cols)} "
                "shared column(s)."
            ),
            remediation=spec.remediation,
            metric_name="overlapping_rows",
            metric_value=overlap_test_rows,
            location=f"{train.path} <-> {test.path}",
            samples=tuple(sample_refs),
        )
    ]


def _select_text_columns(
    train: DatasetTable,
    test: DatasetTable,
    explicit_text_col: str | None,
    excluded_cols: set[str],
) -> list[str]:
    common = [c for c in train.columns if c in test.columns]
    if explicit_text_col is not None:
        return [explicit_text_col] if explicit_text_col in common else []
    selected: list[str] = []
    for col in common:
        if col in excluded_cols:
            continue
        vals = _column_values(train, col)
        if infer_column_type(vals) != "text":
            continue
        non_null = [v.strip() for v in vals if not is_null(v) and v is not None]
        if not non_null:
            continue
        avg_len = sum(len(v) for v in non_null) / len(non_null)
        avg_tokens = sum(len(_TOKEN_RE.findall(v)) for v in non_null) / len(non_null)
        if avg_len >= 20 or avg_tokens >= 4:
            selected.append(col)
    return selected


def check_near_duplicate_text(
    train: DatasetTable,
    test: DatasetTable,
    text_col: str | None = None,
    threshold: float = 0.8,
    max_pairs: int = 50_000,
) -> list[Finding]:
    """SSV-003: near-duplicate text leakage via normalized token-shingle Jaccard."""
    spec = RULE_MAP["SSV-003"]
    target_cols = _select_text_columns(train, test, text_col, excluded_cols=set())
    if not target_cols:
        return []

    findings: list[Finding] = []
    for col in target_cols:
        train_items: list[tuple[int, str, frozenset[str]]] = []
        inverted: dict[str, list[int]] = defaultdict(list)

        for idx, row in enumerate(train.rows):
            raw = row.get(col)
            if is_null(raw) or raw is None:
                continue
            text = raw.strip()
            shingles = _token_shingles(text, shingle_size=3)
            if len(shingles) < 2:
                continue
            item_pos = len(train_items)
            train_items.append((idx + 1, text, shingles))
            for sh in shingles:
                inverted[sh].append(item_pos)

        if not train_items:
            continue

        near_matches: list[tuple[float, int, int, str]] = []
        pairs_checked = 0
        budget_hit = False

        for t_idx, row in enumerate(test.rows):
            if pairs_checked >= max_pairs:
                budget_hit = True
                break
            raw = row.get(col)
            if is_null(raw) or raw is None:
                continue
            t_text = raw.strip()
            t_shingles = _token_shingles(t_text, shingle_size=3)
            if len(t_shingles) < 2:
                continue

            candidates: set[int] = set()
            for sh in t_shingles:
                candidates.update(inverted.get(sh, ()))

            best_sim = 0.0
            best_train_row = -1
            for c_pos in sorted(candidates):
                if pairs_checked >= max_pairs:
                    budget_hit = True
                    break
                pairs_checked += 1
                tr_row_no, _, tr_shingles = train_items[c_pos]
                sim = _jaccard(t_shingles, tr_shingles)
                if sim >= threshold and sim > best_sim:
                    best_sim = sim
                    best_train_row = tr_row_no
            if best_train_row != -1:
                snippet = t_text[:55] + ("..." if len(t_text) > 55 else "")
                near_matches.append((best_sim, best_train_row, t_idx + 1, snippet))

        if near_matches:
            near_matches.sort(key=lambda m: m[0], reverse=True)
            samples = tuple(
                f"sim={sim:.2f} train#{tr}~test#{te}: {snip!r}"
                for sim, tr, te, snip in near_matches[:5]
            )
            budget_note = (
                f" (comparison budget of {max_pairs} reached; results are a lower bound)"
                if budget_hit
                else ""
            )
            findings.append(
                Finding(
                    rule_id=spec.rule_id,
                    severity=spec.default_severity,
                    category=spec.category,
                    title=f"Near-duplicate text leakage in column '{col}'",
                    message=(
                        f"Found {len(near_matches)} test row(s) with token-shingle Jaccard "
                        f"similarity >= {threshold:.2f} against train after checking "
                        f"{pairs_checked} candidate pair(s){budget_note}."
                    ),
                    remediation=spec.remediation,
                    column=col,
                    metric_name="near_duplicate_count",
                    metric_value=len(near_matches),
                    location=f"{train.path} <-> {test.path}",
                    samples=samples,
                )
            )
    return findings


def check_group_overlap(
    train: DatasetTable,
    test: DatasetTable,
    group_col: str,
) -> list[Finding]:
    """SSV-004: shared entity/group IDs between train and test splits."""
    spec = RULE_MAP["SSV-004"]
    if group_col not in train.columns or group_col not in test.columns:
        return []
    train_groups = {
        v.strip() for v in _column_values(train, group_col) if not is_null(v) and v is not None
    }
    test_vals = [
        v.strip() for v in _column_values(test, group_col) if not is_null(v) and v is not None
    ]
    shared = sorted(train_groups & set(test_vals))
    if not shared:
        return []
    affected_test_rows = sum(1 for v in test_vals if v in train_groups)
    ratio = affected_test_rows / max(len(test_vals), 1)
    return [
        Finding(
            rule_id=spec.rule_id,
            severity=spec.default_severity,
            category=spec.category,
            title=f"Group overlap detected on '{group_col}'",
            message=(
                f"{len(shared)} unique group(s) appear in both train and test, affecting "
                f"{affected_test_rows} of {len(test_vals)} non-null test row(s) ({ratio:.1%})."
            ),
            remediation=spec.remediation,
            column=group_col,
            metric_name="shared_groups",
            metric_value=len(shared),
            location=f"{train.path} <-> {test.path}",
            samples=tuple(shared[:5]),
        )
    ]


def check_temporal_leakage(
    train: DatasetTable,
    test: DatasetTable,
    time_col: str,
) -> list[Finding]:
    """SSV-005: timestamp boundary inversion / future leakage across splits."""
    spec = RULE_MAP["SSV-005"]
    if time_col not in train.columns or time_col not in test.columns:
        return []

    train_parsed: list[tuple[float, str]] = []
    for raw in _column_values(train, time_col):
        ts = parse_timestamp(raw)
        if ts is not None and raw is not None:
            train_parsed.append((ts, raw.strip()))

    test_parsed: list[tuple[float, str]] = []
    for raw in _column_values(test, time_col):
        ts = parse_timestamp(raw)
        if ts is not None and raw is not None:
            test_parsed.append((ts, raw.strip()))

    if not train_parsed or not test_parsed:
        return []

    max_train_ts, max_train_raw = max(train_parsed, key=lambda p: p[0])
    min_test_ts, min_test_raw = min(test_parsed, key=lambda p: p[0])

    if min_test_ts >= max_train_ts:
        return []

    inverted_rows = [(ts, raw) for ts, raw in test_parsed if ts < max_train_ts]
    ratio = len(inverted_rows) / len(test_parsed)
    samples = tuple(raw for _, raw in sorted(inverted_rows, key=lambda p: p[0])[:5])
    return [
        Finding(
            rule_id=spec.rule_id,
            severity=spec.default_severity,
            category=spec.category,
            title=f"Temporal boundary inversion on '{time_col}'",
            message=(
                f"{len(inverted_rows)} of {len(test_parsed)} test row(s) ({ratio:.1%}) have "
                f"timestamps earlier than max(train)='{max_train_raw}' "
                f"(earliest test='{min_test_raw}')."
            ),
            remediation=spec.remediation,
            column=time_col,
            metric_name="inverted_test_rows",
            metric_value=len(inverted_rows),
            location=f"{train.path} <-> {test.path}",
            samples=samples,
        )
    ]


def check_target_leakage(
    table: DatasetTable,
    target_col: str,
    excluded_cols: set[str],
    split_label: str,
) -> list[Finding]:
    """SSV-006 & SSV-007: univariate correlation and single-feature purity proxies."""
    if target_col not in table.columns:
        return []

    target_raw = _column_values(table, target_col)
    target_non_null = [v.strip() for v in target_raw if not is_null(v) and v is not None]
    if len(target_non_null) < 5:
        return []

    unique_targets = set(target_non_null)
    if len(unique_targets) <= 1:
        return []

    target_is_discrete = len(unique_targets) <= 20
    target_numeric_vals: list[float | None] = [parse_float(v) for v in target_raw]
    numeric_target_count = sum(1 for v in target_numeric_vals if v is not None)
    target_is_numeric = numeric_target_count / len(target_non_null) >= 0.9

    # Map binary categorical target to 0/1 for point-biserial correlation
    binary_map: dict[str, float] | None = None
    if not target_is_numeric and len(unique_targets) == 2:
        ordered = sorted(unique_targets)
        binary_map = {ordered[0]: 0.0, ordered[1]: 1.0}

    baseline_acc = (
        Counter(target_non_null).most_common(1)[0][1] / len(target_non_null)
        if target_is_discrete
        else 1.0
    )

    findings: list[Finding] = []
    spec_corr = RULE_MAP["SSV-006"]
    spec_purity = RULE_MAP["SSV-007"]

    for col in table.columns:
        if col == target_col or col in excluded_cols:
            continue
        col_vals = _column_values(table, col)
        col_type = infer_column_type(col_vals)
        if col_type == "empty":
            continue

        flagged_corr = False

        # SSV-006: Pearson / point-biserial correlation
        if col_type == "numeric" and (target_is_numeric or binary_map is not None):
            xs: list[float] = []
            ys: list[float] = []
            for raw_x, raw_y, num_y in zip(col_vals, target_raw, target_numeric_vals, strict=True):
                x = parse_float(raw_x)
                if x is None:
                    continue
                if target_is_numeric:
                    y = num_y
                elif binary_map is not None and not is_null(raw_y) and raw_y is not None:
                    y = binary_map.get(raw_y.strip())
                else:
                    y = None
                if y is None:
                    continue
                xs.append(x)
                ys.append(y)

            corr = _pearson(xs, ys)
            if corr is not None and abs(corr) >= 0.85:
                flagged_corr = True
                sev = Severity.CRITICAL if abs(corr) >= 0.95 else Severity.WARN
                findings.append(
                    Finding(
                        rule_id=spec_corr.rule_id,
                        severity=sev,
                        category=spec_corr.category,
                        title=f"Suspicious correlation between '{col}' and '{target_col}'",
                        message=(
                            f"In {split_label}, feature '{col}' has Pearson r={corr:.4f} "
                            f"(|r|={abs(corr):.4f}, n={len(xs)}) with target '{target_col}'."
                        ),
                        remediation=spec_corr.remediation,
                        column=col,
                        metric_name="pearson_r",
                        metric_value=round(corr, 4),
                        location=table.path,
                    )
                )

        # SSV-007: Single-feature purity / threshold accuracy proxy
        if target_is_discrete and not flagged_corr:
            if col_type == "numeric":
                pairs: list[tuple[float, str]] = []
                for raw_x, raw_y in zip(col_vals, target_raw, strict=True):
                    x = parse_float(raw_x)
                    if x is None or is_null(raw_y) or raw_y is None:
                        continue
                    pairs.append((x, raw_y.strip()))
                if len(pairs) >= 10:
                    acc = _best_numeric_threshold_accuracy(pairs)
                    lift = acc - baseline_acc
                    if acc >= 0.92 and lift >= 0.15:
                        sev = Severity.CRITICAL if acc >= 0.98 and lift >= 0.20 else Severity.WARN
                        findings.append(
                            Finding(
                                rule_id=spec_purity.rule_id,
                                severity=sev,
                                category=spec_purity.category,
                                title=f"Single-feature threshold proxy on '{col}'",
                                message=(
                                    f"In {split_label}, a single numeric threshold on '{col}' "
                                    f"achieves {acc:.1%} accuracy vs {baseline_acc:.1%} majority "
                                    f"baseline (+{lift:.1%} lift, n={len(pairs)})."
                                ),
                                remediation=spec_purity.remediation,
                                column=col,
                                metric_name="purity_accuracy",
                                metric_value=round(acc, 4),
                                location=table.path,
                            )
                        )
            elif col_type in {"text", "boolean"}:
                grouped: dict[str, Counter[str]] = defaultdict(Counter)
                valid_count = 0
                for raw_x, raw_y in zip(col_vals, target_raw, strict=True):
                    if is_null(raw_x) or is_null(raw_y) or raw_x is None or raw_y is None:
                        continue
                    grouped[raw_x.strip()][raw_y.strip()] += 1
                    valid_count += 1
                # Avoid memorizing ultra-high-cardinality keys (handled by SSV-008)
                if valid_count >= 10 and 2 <= len(grouped) <= max(2, valid_count // 3):
                    correct = sum(cnt.most_common(1)[0][1] for cnt in grouped.values())
                    acc = correct / valid_count
                    lift = acc - baseline_acc
                    if acc >= 0.92 and lift >= 0.15:
                        sev = Severity.CRITICAL if acc >= 0.98 and lift >= 0.20 else Severity.WARN
                        findings.append(
                            Finding(
                                rule_id=spec_purity.rule_id,
                                severity=sev,
                                category=spec_purity.category,
                                title=f"Single-feature categorical purity proxy on '{col}'",
                                message=(
                                    f"In {split_label}, grouping solely by '{col}' "
                                    f"({len(grouped)} values) achieves {acc:.1%} accuracy vs "
                                    f"{baseline_acc:.1%} majority baseline (+{lift:.1%} lift)."
                                ),
                                remediation=spec_purity.remediation,
                                column=col,
                                metric_name="purity_accuracy",
                                metric_value=round(acc, 4),
                                location=table.path,
                            )
                        )

    return findings


def check_id_proxy_columns(
    table: DatasetTable,
    excluded_cols: set[str],
    split_label: str,
) -> list[Finding]:
    """SSV-008: flag undeclared ID-named or 100%-unique categorical proxy columns."""
    spec = RULE_MAP["SSV-008"]
    findings: list[Finding] = []
    for col in table.columns:
        if col in excluded_cols:
            continue
        vals = _column_values(table, col)
        non_null = [v.strip() for v in vals if not is_null(v) and v is not None]
        if not non_null:
            continue
        is_id_name = bool(_ID_NAME_RE.search(col))
        unique_ratio = len(set(non_null)) / len(non_null)
        col_type = infer_column_type(vals)
        is_unique_cat = (
            len(non_null) >= 10
            and unique_ratio == 1.0
            and col_type == "text"
            and statistics.mean(len(v) for v in non_null) <= 40
        )
        if is_id_name or is_unique_cat:
            reason = "name matches ID pattern" if is_id_name else "100% unique categorical values"
            findings.append(
                Finding(
                    rule_id=spec.rule_id,
                    severity=spec.default_severity,
                    category=spec.category,
                    title=f"Potential ID/proxy column '{col}'",
                    message=(
                        f"In {split_label}, column '{col}' ({reason}, "
                        f"{len(set(non_null))}/{len(non_null)} unique) may encourage memorization "
                        "or hide split leakage."
                    ),
                    remediation=spec.remediation,
                    column=col,
                    metric_name="unique_ratio",
                    metric_value=round(unique_ratio, 4),
                    location=table.path,
                    samples=tuple(non_null[:5]),
                )
            )
    return findings


def check_hygiene(table: DatasetTable, split_label: str) -> list[Finding]:
    """SSV-009 & SSV-010: constant/zero-variance columns and high-null columns."""
    spec_const = RULE_MAP["SSV-009"]
    spec_null = RULE_MAP["SSV-010"]
    findings: list[Finding] = []

    for col in table.columns:
        vals = _column_values(table, col)
        null_count = sum(1 for v in vals if is_null(v))
        null_rate = null_count / table.row_count
        non_null = [v.strip() for v in vals if not is_null(v) and v is not None]
        distinct_count = len(set(non_null))

        if null_rate >= 0.50:
            findings.append(
                Finding(
                    rule_id=spec_null.rule_id,
                    severity=spec_null.default_severity,
                    category=spec_null.category,
                    title=f"High null rate in column '{col}'",
                    message=(
                        f"In {split_label}, column '{col}' has {null_count}/{table.row_count} "
                        f"missing values ({null_rate:.1%})."
                    ),
                    remediation=spec_null.remediation,
                    column=col,
                    metric_name="null_rate",
                    metric_value=round(null_rate, 4),
                    location=table.path,
                )
            )

        if distinct_count <= 1 and table.row_count >= 2:
            val_desc = "all null" if distinct_count == 0 else f"constant value {non_null[0]!r}"
            findings.append(
                Finding(
                    rule_id=spec_const.rule_id,
                    severity=spec_const.default_severity,
                    category=spec_const.category,
                    title=f"Constant / zero-variance column '{col}'",
                    message=(
                        f"In {split_label}, column '{col}' has {val_desc} across "
                        f"{table.row_count} rows."
                    ),
                    remediation=spec_const.remediation,
                    column=col,
                    metric_name="distinct_values",
                    metric_value=distinct_count,
                    location=table.path,
                )
            )

    return findings


def check_distribution_shifts(
    train: DatasetTable,
    test: DatasetTable,
    target_col: str | None,
    excluded_cat_cols: set[str],
) -> list[Finding]:
    """SSV-011 (null spike), SSV-012 (class shift), SSV-013 (unseen categories)."""
    findings: list[Finding] = []
    common_cols = [c for c in train.columns if c in test.columns]

    # SSV-011: null-rate spike
    spec_null_spike = RULE_MAP["SSV-011"]
    for col in common_cols:
        tr_vals = _column_values(train, col)
        te_vals = _column_values(test, col)
        tr_null_rate = sum(1 for v in tr_vals if is_null(v)) / train.row_count
        te_null_rate = sum(1 for v in te_vals if is_null(v)) / test.row_count
        delta = abs(te_null_rate - tr_null_rate)
        if delta >= 0.20:
            findings.append(
                Finding(
                    rule_id=spec_null_spike.rule_id,
                    severity=spec_null_spike.default_severity,
                    category=spec_null_spike.category,
                    title=f"Null-rate spike on column '{col}'",
                    message=(
                        f"Missing-value rate shifted from {tr_null_rate:.1%} in train to "
                        f"{te_null_rate:.1%} in test (delta={delta:.1%})."
                    ),
                    remediation=spec_null_spike.remediation,
                    column=col,
                    metric_name="null_rate_delta",
                    metric_value=round(delta, 4),
                    location=f"{train.path} <-> {test.path}",
                )
            )

    # SSV-012: target class imbalance shift
    spec_shift = RULE_MAP["SSV-012"]
    if target_col and target_col in common_cols:
        tr_t = [
            v.strip() for v in _column_values(train, target_col) if not is_null(v) and v is not None
        ]
        te_t = [
            v.strip() for v in _column_values(test, target_col) if not is_null(v) and v is not None
        ]
        all_classes = sorted(set(tr_t) | set(te_t))
        if tr_t and te_t and 2 <= len(all_classes) <= 20:
            tr_cnt = Counter(tr_t)
            te_cnt = Counter(te_t)
            max_diff = 0.0
            worst_cls = ""
            details: list[str] = []
            for cls in all_classes:
                tr_p = tr_cnt[cls] / len(tr_t)
                te_p = te_cnt[cls] / len(te_t)
                diff = abs(te_p - tr_p)
                details.append(f"{cls}: {tr_p:.1%}->{te_p:.1%}")
                if diff > max_diff:
                    max_diff = diff
                    worst_cls = cls
            if max_diff >= 0.15:
                findings.append(
                    Finding(
                        rule_id=spec_shift.rule_id,
                        severity=spec_shift.default_severity,
                        category=spec_shift.category,
                        title=f"Target class imbalance shift on '{target_col}'",
                        message=(
                            f"Class '{worst_cls}' proportion shifted by {max_diff:.1%} between "
                            "train and test."
                        ),
                        remediation=spec_shift.remediation,
                        column=target_col,
                        metric_name="max_class_shift",
                        metric_value=round(max_diff, 4),
                        location=f"{train.path} <-> {test.path}",
                        samples=tuple(details[:5]),
                    )
                )

    # SSV-013: unseen categorical labels in test split
    spec_unseen = RULE_MAP["SSV-013"]
    for col in common_cols:
        if col == target_col or col in excluded_cat_cols:
            continue
        tr_vals = _column_values(train, col)
        te_vals = _column_values(test, col)
        if infer_column_type(tr_vals) != "text":
            continue
        tr_non_null = [v.strip() for v in tr_vals if not is_null(v) and v is not None]
        te_non_null = [v.strip() for v in te_vals if not is_null(v) and v is not None]
        if not tr_non_null or not te_non_null:
            continue
        tr_unique = set(tr_non_null)
        # Skip free-text / high-cardinality columns (only audit true categoricals)
        avg_len = sum(len(v) for v in tr_non_null) / len(tr_non_null)
        if len(tr_unique) > 25 or avg_len >= 25:
            continue
        if len(tr_unique) / max(len(tr_non_null), 1) > 0.6:
            continue
        unseen = sorted(set(te_non_null) - tr_unique)
        if unseen:
            unseen_rows = sum(1 for v in te_non_null if v not in tr_unique)
            findings.append(
                Finding(
                    rule_id=spec_unseen.rule_id,
                    severity=spec_unseen.default_severity,
                    category=spec_unseen.category,
                    title=f"Unseen categorical label(s) in test column '{col}'",
                    message=(
                        f"{len(unseen)} label(s) in test column '{col}' never appeared in train, "
                        f"affecting {unseen_rows}/{len(te_non_null)} test row(s)."
                    ),
                    remediation=spec_unseen.remediation,
                    column=col,
                    metric_name="unseen_labels",
                    metric_value=len(unseen),
                    location=f"{train.path} <-> {test.path}",
                    samples=tuple(unseen[:5]),
                )
            )

    return findings


def check_pii(table: DatasetTable, split_label: str) -> list[Finding]:
    """SSV-014: detect email, SSN-like, phone-like, and Luhn-valid credit card strings."""
    spec = RULE_MAP["SSV-014"]
    findings: list[Finding] = []

    for col in table.columns:
        counts: Counter[str] = Counter()
        samples: list[str] = []

        for raw in _column_values(table, col):
            if is_null(raw) or raw is None:
                continue
            text = raw.strip()
            if not text:
                continue

            for m in _EMAIL_RE.finditer(text):
                counts["email"] += 1
                if len(samples) < 5:
                    samples.append(f"email:{_mask_sample('email', m.group(0))}")
            for m in _SSN_RE.finditer(text):
                counts["ssn"] += 1
                if len(samples) < 5:
                    samples.append(f"ssn:{_mask_sample('ssn', m.group(0))}")
            for m in _PHONE_RE.finditer(text):
                counts["phone"] += 1
                if len(samples) < 5:
                    samples.append(f"phone:{_mask_sample('phone', m.group(0))}")
            for m in _CARD_CANDIDATE_RE.finditer(text):
                digits = re.sub(r"\D", "", m.group(0))
                if _luhn_valid(digits):
                    counts["credit_card"] += 1
                    if len(samples) < 5:
                        samples.append(f"card:{_mask_sample('credit_card', digits)}")

        if counts:
            summary = ", ".join(f"{kind}={cnt}" for kind, cnt in sorted(counts.items()))
            total_hits = sum(counts.values())
            findings.append(
                Finding(
                    rule_id=spec.rule_id,
                    severity=spec.default_severity,
                    category=spec.category,
                    title=f"Potential PII detected in column '{col}'",
                    message=f"In {split_label}, column '{col}' matched PII patterns ({summary}).",
                    remediation=spec.remediation,
                    column=col,
                    metric_name="pii_matches",
                    metric_value=total_hits,
                    location=table.path,
                    samples=tuple(samples),
                )
            )

    return findings
