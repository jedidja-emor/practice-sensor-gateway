"""Ground-truth diagnostics: rule-based triage vs. the dataset's labels.

The Kaggle CSV labels each row with ``Anomaly_Status`` ("Normal" or one of
nine attack / failure classes). We reduce it to a binary truth:

    actual anomaly   := label != "Normal"
    predicted anomaly := health != HEALTHY or security != CLEAR

This is a **diagnostic, not an accuracy score**. Always read recall together
with ``false_positive_rate``: a rule set that flags everything has perfect
recall and is useless. On the full Kaggle CSV the default rules flag 6,698 of
6,700 nodes (recall 0.9998, false-positive rate 0.9996), because every
feature has the same mean for every label - the labels carry no signal the
measurements could reveal. Most labelled attacks
(wormhole, sinkhole, sybil, selective forwarding) are routing behaviours that
per-node thresholds cannot observe, and the dataset appears synthetic, so
weak agreement is expected. The per-label detection rates show which attack
classes the rules miss, i.e. where an ML second layer would add value.

``Isolation_Score`` is not present in the Kaggle CSV; when producers send it,
its mean over false negatives is reported to show whether an
isolation-forest-style score would have caught what the rules missed.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

from sensor_gateway.domain.models import TriageResult

NORMAL_LABEL = "NORMAL"


@dataclass(frozen=True, slots=True)
class LabelDetection:
    """How many nodes of one ground-truth label the rules flagged."""

    label: str
    total: int
    flagged: int
    detection_rate: float


@dataclass(frozen=True, slots=True)
class GroundTruthReport:
    """Confusion-matrix style comparison of rule flags vs. Anomaly_Status."""

    labelled_nodes: int = 0
    unlabelled_nodes: int = 0
    true_positive: int = 0
    false_positive: int = 0
    true_negative: int = 0
    false_negative: int = 0
    agreement_rate: float | None = None
    precision: float | None = None
    recall: float | None = None
    false_negative_rate: float | None = None
    false_positive_rate: float | None = None
    isolation_scored_nodes: int = 0
    mean_isolation_score_false_negatives: float | None = None
    per_label: list[LabelDetection] = field(default_factory=list)


def _ratio(numerator: int, denominator: int) -> float | None:
    """Rounded ratio, or None when undefined (avoids misleading 0.0)."""
    return round(numerator / denominator, 4) if denominator else None


def compare_with_ground_truth(
    items: Iterable[tuple[str | None, float | None, TriageResult]],
) -> GroundTruthReport:
    """Build the report from ``(anomaly_status, isolation_score, triage)`` tuples.

    Nodes without a label are counted in ``unlabelled_nodes`` and excluded
    from every rate.
    """
    tp = fp = tn = fn = unlabelled = 0
    label_totals: Counter[str] = Counter()
    label_flagged: Counter[str] = Counter()
    isolation_scored = 0
    fn_isolation_scores: list[float] = []

    for label, isolation_score, result in items:
        if isolation_score is not None:
            isolation_scored += 1
        if not label:
            unlabelled += 1
            continue

        actual = label.strip().upper() != NORMAL_LABEL
        predicted = result.is_flagged
        label_totals[label] += 1
        if predicted:
            label_flagged[label] += 1

        if actual and predicted:
            tp += 1
        elif actual:
            fn += 1
            if isolation_score is not None:
                fn_isolation_scores.append(isolation_score)
        elif predicted:
            fp += 1
        else:
            tn += 1

    labelled = tp + fp + tn + fn
    per_label = [
        LabelDetection(
            label=label,
            total=total,
            flagged=label_flagged[label],
            detection_rate=round(label_flagged[label] / total, 4),
        )
        for label, total in sorted(label_totals.items())
    ]
    mean_fn_iso = (
        round(sum(fn_isolation_scores) / len(fn_isolation_scores), 4) if fn_isolation_scores else None
    )

    return GroundTruthReport(
        labelled_nodes=labelled,
        unlabelled_nodes=unlabelled,
        true_positive=tp,
        false_positive=fp,
        true_negative=tn,
        false_negative=fn,
        agreement_rate=_ratio(tp + tn, labelled),
        precision=_ratio(tp, tp + fp),
        recall=_ratio(tp, tp + fn),
        false_negative_rate=_ratio(fn, tp + fn),
        false_positive_rate=_ratio(fp, fp + tn),
        isolation_scored_nodes=isolation_scored,
        mean_isolation_score_false_negatives=mean_fn_iso,
        per_label=per_label,
    )
