"""Versioned fusion of disjoint content dimensions; evidence quality stays separate."""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from ..config import CONTENT_WEIGHTS, validate_content_weights
from ..models import DimensionResult
from .model import Dimension, Result
from .ownership import OWNED

COMPOSITE_RULE_VERSION = "owned-weighted-v1"


@dataclass
class ScoredResult(Result):
    """Schema v5 adds content fusion without changing v3's aggregate contract."""

    schema_version: int = 5
    overall_similarity: dict[str, Any] = field(default_factory=dict)


def _number(value: object) -> float | None:
    if (
        not isinstance(value, (int, float))
        or isinstance(value, bool)
        or not 0 <= value <= 100
        or not math.isfinite(value)
    ):
        return None
    return float(value)


def _percent(value: float) -> float:
    rounded = round(max(0.0, min(value, 100.0)), 6)
    return min(rounded, 99.999999) if value < 100 else rounded


def _component(dimension: DimensionResult | None) -> dict[str, Any]:
    record: dict[str, Any] = {
        "status": "missing",
        "basis": "no_usable_evidence",
        "score_used": None,
        "unbounded_estimate": None,
        "minimum_score": 0.0,
        "maximum_score": 100.0,
    }
    if not isinstance(dimension, Dimension):
        return record
    if dimension.status == "not_applicable":
        record.update(status="not_applicable", basis="both_sides_absent")
        return record
    score = _number(dimension.score)
    if dimension.status == "complete" and score is not None:
        record.update(
            status="complete",
            basis="complete_dimension",
            score_used=score,
            minimum_score=score,
            maximum_score=score,
        )
        return record

    if dimension.denominator.get("known"):
        low, high = _number(dimension.minimum_score), _number(dimension.maximum_score)
        if low is not None and high is not None and low <= high:
            record.update(minimum_score=low, maximum_score=high)
    if dimension.parsing.get("candidate_truncated"):
        record["basis"] = "candidate_truncated"
        return record
    if any(
        origin not in OWNED and count > 0
        for side in ("left", "right")
        for origin, count in dimension.attribution.get(side, {}).items()
    ):
        record["basis"] = "unresolved_attribution"
        return record

    known = dimension.metrics.get("known_fields_comparison", {})
    if known.get("candidate_truncated"):
        record["basis"] = "candidate_truncated"
        return record
    estimate = _number(known.get("score"))
    if (
        estimate is not None
        and known.get("candidate_truncated") is False
        and known.get("basis") == "known_fields_only_including_partially_decoded_records"
        and known.get("final_score_eligible") is False
        and known.get("left_items", 0) + known.get("right_items", 0) > 0
    ):
        basis = "known_fields_estimate"
    elif (
        dimension.denominator.get("known")
        and dimension.denominator.get("parsed_left", 0)
        + dimension.denominator.get("parsed_right", 0)
        > 0
        and (estimate := _number(dimension.partial_score)) is not None
    ):
        basis = "parsed_subset_estimate"
    else:
        return record
    record.update(
        status="estimated",
        basis=basis,
        unbounded_estimate=estimate,
        score_used=max(record["minimum_score"], min(estimate, record["maximum_score"])),
    )
    return record


def overall_similarity(
    dimensions: Mapping[str, DimensionResult], weights: Mapping[str, float]
) -> dict[str, Any]:
    """Only confirmed N/A categories are removed from the weight denominator.

    Incomplete evidence never becomes a confirmed score. Known-field and parsed-subset
    extrapolations are explicit estimates; missing evidence keeps its configured weight.
    Bounds use each dimension's bounds or the full [0, 100] domain, not confidence levels.
    """
    validate_content_weights(weights)
    components = {key: _component(dimensions.get(key)) for key in CONTENT_WEIGHTS}
    active = {
        key: float(weights[key])
        for key, item in components.items()
        if item["status"] != "not_applicable" and weights[key] > 0
    }
    active_weight = math.fsum(active.values())
    totals: dict[str, list[float]] = {key: [] for key in ("complete", "estimated", "missing")}
    low_terms, high_terms, point_terms = [], [], []
    for key, component in components.items():
        weight = 100 * active.get(key, 0.0) / active_weight if active_weight else 0.0
        component.update(configured_weight=float(weights[key]), effective_weight=round(weight, 6))
        component["contribution"] = None
        if not weight:
            if component["status"] != "not_applicable":
                component.update(status="excluded", basis="zero_configured_weight")
            continue
        totals[component["status"]].append(weight)
        low_terms.append(weight * component["minimum_score"] / 100)
        high_terms.append(weight * component["maximum_score"] / 100)
        if component["score_used"] is not None:
            point = weight * component["score_used"] / 100
            point_terms.append(point)
            component["contribution"] = round(point, 6)
    status = (
        "not_applicable"
        if not active
        else "indeterminate"
        if totals["missing"]
        else "estimated"
        if totals["estimated"]
        else "complete"
    )
    exact_all = bool(active) and all(components[key]["score_used"] == 100 for key in active)
    point = (
        100.0
        if exact_all
        else _percent(math.fsum(point_terms))
        if status in {"complete", "estimated"}
        else None
    )
    result: dict[str, Any] = {
        "rule_version": COMPOSITE_RULE_VERSION,
        "scope": "owned_normalized_static_content",
        "weight_basis": "engineering_prior_not_empirically_calibrated",
        "status": status,
        "score": point if status == "complete" else None,
        "estimated_score": point if status == "estimated" else None,
        "minimum_score": round(math.fsum(low_terms), 6) if active else None,
        "maximum_score": round(math.fsum(high_terms), 6) if active else None,
        "bounds_basis": "dimension_bounds_or_full_domain_not_confidence_interval",
        "complete_weight": round(math.fsum(totals["complete"]), 6),
        "estimated_weight": round(math.fsum(totals["estimated"]), 6),
        "missing_weight": round(math.fsum(totals["missing"]), 6),
        "components": components,
        "excluded_dimensions": {"long_methods": "subset_of_business_code"},
        "sensitivity": [],
    }
    # Change only policy weights, never content scores. No accuracy claim is implied.
    other_weight = math.fsum(w for key, w in active.items() if key != "business_code")
    if point is not None and "business_code" in active and other_weight:
        code_score = components["business_code"]["score_used"]
        other_score = (
            math.fsum(
                weight * components[key]["score_used"]
                for key, weight in active.items()
                if key != "business_code"
            )
            / other_weight
        )
        center = 100 * active["business_code"] / active_weight
        for code_weight in sorted({max(0, center - 10), center, min(100, center + 10)}):
            result["sensitivity"].append(
                {
                    "business_code_weight": round(code_weight, 6),
                    "score": 100.0
                    if exact_all
                    else _percent(
                        (code_weight * code_score + (100 - code_weight) * other_score) / 100
                    ),
                    "status": status,
                }
            )
    return result
