from __future__ import annotations

import math
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any

import numpy as np
from datasketch import MinHash, MinHashLSH  # type: ignore[import-untyped]
from scipy.optimize import linprog  # type: ignore[import-untyped]
from scipy.sparse import coo_matrix  # type: ignore[import-untyped]

from ..config import AnalysisConfig
from ..models import Finding
from .images import visual_similarity
from .model import Dimension, Item, digest, stable
from .ownership import OWNED

MAX_CANDIDATES = 256
MAX_EDGES = 1_000_000


def percentage(value: float) -> float:
    """Rounding must never turn a changed normalized feature into exact equality."""
    return min(round(value, 6), 99.999999) if value < 100 else 100.0


def multiset_similarity(left: list[str], right: list[str]) -> float:
    a, b = Counter(left), Counter(right)
    if not a and not b:
        return 0.0
    return 2 * sum((a & b).values()) / (sum(a.values()) + sum(b.values()))


def shingles(values: list[str], width: int = 3) -> list[str]:
    if len(values) < width:
        return [stable(values)] if values else []
    return [digest(values[index : index + width]) for index in range(len(values) - width + 1)]


def short_context(item: Item, config: AnalysisConfig) -> Any:
    if item.kind == "method" and item.weight < config.min_method_instructions:
        return [item.data.get("class_context"), item.data.get("caller_context")]
    return None


def similarity(a: Item, b: Item, config: AnalysisConfig) -> float:
    if a.group != b.group:
        return 0.0
    if short_context(a, config) != short_context(b, config):
        return 0.0
    if a.kind == "method" and (
        not a.features
        or not b.features
        or (
            a.data.get("descriptor") != b.data.get("descriptor")
            and (
                not a.data.get("literal_descriptor")
                or a.data.get("literal_descriptor") != b.data.get("literal_descriptor")
            )
        )
    ):
        return 0.0
    if a.semantic_hash and a.semantic_hash == b.semantic_hash:
        return 1.0
    if (
        a.kind == "method"
        and a.data.get("literal_hash")
        and (a.data["literal_hash"] == b.data.get("literal_hash"))
    ):
        # Stable concrete types/targets remain evidence when a referenced class gains methods.
        return 1.0
    if a.kind == "method":
        if min(a.weight, b.weight) < config.min_method_instructions:
            return 0.0
        values = [
            (0.55, shingles(a.features), shingles(b.features)),
            (
                0.25,
                [stable(x) for x in a.data.get("edges", [])]
                + [stable(x) for x in a.data.get("exceptions", [])],
                [stable(x) for x in b.data.get("edges", [])]
                + [stable(x) for x in b.data.get("exceptions", [])],
            ),
            (0.15, a.data.get("call_features", []), b.data.get("call_features", [])),
            (0.05, a.data.get("constants", []), b.data.get("constants", [])),
        ]
        active = [(weight, first, second) for weight, first, second in values if first or second]
        score = (
            sum(weight * multiset_similarity(first, second) for weight, first, second in active)
            / sum(weight for weight, _, _ in active)
            if active
            else 0.0
        )
        if (
            a.data.get("literal_descriptor") == b.data.get("literal_descriptor")
            and a.data.get("literal_features")
            and b.data.get("literal_features")
        ):
            literal_values = [
                (0.55, shingles(a.data["literal_features"]), shingles(b.data["literal_features"])),
                values[1],
                (0.15, a.data.get("literal_calls", []), b.data.get("literal_calls", [])),
                values[3],
            ]
            active_literal = [(w, x, y) for w, x, y in literal_values if x or y]
            score = max(
                score,
                sum(w * multiset_similarity(x, y) for w, x, y in active_literal)
                / sum(w for w, _, _ in active_literal),
            )
        score = min(score, 0.999999)
        return score if score >= config.min_method_similarity else 0.0
    if a.dimension == "images":
        if "image" not in a.data or "image" not in b.data:
            return 0.0
        score = visual_similarity(a.data["image"], b.data["image"])
        return score if score >= 0.90 else 0.0
    # Non-image typed data uses exact normalized equality. Partial changed values are
    # reported as changed logical objects, never promoted to full semantic equality.
    return 0.0


@dataclass
class Group:
    key: str
    items: list[Item]

    @property
    def first(self) -> Item:
        return self.items[0]


def groups(items: list[Item], config: AnalysisConfig) -> list[Group]:
    indexed: dict[str, list[Item]] = defaultdict(list)
    for item in items:
        key = digest(
            [
                item.group,
                item.semantic_hash,
                item.data.get("literal_hash"),
                item.weight,
                short_context(item, config),
            ]
        )
        indexed[key].append(item)
    return [
        Group(key, sorted(values, key=lambda item: item.identifier))
        for key, values in sorted(indexed.items())
    ]


def candidates(
    left: list[Group], right: list[Group], config: AnalysisConfig
) -> tuple[set[tuple[int, int]], bool]:
    edges: set[tuple[int, int]] = set()
    truncated = False
    right_exact: dict[str, list[int]] = defaultdict(list)

    def exact_keys(item: Item) -> set[str]:
        hashes = {item.semantic_hash}
        if item.kind == "method" and item.data.get("literal_hash"):
            hashes.add(item.data["literal_hash"])
        return {
            digest([item.group, value, short_context(item, config)]) for value in hashes if value
        }

    for j, group in enumerate(right):
        for key in sorted(exact_keys(group.first)):
            right_exact[key].append(j)
    for i, group in enumerate(left):
        for key in sorted(exact_keys(group.first)):
            edges.update((i, j) for j in right_exact[key])
        if len(edges) > MAX_EDGES:
            return set(sorted(edges)[:MAX_EDGES]), True
    buckets: dict[tuple[str, str], tuple[list[int], list[int]]] = {}
    for side, collection in enumerate((left, right)):
        for index, group in enumerate(collection):
            item = group.first
            if (item.kind == "method" and item.weight >= config.min_method_instructions) or (
                item.dimension == "images"
            ):
                channels = [("normalized", item.data.get("descriptor"))]
                if item.kind == "method" and item.data.get("literal_features"):
                    channels.append(("literal", item.data.get("literal_descriptor")))
                for channel, descriptor in channels:
                    bucket = buckets.setdefault(
                        (channel, digest([item.group, descriptor])), ([], [])
                    )
                    bucket[side].append(index)
    for (channel, _), (a_indexes, b_indexes) in sorted(buckets.items()):
        if not a_indexes or not b_indexes:
            continue
        if (
            len(a_indexes) * len(b_indexes) <= 20_000
            or left[a_indexes[0]].first.dimension == "images"
        ):
            if len(edges) + len(a_indexes) * len(b_indexes) > MAX_EDGES:
                truncated = True
                continue
            edges.update((i, j) for i in a_indexes for j in b_indexes)
            continue
        for reverse in (False, True):
            source, target = (right, left) if reverse else (left, right)
            source_ids, target_ids = (b_indexes, a_indexes) if reverse else (a_indexes, b_indexes)
            index = MinHashLSH(threshold=config.lsh_threshold, num_perm=config.minhash_permutations)
            signatures = {}
            for j in target_ids:
                signature = MinHash(num_perm=config.minhash_permutations, seed=1)
                for value in sorted(
                    set(
                        shingles(
                            target[j].first.data["literal_features"]
                            if channel == "literal"
                            else target[j].first.features
                        )
                    )
                ):
                    signature.update(value.encode())
                index.insert(str(j), signature)
                signatures[j] = signature
            for i in source_ids:
                signature = MinHash(num_perm=config.minhash_permutations, seed=1)
                for value in sorted(
                    set(
                        shingles(
                            source[i].first.data["literal_features"]
                            if channel == "literal"
                            else source[i].first.features
                        )
                    )
                ):
                    signature.update(value.encode())
                found = sorted(
                    (int(key) for key in index.query(signature)),
                    key=lambda j: (-signature.jaccard(signatures[j]), target[j].key),
                )
                if len(found) > MAX_CANDIDATES:
                    truncated = True
                for j in found[:MAX_CANDIDATES]:
                    edges.add((j, i) if reverse else (i, j))
                if len(edges) > MAX_EDGES:
                    return set(sorted(edges)[:MAX_EDGES]), True
    return edges, truncated


def maximum_matches(
    left: list[Item], right: list[Item], config: AnalysisConfig
) -> tuple[list[tuple[float, Item, Item]], bool]:
    a, b = groups(left, config), groups(right, config)
    if len(a) == len(b) and all(
        first.key == second.key
        and len(first.items) == len(second.items)
        and similarity(first.first, second.first, config) == 1
        for first, second in zip(a, b, strict=True)
    ):
        # This matching attains the total-mass upper bound. No approximate search is needed.
        return [
            (1.0, x, y)
            for first, second in zip(a, b, strict=True)
            for x, y in zip(first.items, second.items, strict=True)
        ], False
    # Canonical orientation makes solver tie-breaking identical after swapping A and B.
    reverse = stable([(g.key, len(g.items)) for g in a]) > stable(
        [(g.key, len(g.items)) for g in b]
    )
    if reverse:
        a, b = b, a
    possible, truncated = candidates(a, b, config)
    edges = [(i, j, similarity(a[i].first, b[j].first, config)) for i, j in sorted(possible)]
    edges = [edge for edge in edges if edge[2] > 0]
    if not edges:
        return [], truncated
    # Identical feature groups are interchangeable. Capacitated bipartite transport
    # is integral, so this solves maximum-weight one-to-one matching without a
    # quadratic expansion of thousands of duplicate resources/methods.
    count = len(edges)
    rows = [i for i, _, _ in edges] + [len(a) + j for _, j, _ in edges]
    columns = list(range(count)) * 2
    matrix = coo_matrix(
        (np.ones(2 * count), (rows, columns)), shape=(len(a) + len(b), count)
    ).tocsr()
    weights = np.array([min(a[i].first.weight, b[j].first.weight) * score for i, j, score in edges])
    solution = linprog(
        -weights, A_ub=matrix, b_ub=[len(g.items) for g in a + b], bounds=(0, None), method="highs"
    )
    if not solution.success or np.any(np.abs(solution.x - np.round(solution.x)) > 1e-6):
        return [], True
    used_a: Counter[int] = Counter()
    used_b: Counter[int] = Counter()
    matches = []
    for (i, j, score), amount in zip(edges, np.round(solution.x).astype(int), strict=True):
        for _ in range(int(amount)):
            first, second = a[i].items[used_a[i]], b[j].items[used_b[j]]
            matches.append((score, second, first) if reverse else (score, first, second))
            used_a[i] += 1
            used_b[j] += 1
    return matches, truncated


def compare(
    key: str,
    left: list[Item],
    right: list[Item],
    config: AnalysisConfig,
    strategy: str,
    *,
    matched_pairs: list[tuple[float, Item, Item]] | None = None,
) -> Dimension:
    def eligible(items: list[Item]) -> list[Item]:
        values = [
            item
            for item in items
            if item.dimension == ("business_code" if key == "long_methods" else key)
            and item.origin not in {"PUBLIC_DEPENDENCY", "TOOL_GENERATED"}
        ]
        return (
            [
                item
                for item in values
                if item.weight >= config.long_method_min_instructions or item.status != "parsed"
            ]
            if key == "long_methods"
            else values
        )

    a, b = eligible(left), eligible(right)
    parsed_a = [item for item in a if item.status == "parsed" and item.origin in OWNED]
    parsed_b = [item for item in b if item.status == "parsed" and item.origin in OWNED]
    matches, truncated = maximum_matches(parsed_a, parsed_b, config)
    if matched_pairs is not None:
        matched_pairs.extend(matches)
    mass = math.fsum(min(first.weight, second.weight) * score for score, first, second in matches)
    parsed_mass_a, parsed_mass_b = sum(x.weight for x in parsed_a), sum(x.weight for x in parsed_b)
    total_a, total_b = sum(x.weight for x in a), sum(x.weight for x in b)
    known_a = all(item.data.get("denominator_known", True) and item.origin in OWNED for item in a)
    known_b = all(item.data.get("denominator_known", True) and item.origin in OWNED for item in b)
    known = known_a and known_b
    partial = len(parsed_a) != len(a) or len(parsed_b) != len(b) or truncated
    denominator = parsed_mass_a + parsed_mass_b
    observed = 200 * mass / denominator if denominator else None
    no_inputs = not a and not b
    result = Dimension(
        key,
        None if partial or no_inputs else percentage(observed or 0.0),
        mass / parsed_mass_a if parsed_mass_a else 0.0,
        mass / parsed_mass_b if parsed_mass_b else 0.0,
    )
    result.status = "not_applicable" if no_inputs else "incomplete" if partial else "complete"
    result.partial_score = percentage(observed) if partial and observed is not None else None
    if partial and known and total_a + total_b:
        result.minimum_score = round(200 * mass / (total_a + total_b), 6)
        missing_a, missing_b = total_a - parsed_mass_a, total_b - parsed_mass_b
        upper_mass = (
            min(total_a, total_b)
            if truncated
            else min(total_a, total_b, mass + missing_a + missing_b)
        )
        result.maximum_score = round(200 * upper_mass / (total_a + total_b), 6)
    result.denominator = {
        "unit": "normalized_instructions"
        if key in {"business_code", "long_methods"}
        else "logical_items",
        "left": total_a if known_a else None,
        "right": total_b if known_b else None,
        "known": known,
        "known_left": known_a,
        "known_right": known_b,
        "parsed_left": parsed_mass_a,
        "parsed_right": parsed_mass_b,
        "matched_mass": mass,
    }
    result.parsing = {
        side: {
            "total": len(all_items),
            "parsed": sum(item.status == "parsed" for item in all_items),
            "partial": sum(item.status == "partial" for item in all_items),
            "scored": len(scored),
            "coverage": sum(item.status == "parsed" for item in all_items) / len(all_items)
            if all_items
            else None,
        }
        for side, all_items, scored in (("left", a, parsed_a), ("right", b, parsed_b))
    }
    result.parsing.update(
        candidate_truncated=truncated, coverage_basis="parser_status_independent_of_ownership"
    )
    result.attribution = {
        "strategy": strategy,
        "left": dict(Counter(item.origin for item in a)),
        "right": dict(Counter(item.origin for item in b)),
        "basis": "verified_build_inputs"
        if strategy == "strict_provenance"
        else "AAB_prefix_and_manifest_heuristics",
        "probability": None,
    }
    result.metrics = {
        "left_items": len(a),
        "right_items": len(b),
        "matched_items": len(matches),
        "left_bytes": sum({item.path: item.data["size"] for item in a}.values())
        if all("size" in item.data for item in a)
        else None,
        "right_bytes": sum({item.path: item.data["size"] for item in b}.values())
        if all("size" in item.data for item in b)
        else None,
        "raw_byte_basis": (
            "unique_backing_files_when_known; full container bytes in artifact categories"
        ),
        "matching": "maximum_weight_capacitated_bipartite",
        "candidate_retrieval": "exact_and_bidirectional_minhash",
        "score_meaning": "normalized_static_content",
    }
    if any(
        item.status == "partial" and item.semantic_hash and item.origin in OWNED for item in a + b
    ):
        known_items_a = [
            item
            for item in a
            if item.status in {"parsed", "partial"} and item.semantic_hash and item.origin in OWNED
        ]
        known_items_b = [
            item
            for item in b
            if item.status in {"parsed", "partial"} and item.semantic_hash and item.origin in OWNED
        ]
        known_matches, known_truncated = maximum_matches(known_items_a, known_items_b, config)
        known_mass = math.fsum(min(x.weight, y.weight) * score for score, x, y in known_matches)
        known_denominator = sum(x.weight for x in known_items_a + known_items_b)
        result.metrics["known_fields_comparison"] = {
            "score": percentage(200 * known_mass / known_denominator)
            if known_denominator
            else None,
            "left_items": len(known_items_a),
            "right_items": len(known_items_b),
            "matched_items": len(known_matches),
            "candidate_truncated": known_truncated,
            "basis": "known_fields_only_including_partially_decoded_records",
            "final_score_eligible": False,
        }
    result.findings = [
        Finding(
            "规范化内容匹配",
            percentage(score * 100),
            first.path if key == "images" else first.identifier,
            second.path if key == "images" else second.identifier,
            {
                "left_module": first.module,
                "right_module": second.module,
                "left_weight": first.weight,
                "right_weight": second.weight,
                "left_origin": first.origin,
                "right_origin": second.origin,
                "left_source_path": first.source_path,
                "right_source_path": second.source_path,
                "exact_normalized": score == 1,
                "identity_basis": "structural"
                if first.semantic_hash == second.semantic_hash
                else "concrete_types_and_targets"
                if score == 1
                else "approximate",
            },
        )
        for score, first, second in sorted(
            matches,
            key=lambda m: (-min(m[1].weight, m[2].weight) * m[0], m[1].identifier, m[2].identifier),
        )[: config.max_findings_per_dimension]
    ]
    if truncated:
        result.warnings.append("候选或求解预算不足，最终分不可确定")
    if partial:
        result.warnings.append("存在未解析内容或未确认归属；部分分数仅适用于已解析且已归属的内容")
    if strategy == "heuristic_aab":
        result.warnings.append("归属依据为 AAB 启发式规则，不代表完整源码归属或准确率")
    return result
