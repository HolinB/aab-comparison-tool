"""Cross-check independent DEX, JADX source/graphs and R8 method identities."""

from __future__ import annotations

import gzip
import heapq
import shutil
from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

import numpy as np
from scipy.sparse import coo_matrix  # type: ignore[import-untyped]
from scipy.sparse.csgraph import connected_components  # type: ignore[import-untyped]

from ..config import AnalysisConfig
from ..ownership import VerifiedProvenance
from ..tools import ToolManager
from .deep_jadx import DEEP_VERSION, Sources, decompile, file_hash, method_source
from .deep_mapping import MappingIndex, load_mapping, method_key
from .model import Item, Profile, Result, digest, stable
from .ownership import OWNED

_LIMITS = [
    "Static cross-checks do not prove runtime/business equivalence.",
    "Call graphs cover explicit internal targets; virtual dispatch, reflection, JNI and "
    "dynamic loading are not exhaustively resolved.",
    "JADX may omit constructors/synthetic methods or fail to reconstruct bodies; "
    "missing source never counts as agreement.",
    "Source equality compares Java tokens, preserving identifiers, operators, literals and order; "
    "differences may be decompiler artifacts.",
    "R8 inlining, merged classes, prototype changes and ambiguous mappings "
    "are not forced into one-to-one identities.",
    "JADX graphs are exported per module; cross-module DEX edges may lack "
    "independent corroboration.",
]


def _methods(profile: Profile) -> dict[str, Item]:
    result: dict[str, Item] = {}
    for item in profile.items:
        if item.kind != "method":
            continue
        key = method_key(item)
        result[key] = (
            replace(item, status="failed", reason="duplicate_method_identity")
            if key in result
            else item
        )
    return result


def _alignment(
    left: dict[str, Item],
    right: dict[str, Item],
    maps: list[MappingIndex],
    primary: list[tuple[float, Item, Item]],
) -> tuple[dict[str, str], dict[str, str], dict[tuple[str, str], dict[str, Any]]]:
    orientation = [
        stable(
            [
                [
                    key,
                    value.semantic_hash,
                    value.data.get("literal_hash"),
                    maps[i].originals.get(key),
                ]
                for key, value in sorted(items.items())
            ]
        )
        for i, items in enumerate((left, right))
    ]
    reverse = orientation[0] > orientation[1]
    aliases = (
        {key: ("B:" if reverse else "A:") + key for key in left},
        {key: ("A:" if reverse else "B:") + key for key in right},
    )
    pairs: dict[tuple[str, str], dict[str, Any]] = {}
    used_a: set[str] = set()
    used_b: set[str] = set()

    def align(a: str, b: str, basis: str) -> None:
        identity = digest([b, a] if reverse else [a, b])
        aliases[0][a] = aliases[1][b] = identity
        pairs.setdefault((a, b), {"basis": basis, "content_similarity": None})
        used_a.add(a)
        used_b.add(b)

    originals: list[dict[tuple[str, str], list[str]]] = []
    for items, index in zip((left, right), maps, strict=True):
        grouped: dict[tuple[str, str], list[str]] = defaultdict(list)
        for key, original in index.originals.items():
            grouped[(items[key].module, original)].append(key)
        originals.append(grouped)
    for original_key in sorted(originals[0].keys() & originals[1].keys()):
        group_a, group_b = originals[0][original_key], originals[1][original_key]
        if len(group_a) == len(group_b) == 1:
            align(group_a[0], group_b[0], "r8_unique_method")
    for key in sorted(left.keys() & right.keys()):
        original_a, original_b = maps[0].originals.get(key), maps[1].originals.get(key)
        if (
            key not in used_a
            and key not in used_b
            and (not original_a or not original_b or original_a == original_b)
        ):
            align(key, key, "runtime_signature")
    for score, first, second in primary:
        a, b = method_key(first), method_key(second)
        if a not in left or b not in right:
            continue
        conflict = (
            a in maps[0].originals
            and b in maps[1].originals
            and maps[0].originals[a] != maps[1].originals[b]
        )
        if a not in used_a and b not in used_b and not conflict:
            align(a, b, "content_alignment")
        value = pairs.setdefault((a, b), {"basis": "content_alignment"})
        value["content_similarity"] = score
        value["mapping_conflict"] = conflict
    return aliases[0], aliases[1], pairs


def _audit(
    methods: dict[str, Item],
    sources: Sources,
    mapping: MappingIndex,
) -> tuple[dict[str, dict[str, Any]], set[tuple[str, str]]]:
    all_signatures: dict[str, list[str]] = defaultdict(list)
    for key, item in methods.items():
        all_signatures[item.identifier.replace(" ", "")].append(key)
    edges: set[tuple[str, str]] = set()
    external: dict[str, list[str]] = defaultdict(list)
    for key, item in methods.items():
        for raw in item.data.get("calls", []):
            target = raw.replace(" ", "")
            local = item.module + ":" + target
            base = "base:" + target
            found = local if local in methods else base if base in methods else None
            if found is None and len(all_signatures.get(target, [])) == 1:
                found = all_signatures[target][0]
            if found is None:
                external[key].append(target)
            else:
                edges.add((key, found))
    dex_links: dict[str, set[str]] = defaultdict(set)
    jadx_links: dict[str, set[str]] = defaultdict(set)
    for first, second in edges:
        dex_links[first].add(second)
    for first, second in sources.edges:
        if first in methods and second in methods:
            jadx_links[first].add(second)
    records = {}
    for key, item in sorted(methods.items()):
        source = sources.methods.get(key, {"status": "missing", "source_hash": None})
        graph = sources.metadata["modules"].get(item.module, {}).get("graph_available", False)
        # Empty graphs are valid only when the method was actually recovered.
        available = source["status"] == "decompiled" and graph and item.status == "parsed"
        records[key] = {
            "method": key,
            "dex_path": item.path,
            "origin": item.origin,
            "instructions": item.weight,
            "dex_status": item.status,
            "source": source,
            "original": mapping.originals.get(key),
            "mapping_status": "ambiguous"
            if key in mapping.ambiguous
            else "mapped"
            if key in mapping.originals
            else "unmapped",
            "internal_edges_agree": dex_links[key] == jadx_links[key] if available else None,
            "dex_internal_targets": sorted(dex_links[key]),
            "jadx_internal_targets": sorted(jadx_links[key]),
            "dex_only_targets": sorted(dex_links[key] - jadx_links[key]),
            "jadx_only_targets": sorted(jadx_links[key] - dex_links[key]),
            "external_or_unresolved_targets": sorted(external[key]),
        }
    return records, edges


def _chains(
    methods: dict[str, Item],
    records: dict[str, dict[str, Any]],
    edges: set[tuple[str, str]],
    aliases: dict[str, str],
) -> dict[str, dict[str, Any]]:
    """Hash the full SCC condensation DAG, including reachable implementations.

    No path enumeration/depth cap: changes propagate through arbitrary-length
    static call chains and cycles are represented as strongly connected groups.
    """
    names = sorted(methods)
    if not names:
        return {}
    positions = {key: i for i, key in enumerate(names)}
    pairs = sorted(edges)
    graph = coo_matrix(
        (
            np.ones(len(pairs)),
            (
                [positions[a] for a, _ in pairs],
                [positions[b] for _, b in pairs],
            ),
        ),
        shape=(len(names), len(names)),
    ).tocsr()
    count, labels = connected_components(graph, directed=True, connection="strong")
    members: dict[int, list[str]] = defaultdict(list)
    for key, label in zip(names, labels, strict=True):
        members[int(label)].append(key)
    components = {key: int(label) for key, label in zip(names, labels, strict=True)}
    children: dict[int, set[int]] = defaultdict(set)
    parents: dict[int, set[int]] = defaultdict(set)
    internal: dict[int, list[list[str]]] = defaultdict(list)
    for a, b in pairs:
        source, target = components[a], components[b]
        if source == target:
            internal[source].append([aliases[a], aliases[b]])
        else:
            children[source].add(target)
            parents[target].add(source)
    remaining = {i: len(children[i]) for i in range(count)}
    ready = [i for i in range(count) if not remaining[i]]
    heapq.heapify(ready)
    hashes: dict[int, str] = {}
    known: dict[int, bool] = {}
    while ready:
        component = heapq.heappop(ready)
        values = members[component]
        hashes[component] = digest(
            [
                sorted(
                    [
                        aliases[k],
                        records[k]["source"]["source_hash"],
                        records[k]["external_or_unresolved_targets"],
                    ]
                    for k in values
                ),
                sorted(internal[component]),
                sorted(hashes[c] for c in children[component]),
                # Preserve which SCC member calls which target (a set of child hashes
                # alone would collapse swapped call destinations inside a cycle).
                sorted(
                    [aliases[a], aliases[b]]
                    for a in values
                    for b in records[a]["dex_internal_targets"]
                    if components[b] != component
                ),
            ]
        )
        known[component] = all(
            records[k]["source"]["status"] == "decompiled"
            and records[k]["internal_edges_agree"] is True
            for k in values
        )
        known[component] &= all(known[c] for c in children[component])
        for parent in parents[component]:
            remaining[parent] -= 1
            if remaining[parent] == 0:
                heapq.heappush(ready, parent)
    return {
        key: {
            "fingerprint": hashes[components[key]],
            "complete": known[components[key]],
            "cycle_members": len(members[components[key]]),
        }
        for key in names
    }


def _write_jsonl(path: Path, values: list[dict[str, Any]]) -> str:
    with path.open("w", encoding="utf-8") as stream:
        for value in values:
            stream.write(stable(value) + "\n")
    return file_hash(path)


def verify(
    profiles: list[Profile],
    matched_sets: dict[str, list[tuple[float, Item, Item]]],
    result: Result,
    config: AnalysisConfig,
    manager: ToolManager,
    cache_root: Path,
    work: Path,
    use_cache: bool,
    run: dict[str, Any],
    progress: bool,
    verified: Mapping[str, VerifiedProvenance] | None,
    mapping_paths: tuple[Path | None, Path | None],
) -> Path:
    evidence = work / "evidence"
    evidence.mkdir(parents=True)
    primary = [pair for values in matched_sets.values() for pair in values]
    dimensions_by_pair: dict[tuple[str, str], list[str]] = defaultdict(list)
    for dimension, values in matched_sets.items():
        for _, first, second in values:
            dimensions_by_pair[method_key(first), method_key(second)].append(dimension)
    source_sets, mapping_sets, method_sets, audits, graphs = [], [], [], [], []
    summary: dict[str, Any] = {
        "version": DEEP_VERSION,
        "status": "complete",
        "scope": "all_modules_all_dex_methods",
        "score_effect": "independent_cross_validation; six_static_content_scores_unchanged",
        "limits": _LIMITS,
        "sides": {},
        "evidence": {},
    }
    for index, (side, profile) in enumerate(zip(("left", "right"), profiles, strict=True)):
        methods = _methods(profile)
        sources = decompile(
            Path(profile.source_path),
            profile,
            config,
            manager,
            cache_root,
            work / side,
            use_cache,
            run,
            side,
            progress,
        )
        mapping, raw_mapping = load_mapping(
            Path(profile.source_path),
            list(methods.values()),
            config,
            mapping_paths[index],
            (verified or {}).get(side),
        )
        records, edges = _audit(methods, sources, mapping)
        method_sets.append(methods)
        source_sets.append(sources)
        mapping_sets.append(mapping)
        audits.append(records)
        graphs.append(edges)
        destination = evidence / side
        destination.mkdir()
        shutil.copyfile(sources.archive, destination / "sources.zip")
        if sources.logs is not None:
            shutil.copyfile(sources.logs, destination / "jadx-logs.zip")
        if raw_mapping is not None:
            (destination / "mapping.txt.gz").write_bytes(gzip.compress(raw_mapping, mtime=0))
        total_mass = sum(m.weight for m in methods.values() if m.status == "parsed")
        recovered = [
            k for k, record in records.items() if record["source"]["status"] == "decompiled"
        ]
        mapped_mass = sum(methods[k].weight for k in recovered if methods[k].status == "parsed")
        has_failures = any(
            item.dimension == "business_code" and item.status != "parsed" for item in profile.items
        )
        has_failures |= any(item.status != "parsed" for item in methods.values())
        invocation_complete = all(
            v["status"] == "finished" and v["exit_code"] == 0
            for m in sources.metadata["modules"].values()
            for v in m["invocations"].values()
        )
        summary["sides"][side] = {
            "decompiler": sources.metadata,
            "mapping": mapping.metadata,
            "dex_methods": len(methods),
            "recovered_methods": len(recovered),
            "source_states": dict(
                sorted(Counter(r["source"]["status"] for r in records.values()).items())
            ),
            "method_coverage": len(recovered) / len(methods) if methods else None,
            "instruction_coverage": mapped_mass / total_mass
            if total_mass and not has_failures
            else None,
            "denominator_known": not has_failures,
            "dex_internal_edges": len(edges),
            "edge_agreement_methods": sum(
                r["internal_edges_agree"] is True for r in records.values()
            ),
            "edge_disagreement_methods": sum(
                r["internal_edges_agree"] is False for r in records.values()
            ),
            "mapping_artifact": f"evidence/deep/{side}/mapping.txt.gz" if raw_mapping else None,
            "source_archive": f"evidence/deep/{side}/sources.zip",
            "tool_logs": f"evidence/deep/{side}/jadx-logs.zip" if sources.logs else None,
        }
        if (
            methods
            and (
                len(recovered) != len(methods)
                or not invocation_complete
                or len(mapping.originals) != len(methods)
                or mapping.metadata.get("status") != "parsed"
            )
            or has_failures
        ):
            summary["status"] = "partial"
    aliases_a, aliases_b, candidates = _alignment(
        method_sets[0], method_sets[1], mapping_sets, primary
    )
    aligned: list[dict[str, list[str]]] = [defaultdict(list), defaultdict(list)]
    for first_key, second_key in candidates:
        aligned[0][first_key].append(second_key)
        aligned[1][second_key].append(first_key)
    for i, records in enumerate(audits):
        for key, record in records.items():
            record["paired_methods"] = sorted(aligned[i][key])
    chains = [
        _chains(methods, records, edges, aliases)
        for methods, records, edges, aliases in zip(
            method_sets,
            audits,
            graphs,
            (aliases_a, aliases_b),
            strict=True,
        )
    ]
    for i, side in enumerate(("left", "right")):
        for key, record in audits[i].items():
            record["call_chain"] = chains[i][key]
        summary["sides"][side]["complete_chain_methods"] = sum(
            c["complete"] for c in chains[i].values()
        )
        path = evidence / side / "methods.jsonl"
        sha = _write_jsonl(path, list(audits[i].values()))
        summary["evidence"][side] = {"path": f"evidence/deep/{side}/methods.jsonl", "sha256": sha}
        (evidence / side / "graph.json").write_text(
            stable(
                {
                    "dex_edges": sorted(graphs[i]),
                    "jadx_edges": sorted(source_sets[i].edges),
                    "chain_algorithm": "full_scc_condensation_dag; no_depth_limit",
                }
            )
        )
    comparisons = []
    for (left, right), alignment in sorted(candidates.items()):
        a, b = method_sets[0][left], method_sets[1][right]
        ra, rb = audits[0][left], audits[1][right]
        source_available = all(r["source"]["status"] == "decompiled" for r in (ra, rb))
        source_equal = (
            ra["source"]["source_hash"] == rb["source"]["source_hash"] if source_available else None
        )
        dex_equal = (
            bool(a.semantic_hash)
            and a.semantic_hash == b.semantic_hash
            or bool(a.data.get("literal_hash"))
            and a.data["literal_hash"] == b.data.get("literal_hash")
        )
        graph_agrees = all(r["internal_edges_agree"] is True for r in (ra, rb))
        ca, cb = chains[0][left], chains[1][right]
        chain_equal = (
            ca["fingerprint"] == cb["fingerprint"] if ca["complete"] and cb["complete"] else None
        )
        mapping_agrees = (
            ra["original"] == rb["original"] if ra["original"] and rb["original"] else None
        )
        if a.status != "parsed" or b.status != "parsed" or not source_available:
            outcome = "unavailable"
        elif (
            alignment.get("mapping_conflict")
            or mapping_agrees is False
            or not graph_agrees
            or source_equal != dex_equal
        ):
            outcome = "review_required"
        elif not source_equal:
            outcome = "corroborated_difference"
        elif chain_equal is False:
            outcome = "call_chain_difference"
        elif chain_equal is None:
            outcome = "partial_agreement"
        else:
            outcome = "corroborated_static_agreement"
        comparisons.append(
            {
                "left": left,
                "right": right,
                **alignment,
                "dimensions": sorted(dimensions_by_pair.get((left, right), [])),
                "left_original": ra["original"],
                "right_original": rb["original"],
                "mapping_agrees": mapping_agrees,
                "source_equal": source_equal,
                "dex_equal": dex_equal if a.status == b.status == "parsed" else None,
                "internal_graphs_agree": graph_agrees,
                "transitive_chain_equal": chain_equal,
                "outcome": outcome,
                "weight": min(a.weight, b.weight),
                "left_origin": a.origin,
                "right_origin": b.origin,
                "owned_pair": a.origin in OWNED and b.origin in OWNED,
            }
        )
    summary["comparisons"] = {
        "pairs": len(comparisons),
        "outcomes": dict(sorted(Counter(c["outcome"] for c in comparisons).items())),
        "owned_outcomes": dict(
            sorted(Counter(c["outcome"] for c in comparisons if c["owned_pair"]).items())
        ),
        "content_match_pairs": sum(c.get("content_similarity") is not None for c in comparisons),
        "aligned_left": len({c["left"] for c in comparisons}),
        "aligned_right": len({c["right"] for c in comparisons}),
        "unpaired_left": len(method_sets[0]) - len({c["left"] for c in comparisons}),
        "unpaired_right": len(method_sets[1]) - len({c["right"] for c in comparisons}),
        "pair_basis": "all_primary_content_matches_plus_unique_r8_and_runtime_correspondence",
    }
    summary["evidence"]["comparisons"] = {
        "path": "evidence/deep/comparisons.jsonl",
        "sha256": _write_jsonl(evidence / "comparisons.jsonl", comparisons),
    }
    priorities = {
        "review_required": 0,
        "call_chain_difference": 1,
        "unavailable": 2,
        "corroborated_difference": 3,
        "partial_agreement": 4,
        "corroborated_static_agreement": 5,
    }
    selected = sorted(
        comparisons,
        key=lambda c: (
            not c["owned_pair"],
            priorities[c["outcome"]],
            -c["weight"],
            sorted([c["left"], c["right"]]),
        ),
    )[: max(0, config.max_source_evidence)]
    summary["key_methods"] = []
    for i, comparison in enumerate(selected, 1):
        path = evidence / f"method-{i:03d}.txt"
        text = stable(comparison) + "\n"
        for side, sources in zip(("left", "right"), source_sets, strict=True):
            body = method_source(sources, comparison[side])
            text += f"\n===== {side} JADX =====\n" + (body or "SOURCE UNAVAILABLE") + "\n"
        path.write_text(text)
        summary["key_methods"].append({**comparison, "evidence": "evidence/deep/" + path.name})
    if not any(method_sets) and all(
        side["denominator_known"] for side in summary["sides"].values()
    ):
        summary["status"] = "not_applicable"
    elif any(
        c["outcome"] in {"unavailable", "partial_agreement", "review_required"} for c in comparisons
    ):
        summary["status"] = "partial"
    summary["conclusion"] = "static_evidence_only; no_behavior_equivalence_claim"
    result.deep_verification = summary
    for key in ("business_code", "long_methods"):
        relevant = [c for c in comparisons if key in c["dimensions"]]
        result.dimensions[key].metrics["deep_verification"] = {
            "status": summary["status"],
            "content_matches_checked": len(relevant),
            "outcomes": dict(sorted(Counter(c["outcome"] for c in relevant).items())),
            "score_effect": "none; normalized_Dex_score_is_not_a_verified_behavior_score",
        }
    return evidence
