from __future__ import annotations

from copy import deepcopy
from typing import Any

from ..schema import ANALYSIS_JSON_SCHEMA
from . import FILE_SHA256_RULE_VERSION


def schema() -> dict[str, Any]:
    result = deepcopy(ANALYSIS_JSON_SCHEMA)
    result["$id"] = "https://aab-compare.local/schema/analysis-v4.json"
    result["properties"]["schema_version"] = {"const": 4}
    result["properties"]["mode"] = {"const": "owned"}
    result["properties"]["aggregate"] = {"type": "null"}
    result["required"] += ["rule_version", "artifact_comparison", "inventory", "deep_verification"]
    result["properties"].update(
        rule_version={"type": "string"},
        artifact_comparison={"type": "object"},
        inventory={"$ref": "#/$defs/inventory"},
        deep_verification={"$ref": "#/$defs/deep_verification"},
    )
    result.pop("allOf")
    result["$defs"]["deep_verification"] = {
        "type": "object",
        "required": ["status"],
        "properties": {
            "status": {
                "enum": [
                    "not_run",
                    "disabled",
                    "unavailable",
                    "not_applicable",
                    "partial",
                    "complete",
                ]
            },
            "reason": {"type": "string"},
            "version": {"type": "string"},
            "scope": {"const": "all_modules_all_dex_methods"},
            "score_effect": {"type": "string"},
            "limits": {"type": "array", "items": {"type": "string"}},
            "sides": {
                "type": "object",
                "required": ["left", "right"],
                "additionalProperties": {
                    "type": "object",
                    "required": [
                        "decompiler",
                        "mapping",
                        "dex_methods",
                        "recovered_methods",
                        "method_coverage",
                        "instruction_coverage",
                        "denominator_known",
                    ],
                    "properties": {
                        "decompiler": {"type": "object"},
                        "mapping": {"type": "object"},
                        **{
                            key: {"type": "integer", "minimum": 0}
                            for key in ("dex_methods", "recovered_methods")
                        },
                        **{
                            key: {"type": ["number", "null"], "minimum": 0, "maximum": 1}
                            for key in ("method_coverage", "instruction_coverage")
                        },
                        "denominator_known": {"type": "boolean"},
                    },
                },
            },
            "comparisons": {
                "type": "object",
                "required": [
                    "pairs",
                    "outcomes",
                    "owned_outcomes",
                    "content_match_pairs",
                    "unpaired_left",
                    "unpaired_right",
                ],
            },
            "evidence": {"type": "object"},
            "key_methods": {
                "type": "array",
                "items": {"type": "object", "required": ["left", "right", "outcome", "evidence"]},
            },
            "conclusion": {"const": "static_evidence_only; no_behavior_equivalence_claim"},
        },
        "additionalProperties": False,
        "allOf": [
            {
                "if": {
                    "properties": {"status": {"enum": ["partial", "complete", "not_applicable"]}}
                },
                "then": {
                    "required": [
                        "version",
                        "scope",
                        "limits",
                        "sides",
                        "comparisons",
                        "evidence",
                        "key_methods",
                        "conclusion",
                        "score_effect",
                    ]
                },
            }
        ],
    }
    for side in ("left", "right"):
        result["properties"][side] = {
            "type": "object",
            "required": ["source_path", "sha256", "size", "modules", "counts"],
            "properties": {
                "source_path": {"type": "string"},
                "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "size": {"type": "integer", "minimum": 0},
                "modules": {"type": "array", "items": {"type": "string"}},
                "counts": {"type": "object"},
            },
            "additionalProperties": False,
        }
    result["properties"]["dimensions"] = {
        "type": "object",
        "required": ["business_code", "long_methods", "images", "resources", "manifest", "assets"],
        "properties": {
            key: {"$ref": "#/$defs/dimension"}
            for key in (
                "business_code",
                "long_methods",
                "images",
                "resources",
                "manifest",
                "assets",
            )
        },
        "additionalProperties": False,
    }
    dimension = result["$defs"]["dimension"]
    dimension["required"].remove("confidence")
    dimension["properties"].pop("confidence")
    dimension["required"] += [
        "status",
        "partial_score",
        "minimum_score",
        "maximum_score",
        "denominator",
        "parsing",
        "attribution",
    ]
    dimension["properties"].update(
        status={"enum": ["complete", "incomplete", "not_applicable"]},
        partial_score={"type": ["number", "null"], "minimum": 0, "maximum": 100},
        minimum_score={"type": ["number", "null"], "minimum": 0, "maximum": 100},
        maximum_score={"type": ["number", "null"], "minimum": 0, "maximum": 100},
        denominator={"type": "object"},
        parsing={"type": "object"},
        attribution={"type": "object"},
    )
    mass = {"type": "number", "minimum": 0}
    nullable_mass = {"type": ["number", "null"], "minimum": 0}
    dimension["properties"]["denominator"] = {
        "type": "object",
        "required": [
            "unit",
            "known",
            "known_left",
            "known_right",
            "left",
            "right",
            "parsed_left",
            "parsed_right",
            "matched_mass",
        ],
        "properties": {
            "unit": {"enum": ["normalized_instructions", "logical_items"]},
            "known": {"type": "boolean"},
            "known_left": {"type": "boolean"},
            "known_right": {"type": "boolean"},
            "left": nullable_mass,
            "right": nullable_mass,
            "parsed_left": mass,
            "parsed_right": mass,
            "matched_mass": mass,
        },
        "additionalProperties": False,
    }
    parser_side = {
        "type": "object",
        "required": ["total", "parsed", "partial", "scored", "coverage"],
        "properties": {
            **{
                key: {"type": "integer", "minimum": 0}
                for key in ("total", "parsed", "partial", "scored")
            },
            "coverage": {"type": ["number", "null"], "minimum": 0, "maximum": 1},
        },
        "additionalProperties": False,
    }
    dimension["properties"]["parsing"] = {
        "type": "object",
        "required": ["left", "right", "candidate_truncated", "coverage_basis"],
        "properties": {
            "left": parser_side,
            "right": parser_side,
            "candidate_truncated": {"type": "boolean"},
            "coverage_basis": {"const": "parser_status_independent_of_ownership"},
        },
        "additionalProperties": False,
    }
    dimension["allOf"] = [
        {
            "if": {"properties": {"status": {"enum": ["incomplete", "not_applicable"]}}},
            "then": {"properties": {"score": {"type": "null"}}},
            "else": {"properties": {"score": {"type": "number"}}},
        }
    ]
    entry = {
        "type": "object",
        "required": [
            "path",
            "module",
            "category",
            "size",
            "sha256",
            "parser",
            "status",
            "origin",
            "scoring_destinations",
        ],
        "properties": {
            "path": {"type": "string"},
            "module": {"type": "string"},
            "category": {"type": "string"},
            "size": {"type": "integer", "minimum": 0},
            "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "parser": {"type": "string"},
            "status": {"enum": ["parsed", "partial", "failed", "unsupported", "skipped"]},
            "origin": {"type": "string"},
            "scoring_destinations": {"type": "array", "items": {"type": "string"}},
        },
    }
    result["$defs"]["inventory"] = {
        "type": "object",
        "required": ["left", "right"],
        "properties": {side: {"type": "array", "items": entry} for side in ("left", "right")},
        "additionalProperties": False,
    }
    result["properties"]["artifact_comparison"] = {
        "type": "object",
        "required": [
            "archive_sha256_equal",
            "archive_size_delta",
            "same_path_same_content",
            "same_path_modified",
            "renamed_same_content",
            "added",
            "removed",
            "packaging_changes",
            "categories",
            "native",
            "native_unmatched",
            "image_comparison",
            "image_unmatched",
            "metadata",
            "modules",
            "scope",
        ],
        "properties": {
            "archive_sha256_equal": {"type": "boolean"},
            "archive_size_delta": {"type": "integer"},
            **{
                key: {"type": "array", "items": {"type": "string"}}
                for key in ("same_path_same_content", "same_path_modified", "added", "removed")
            },
            **{
                key: {"type": "array", "items": {"type": "object"}}
                for key in (
                    "renamed_same_content",
                    "packaging_changes",
                    "native",
                    "metadata",
                    "image_comparison",
                )
            },
            "categories": {"type": "object"},
            "native_unmatched": {"type": "object", "required": ["left", "right"]},
            "image_unmatched": {"type": "object", "required": ["left", "right"]},
            "modules": {"type": "object", "required": ["left", "right"]},
            "scope": {"const": "complete_archive_inventory"},
        },
    }
    return result


ANALYSIS_V4_SCHEMA = schema()


def scored_schema() -> dict[str, Any]:
    """v4 remains readable; v5 explicitly adds the separate owned-content score."""
    result = deepcopy(ANALYSIS_V4_SCHEMA)
    result["$id"] = "https://aab-compare.local/schema/analysis-v5.json"
    result["properties"]["schema_version"] = {"const": 5}
    result["required"].append("overall_similarity")
    percent = {"type": "number", "minimum": 0, "maximum": 100}
    nullable_percent = {**percent, "type": ["number", "null"]}
    component = {
        "type": "object",
        "properties": {
            "status": {"enum": ["complete", "estimated", "missing", "not_applicable", "excluded"]},
            "basis": {"type": "string"},
            "score_used": nullable_percent,
            "unbounded_estimate": nullable_percent,
            "minimum_score": percent,
            "maximum_score": percent,
            "configured_weight": percent,
            "effective_weight": percent,
            "contribution": nullable_percent,
        },
        "required": [
            "status",
            "basis",
            "score_used",
            "unbounded_estimate",
            "minimum_score",
            "maximum_score",
            "configured_weight",
            "effective_weight",
            "contribution",
        ],
        "additionalProperties": False,
    }
    overall: dict[str, Any] = {
        "type": "object",
        "properties": {
            "rule_version": {"const": "owned-weighted-v1"},
            "scope": {"const": "owned_normalized_static_content"},
            "weight_basis": {"const": "engineering_prior_not_empirically_calibrated"},
            "status": {"enum": ["complete", "estimated", "indeterminate", "not_applicable"]},
            **{
                key: nullable_percent
                for key in (
                    "score",
                    "estimated_score",
                    "minimum_score",
                    "maximum_score",
                )
            },
            "bounds_basis": {"const": "dimension_bounds_or_full_domain_not_confidence_interval"},
            **{key: percent for key in ("complete_weight", "estimated_weight", "missing_weight")},
            "components": {
                "type": "object",
                "properties": {
                    key: component
                    for key in (
                        "business_code",
                        "resources",
                        "images",
                        "assets",
                        "manifest",
                    )
                },
                "required": ["business_code", "resources", "images", "assets", "manifest"],
                "additionalProperties": False,
            },
            "excluded_dimensions": {"const": {"long_methods": "subset_of_business_code"}},
            "sensitivity": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "business_code_weight": percent,
                        "score": percent,
                        "status": {"enum": ["complete", "estimated"]},
                    },
                    "required": ["business_code_weight", "score", "status"],
                    "additionalProperties": False,
                },
            },
        },
        "additionalProperties": False,
        "allOf": [
            {
                "if": {"properties": {"status": {"const": "complete"}}},
                "then": {"properties": {"score": percent}},
                "else": {"properties": {"score": {"type": "null"}}},
            },
            {
                "if": {"properties": {"status": {"const": "estimated"}}},
                "then": {"properties": {"estimated_score": percent}},
                "else": {"properties": {"estimated_score": {"type": "null"}}},
            },
        ],
    }
    overall["required"] = list(overall["properties"])
    result["properties"]["overall_similarity"] = overall
    # Existing v5 reports may predate either rule.
    artifact = result["properties"]["artifact_comparison"]["properties"]
    artifact["similarity"] = artifact_schema()
    artifact["file_sha256"] = file_sha256_schema()
    return result


def artifact_schema() -> dict[str, Any]:
    count = {"type": "integer", "minimum": 0}
    score = {"type": ["number", "null"], "minimum": 0, "maximum": 100}
    properties = {
        "rule_version": {"const": "artifact-chunks-v1"},
        "scope": {"const": "all_uncompressed_zip_file_payloads"},
        "status": {"enum": ["complete", "not_applicable"]},
        "score": score,
        **{
            key: count
            for key in (
                "left_bytes",
                "right_bytes",
                "matched_bytes",
                "left_entries",
                "right_entries",
                "left_empty_entries",
                "right_empty_entries",
            )
        },
        **{
            key: {"type": ["number", "null"], "minimum": 0, "maximum": 1}
            for key in (
                "left_coverage",
                "right_coverage",
            )
        },
        "categories": {
            "type": "object",
            "additionalProperties": {
                "type": "object",
                "properties": {
                    "left_bytes": count,
                    "right_bytes": count,
                    "matched_bytes": count,
                    "score": score,
                },
                "required": ["left_bytes", "right_bytes", "matched_bytes", "score"],
                "additionalProperties": False,
            },
        },
        "chunking": {
            "const": {
                "algorithm": "deterministic_gear64_sha256",
                "min_bytes": 2048,
                "max_bytes": 32768,
                "boundary_mask": 8191,
                "matching": "multiset_intersection_within_module_category_abi",
            }
        },
        "definition": {
            "const": "200 * matched_chunk_bytes / (left_payload_bytes + right_payload_bytes)"
        },
        **{
            key: {"type": "array", "items": {"type": "string"}}
            for key in (
                "includes",
                "excludes",
                "limits",
            )
        },
    }
    return {
        "type": "object",
        "properties": properties,
        "required": list(properties),
        "additionalProperties": False,
        "allOf": [
            {
                "if": {"properties": {"status": {"const": "complete"}}},
                "then": {"properties": {"score": {"type": "number"}}},
                "else": {"properties": {"score": {"type": "null"}}},
            }
        ],
    }


def file_sha256_schema() -> dict[str, Any]:
    file_side = {
        "type": ["object", "null"],
        "properties": {
            "path": {"type": "string"},
            "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        },
        "required": ["path", "sha256"],
        "additionalProperties": False,
    }
    entry = {
        "type": "object",
        "properties": {"status": {"type": "string"}, "left": file_side, "right": file_side},
        "required": ["status", "left", "right"],
        "additionalProperties": False,
        "oneOf": [
            {
                "properties": {
                    "status": {"enum": ["unchanged", "moved", "modified"]},
                    "left": {"type": "object"},
                    "right": {"type": "object"},
                }
            },
            {
                "properties": {
                    "status": {"const": "added"},
                    "left": {"type": "null"},
                    "right": {"type": "object"},
                }
            },
            {
                "properties": {
                    "status": {"const": "removed"},
                    "left": {"type": "object"},
                    "right": {"type": "null"},
                }
            },
        ],
    }
    count = {"type": "integer", "minimum": 0}
    properties = {
        "rule_version": {"const": FILE_SHA256_RULE_VERSION},
        "left_files": count,
        "right_files": count,
        "matched_files": count,
        "score": {"type": ["number", "null"], "minimum": 0, "maximum": 100},
        "entries": {"type": "array", "items": entry},
    }
    return {
        "type": "object",
        "properties": properties,
        "required": list(properties),
        "additionalProperties": False,
    }


ANALYSIS_V5_SCHEMA = scored_schema()
