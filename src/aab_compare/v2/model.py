from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Any

from ..models import ComparisonResult, DimensionResult
from . import RULE_VERSION


def stable(value: Any) -> str:
    return json.dumps(
        value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False
    )


def digest(value: Any) -> str:
    return hashlib.sha256(stable(value).encode()).hexdigest()


def byte_hash(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def tokens(value: Any, prefix: str = "") -> list[str]:
    """Hashed, typed leaves retain ordering, duplicates and effective string whitespace."""
    if isinstance(value, dict):
        return [
            token for k, v in sorted(value.items()) for token in tokens(v, f"{prefix}/{k}")
        ] or [digest([prefix, {}])]
    if isinstance(value, list):
        return [token for i, v in enumerate(value) for token in tokens(v, f"{prefix}/{i}")] or [
            digest([prefix, []])
        ]
    return [digest([prefix, type(value).__name__, value])]


@dataclass
class Item:
    identifier: str
    path: str
    module: str
    dimension: str
    kind: str
    qualifier: str = ""
    weight: float = 1.0
    semantic_hash: str = ""
    features: list[str] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)
    status: str = "parsed"
    reason: str | None = None
    origin: str = "UNRESOLVED"
    source_path: str | None = None

    @property
    def group(self) -> tuple[str, str, str]:
        return self.module, self.kind, self.qualifier


@dataclass
class Profile:
    source_path: str
    sha256: str
    size: int
    modules: list[str]
    inventory: list[dict[str, Any]] = field(default_factory=list)
    items: list[Item] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> Profile:
        raw = dict(value)
        raw["items"] = [Item(**item) for item in raw["items"]]
        return cls(**raw)


@dataclass
class Dimension(DimensionResult):
    status: str = "complete"
    partial_score: float | None = None
    minimum_score: float | None = None
    maximum_score: float | None = None
    denominator: dict[str, Any] = field(default_factory=dict)
    parsing: dict[str, Any] = field(default_factory=dict)
    attribution: dict[str, Any] = field(default_factory=dict)


@dataclass
class Result(ComparisonResult):
    schema_version: int = 4
    mode: str = "owned"
    rule_version: str = RULE_VERSION
    artifact_comparison: dict[str, Any] = field(default_factory=dict)
    inventory: dict[str, Any] = field(default_factory=dict)
    deep_verification: dict[str, Any] = field(
        default_factory=lambda: {"status": "not_run", "reason": "profile_only_comparison"}
    )

    def to_dict(self) -> dict[str, Any]:
        raw = super().to_dict()
        for side in ("left", "right"):
            raw[side] = {
                k: raw[side][k] for k in ("source_path", "sha256", "size", "modules", "counts")
            }
        for dimension in raw["dimensions"].values():
            # v3's heuristic confidence number is deliberately absent in v4.
            dimension.pop("confidence", None)
        return raw
