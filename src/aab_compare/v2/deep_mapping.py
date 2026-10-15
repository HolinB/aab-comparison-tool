"""R8 identities are evidence, never an assertion of source/behavior equivalence."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..archive import open_validated_aab
from ..config import AnalysisConfig
from ..ownership import VerifiedProvenance
from .model import Item, byte_hash

_CLASS = re.compile(r"^([^\s].*?) -> (\S+):$")
_METHOD = re.compile(r"^\s+(?:(\d+):(\d+):)?(\S+) (.+?)\((.*?)\)(?::\d+(?::\d+)?)? -> (\S+)$")
_FIELD = re.compile(r"^\s+\S+ \S+ -> \S+$")
_PRIMITIVES = dict(
    zip(
        ("void", "boolean", "byte", "short", "char", "int", "long", "float", "double"),
        "VZBSCIJFD",
        strict=True,
    )
)


def type_descriptor(value: str, classes: dict[str, str] | None = None) -> str:
    value = value.strip()
    depth = 0
    while value.endswith("[]"):
        value, depth = value[:-2], depth + 1
    value = (classes or {}).get(value, value)
    return "[" * depth + _PRIMITIVES.get(value, "L" + value.replace(".", "/") + ";")


def method_key(item: Item) -> str:
    return item.module + ":" + item.identifier.replace(" ", "")


@dataclass
class MappingIndex:
    metadata: dict[str, Any]
    originals: dict[str, str] = field(default_factory=dict)
    ambiguous: set[str] = field(default_factory=set)


def parse_mapping(data: bytes, methods: list[Item], metadata: dict[str, Any]) -> MappingIndex:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return MappingIndex({**metadata, "status": "invalid", "reason": "invalid_utf8"})
    forward: dict[str, str] = {}
    reverse: dict[str, set[str]] = defaultdict(set)
    for line in text.splitlines():
        match = _CLASS.fullmatch(line)
        if match:
            original, obfuscated = match.groups()
            forward[original] = obfuscated
            reverse[obfuscated].add(original)
    expected: dict[str, list[str]] = defaultdict(list)
    for item in methods:
        expected[item.identifier.replace(" ", "")].append(method_key(item))
    candidates: dict[str, set[str]] = defaultdict(set)
    ambiguous: set[str] = set()
    owner = output = ""
    counts: Counter[str] = Counter()
    # R8 uses repeated output line ranges for inlined frames. Do not promote
    # these to a unique one-to-one original method, even when one prototype fits.
    frame_keys: set[str] = set()
    frame_count = 0
    previous_range: tuple[str, str, str, str] | None = None

    def flush_frames() -> None:
        if frame_count > 1:
            ambiguous.update(frame_keys)

    for line in text.splitlines():
        if not line.strip():
            continue
        if line.lstrip().startswith("#"):
            counts["comments_and_metadata"] += 1
            continue
        cls = _CLASS.fullmatch(line)
        if cls:
            flush_frames()
            frame_keys, frame_count, previous_range = set(), 0, None
            owner, output = cls.groups()
            counts["classes"] += 1
            continue
        match = _METHOD.fullmatch(line)
        if match and owner:
            start, end, result, name, args, renamed = match.groups()
            counts["method_records"] += 1
            descriptor = (
                "("
                + "".join(type_descriptor(a, forward) for a in args.split(",") if a)
                + ")"
                + type_descriptor(result, forward)
            )
            raw = type_descriptor(output) + "->" + renamed + descriptor
            current_range = (output, renamed, start, end) if start is not None else None
            if current_range is None or current_range != previous_range:
                flush_frames()
                frame_keys, frame_count = set(), 0
            previous_range = current_range
            frame_count += 1
            frame_keys.update(expected.get(raw, []))
            original_owner, _, original_name = name.rpartition(".")
            original = type_descriptor(original_owner or owner) + "->" + (original_name or name)
            original += (
                "("
                + "".join(type_descriptor(a) for a in args.split(",") if a)
                + ")"
                + type_descriptor(result)
            )
            for key in expected.get(raw, []):
                candidates[key].add(original)
                if len(reverse[output]) != 1:
                    ambiguous.add(key)
        elif _FIELD.fullmatch(line):
            counts["field_records"] += 1
        else:
            counts["unparsed_records"] += 1
    flush_frames()
    ambiguous.update(key for key, values in candidates.items() if len(values) != 1)
    originals = {
        key: next(iter(values)) for key, values in candidates.items() if key not in ambiguous
    }
    status = (
        "parsed"
        if forward and not counts["unparsed_records"]
        else "partial"
        if forward
        else "invalid"
    )
    return MappingIndex(
        {
            **metadata,
            "status": status,
            "records": dict(sorted(counts.items())),
            "unique_method_identities": len(originals),
            "ambiguous_methods": len(ambiguous),
            "dex_methods": len(methods),
            "unmapped_methods": len(methods) - len(candidates),
            "coverage": len(originals) / len(methods) if methods else None,
            "basis": "exact_runtime_prototype_and_unique_original; inline_frames_excluded",
            "binding": "snapshot_verified"
            if metadata["source"] == "verified_provenance"
            else "embedded_in_artifact"
            if metadata["source"] == "embedded"
            else "user_declared",
        },
        originals,
        ambiguous,
    )


def load_mapping(
    bundle: Path,
    methods: list[Item],
    config: AnalysisConfig,
    explicit: Path | None = None,
    verified: VerifiedProvenance | None = None,
) -> tuple[MappingIndex, bytes | None]:
    data = None
    metadata: dict[str, Any] = {"source": "absent", "sha256": None, "status": "unavailable"}
    if verified and verified.r8_mapping_text is not None:
        data = verified.r8_mapping_text
        if explicit is not None and explicit.read_bytes() != data:
            raise ValueError("external mapping differs from verified provenance snapshot")
        metadata.update(source="verified_provenance", location=verified.mapping_source)
    elif explicit is not None:
        data = explicit.read_bytes()
        metadata.update(source="external", location=str(explicit.resolve()))
    else:
        with open_validated_aab(bundle, config.archive_limits) as archive:
            names = sorted(
                name
                for name in archive.namelist()
                if name.startswith("BUNDLE-METADATA/")
                and name.endswith(("proguard.map", "mapping.txt"))
            )
            if len(names) > 1:
                metadata.update(status="ambiguous", candidates=names)
            elif names:
                data = archive.read(names[0])
                metadata.update(source="embedded", location=names[0])
    if data is None:
        return MappingIndex(metadata), None
    metadata["sha256"] = byte_hash(data)
    return parse_mapping(data, methods, metadata), data
