"""Symmetric byte-weighted overlap of all uncompressed AAB file payloads."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections import Counter
from collections.abc import Iterator
from dataclasses import asdict
from pathlib import Path
from typing import IO, Any

from ..archive import open_validated_aab
from ..config import ArchiveLimits
from .extract import category
from .model import byte_hash, digest

ARTIFACT_RULE_VERSION = "artifact-chunks-v1"
MIN_CHUNK = 2048
MAX_CHUNK = 32768
BOUNDARY_MASK = (1 << 13) - 1
_UINT64 = (1 << 64) - 1
_GEAR = tuple(
    int.from_bytes(hashlib.sha256(b"aab-compare-gear-v1" + bytes([i])).digest()[:8], "big")
    for i in range(256)
)
ChunkKey = tuple[str, str, str, str, int]


def chunks(stream: IO[bytes]) -> Iterator[tuple[str, int]]:
    """Content-defined boundaries resynchronize after insertions; no sampling.

    Each byte belongs to one chunk. File boundaries are retained while order within a
    module/category/ABI bucket is ignored by the overlap metric. This is a feature
    overlap, not an edit-distance estimate or a proof that complete files are equal.
    """
    pending = bytearray()
    rolling = 0
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        for value in block:
            pending.append(value)
            length = len(pending)
            if length < MIN_CHUNK:
                continue
            rolling = ((rolling << 1) + _GEAR[value]) & _UINT64
            if rolling & BOUNDARY_MASK == 0 or length == MAX_CHUNK:
                yield hashlib.sha256(pending).hexdigest(), length
                pending.clear()
                rolling = 0
    if pending:
        yield hashlib.sha256(pending).hexdigest(), len(pending)


def _file_hash(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _read_profile(path: Path, limits: ArchiveLimits) -> dict[str, Any]:
    counts: Counter[ChunkKey] = Counter()
    size, entries, empty = 0, 0, 0
    with open_validated_aab(path, limits) as archive:
        for info in sorted(archive.infolist(), key=lambda value: value.filename):
            if info.is_dir():
                continue
            name = info.filename
            kind = category(name)
            parts = name.split("/")
            module = parts[0] if len(parts) > 1 and kind != "build" else "bundle"
            abi = parts[2] if kind == "native" and len(parts) >= 4 else ""
            read_bytes = 0
            with archive.open(info) as stream:
                for sha256, length in chunks(stream):
                    counts[module, kind, abi, sha256, length] += 1
                    read_bytes += length
            if read_bytes != info.file_size:
                raise ValueError(f"artifact entry size changed: {name}")
            size += read_bytes
            entries += 1
            empty += read_bytes == 0
    return {
        "bytes": size,
        "entries": entries,
        "empty_entries": empty,
        "chunks": [[*key, count] for key, count in sorted(counts.items())],
    }


def _profile(
    path: Path,
    limits: ArchiveLimits,
    expected_sha256: str,
    cache_root: Path,
    use_cache: bool,
) -> tuple[dict[str, Any], str]:
    if _file_hash(path) != expected_sha256:
        raise ValueError("input changed before artifact comparison")
    identity = {
        "archive_sha256": expected_sha256,
        "rules": ARTIFACT_RULE_VERSION,
        "implementation": byte_hash(Path(__file__).read_bytes()),
        "classification": byte_hash(Path(__file__).with_name("extract.py").read_bytes()),
        "limits": asdict(limits),
    }
    target = cache_root / "artifact-v1" / f"{digest(identity)}.json"
    profile = None
    if use_cache and target.is_file():
        try:
            raw = json.loads(target.read_text())
            if raw["identity"] == identity and raw["profile_hash"] == digest(raw["profile"]):
                profile = raw["profile"]
                if sum(row[4] * row[5] for row in profile["chunks"]) != profile["bytes"]:
                    profile = None
        except (OSError, ValueError, KeyError, TypeError):
            profile = None
    hit = profile is not None
    if profile is None:
        profile = _read_profile(path, limits)
    if _file_hash(path) != expected_sha256:
        raise ValueError("input changed during artifact comparison")
    if use_cache and not hit:
        target.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(prefix=".artifact-", dir=target.parent)
        try:
            with os.fdopen(descriptor, "w") as stream:
                json.dump(
                    {"identity": identity, "profile": profile, "profile_hash": digest(profile)},
                    stream,
                    sort_keys=True,
                    separators=(",", ":"),
                )
            Path(temporary).replace(target)
        finally:
            Path(temporary).unlink(missing_ok=True)
    return profile, "hit" if hit else "miss" if use_cache else "disabled"


def _counts(profile: dict[str, Any]) -> Counter[ChunkKey]:
    return Counter(
        {
            (module, kind, abi, sha256, length): count
            for module, kind, abi, sha256, length, count in profile["chunks"]
        }
    )


def _score(common: int, first: int, second: int) -> float | None:
    if not first + second:
        return None
    if common == first == second:
        return 100.0
    return min(round(200 * common / (first + second), 6), 99.999999)


def compare_archives(
    left: Path,
    right: Path,
    limits: ArchiveLimits,
    expected_hashes: tuple[str, str],
    cache_root: Path,
    use_cache: bool = True,
    run: dict[str, Any] | None = None,
) -> dict[str, Any]:
    profiles = []
    for path, sha256, side in zip((left, right), expected_hashes, ("left", "right"), strict=True):
        profile, cache_status = _profile(path, limits, sha256, cache_root, use_cache)
        profiles.append(profile)
        if run is not None:
            run.setdefault("artifact_cache", {})[side] = cache_status
    a, b = profiles
    counts_a, counts_b = map(_counts, profiles)
    common = counts_a & counts_b
    matched = sum(key[4] * count for key, count in common.items())
    groups = {}
    for kind in sorted({key[1] for key in counts_a.keys() | counts_b.keys()}):
        first, second, shared = (
            sum(key[4] * count for key, count in values.items() if key[1] == kind)
            for values in (counts_a, counts_b, common)
        )
        groups[kind] = {
            "left_bytes": first,
            "right_bytes": second,
            "matched_bytes": shared,
            "score": _score(shared, first, second),
        }
    return {
        "rule_version": ARTIFACT_RULE_VERSION,
        "scope": "all_uncompressed_zip_file_payloads",
        "status": "complete" if a["bytes"] + b["bytes"] else "not_applicable",
        "score": _score(matched, a["bytes"], b["bytes"]),
        "left_bytes": a["bytes"],
        "right_bytes": b["bytes"],
        "matched_bytes": matched,
        "left_coverage": matched / a["bytes"] if a["bytes"] else None,
        "right_coverage": matched / b["bytes"] if b["bytes"] else None,
        "left_entries": a["entries"],
        "right_entries": b["entries"],
        "left_empty_entries": a["empty_entries"],
        "right_empty_entries": b["empty_entries"],
        "categories": groups,
        "chunking": {
            "algorithm": "deterministic_gear64_sha256",
            "min_bytes": MIN_CHUNK,
            "max_bytes": MAX_CHUNK,
            "boundary_mask": BOUNDARY_MASK,
            "matching": "multiset_intersection_within_module_category_abi",
        },
        "definition": "200 * matched_chunk_bytes / (left_payload_bytes + right_payload_bytes)",
        "includes": [
            "owned",
            "public_dependencies",
            "native",
            "unknown",
            "build_metadata",
            "signatures",
        ],
        "excludes": ["zip_headers", "zip_compression", "zip_order", "zip_comments", "path_names"],
        "limits": [
            "chunk_overlap_not_semantic_similarity_or_edit_distance",
            "changed_bytes_can_invalidate_a_whole_chunk",
            "chunk_order_ignored_within_each_module_category_abi",
            "empty_files_have_zero_byte_weight",
        ],
    }
