from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import tempfile
import time
from collections import Counter
from collections.abc import Mapping
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any

from ..config import AnalysisConfig
from ..models import BundleProfile, DimensionResult
from ..ownership import VerifiedProvenance
from ..report import render_report
from ..tools import ToolManager
from . import DIMENSIONS, PROFILE_VERSION, RULE_VERSION
from .artifact import compare_artifacts
from .artifact_similarity import compare_archives
from .extract import analyze
from .matching import compare
from .model import Item, Profile, digest
from .ownership import assign
from .proto import schema_identity
from .scoring import ScoredResult, overall_similarity


def input_hash(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def cached_profile(
    path: Path,
    config: AnalysisConfig,
    cache_root: Path,
    use_cache: bool,
    include_dex: bool,
    progress: bool,
    run: dict[str, Any],
    side: str,
) -> Profile:
    source_hash = input_hash(path)
    versions = {
        name: importlib.metadata.version(name)
        for name in (
            "androguard",
            "Pillow",
            "numpy",
            "scipy",
            "protobuf",
            "lief",
            "cryptography",
            "ImageHash",
            "datasketch",
        )
    }
    parser_sources = {
        name: input_hash(Path(__file__).with_name(name))
        for name in (
            "model.py",
            "extract.py",
            "proto.py",
            "resources.py",
            "dex.py",
            "images.py",
            "formats.py",
        )
    }
    parser_config = asdict(config)
    # Fusion weights operate on dimension results and do not affect raw extraction.
    parser_config.pop("content_weights")
    identity = {
        "input": source_hash,
        "profile": PROFILE_VERSION,
        "rules": RULE_VERSION,
        "protobuf": schema_identity(),
        "libraries": versions,
        "parsers": parser_sources,
        "config": parser_config,
        "include_dex": include_dex,
    }
    key = digest(identity)
    target = cache_root / "v2" / f"{key}.json"
    started = time.monotonic()
    profile = None
    if use_cache and target.is_file():
        try:
            raw = json.loads(target.read_text())
            if digest(raw["identity"]) == digest(identity):
                profile = Profile.from_dict(raw["profile"])
                if profile.sha256 != source_hash:
                    profile = None
        except (OSError, ValueError, KeyError, TypeError):
            profile = None
    hit = profile is not None
    if profile is None:
        if progress:
            print(f"v2 完整静态解析：{path.name}", flush=True)
        profile = analyze(path, config, include_dex)
        if input_hash(path) != source_hash or profile.sha256 != source_hash:
            raise ValueError("input changed during v2 analysis")
        if use_cache:
            target.parent.mkdir(parents=True, exist_ok=True)
            descriptor, temporary = tempfile.mkstemp(prefix=".profile-", dir=target.parent)
            try:
                with os.fdopen(descriptor, "w") as stream:
                    json.dump(
                        {"identity": identity, "profile": profile.to_dict()},
                        stream,
                        ensure_ascii=True,
                        sort_keys=True,
                        separators=(",", ":"),
                    )
                Path(temporary).replace(target)
            finally:
                Path(temporary).unlink(missing_ok=True)
    else:
        profile.source_path = str(path.resolve())
        if progress:
            print(f"v2 缓存画像：{path.name}", flush=True)
    run.setdefault("cache", {})[side] = "hit" if hit else "miss" if use_cache else "disabled"
    run.setdefault("timings", {})[f"{side}_analysis_seconds"] = round(time.monotonic() - started, 6)
    run["parser_versions"] = versions
    return profile


def summary(profile: Profile, source_path: Path) -> BundleProfile:
    counts = Counter(entry["category"] for entry in profile.inventory)
    counts["entries"] = len(profile.inventory)
    counts["methods"] = sum(item.kind == "method" for item in profile.items)
    return BundleProfile(
        str(source_path), profile.sha256, profile.size, profile.modules, dict(counts)
    )


def compare_profiles(
    left: Profile,
    right: Profile,
    config: AnalysisConfig,
    verified: Mapping[str, VerifiedProvenance] | None = None,
    *,
    matched_sets: dict[str, list[tuple[float, Item, Item]]] | None = None,
    projected: list[Profile] | None = None,
) -> ScoredResult:
    verified = verified or {}
    if verified and set(verified) != {"left", "right"}:
        raise ValueError("strict v2 comparison requires verified inputs on both sides")
    # Attribution is a projection: preserve reusable raw profiles and earlier result objects.
    left, right = (
        replace(
            profile,
            items=[replace(item) for item in profile.items],
            inventory=[dict(entry) for entry in profile.inventory],
        )
        for profile in (left, right)
    )
    strategy = "strict_provenance" if verified else "heuristic_aab"
    origins = {
        "left": assign(left, config, verified.get("left")),
        "right": assign(right, config, verified.get("right")),
    }
    if projected is not None:
        projected.extend([left, right])
    dimensions: dict[str, DimensionResult] = {
        key: compare(
            key,
            left.items,
            right.items,
            config,
            strategy,
            matched_pairs=matched_sets.setdefault(key, [])
            if matched_sets is not None and key in {"business_code", "long_methods"}
            else None,
        )
        for key in DIMENSIONS
    }
    result = ScoredResult(
        summary(left, Path(left.source_path)),
        summary(right, Path(right.source_path)),
        dimensions,
        None,
    )
    result.ownership = {"strategy": strategy, **origins}
    result.config_snapshot = asdict(config)
    result.overall_similarity = overall_similarity(dimensions, config.content_weights)
    result.inventory = {"left": left.inventory, "right": right.inventory}
    result.artifact_comparison = compare_artifacts(left, right)
    result.warnings = sorted(set(left.warnings + right.warnings))
    result.diagnostics = {
        "dependencies": {
            "left": left.metadata.get("dependencies", []),
            "right": right.metadata.get("dependencies", []),
        },
        "resource_tables": {
            "left": left.metadata.get("resource_tables", {}),
            "right": right.metadata.get("resource_tables", {}),
        },
        "attribution": origins,
    }
    return result


def execute(
    left: Path,
    right: Path,
    output: Path,
    config: AnalysisConfig,
    *,
    source_paths: tuple[Path, Path],
    cache_root: Path,
    include_dex: bool,
    use_cache: bool,
    overwrite: bool,
    manager: ToolManager,
    ensure_tools: bool,
    progress: bool,
    verified: Mapping[str, VerifiedProvenance] | None,
    selection: Mapping[str, object] | None,
    run: dict[str, Any],
    mapping_paths: tuple[Path | None, Path | None] = (None, None),
) -> Path:
    profiles = [
        cached_profile(path, config, cache_root, use_cache, include_dex, progress, run, side)
        for path, side in ((left, "left"), (right, "right"))
    ]
    if verified:
        for profile, side in zip(profiles, ("left", "right"), strict=True):
            if profile.sha256 != verified[side].artifact_sha256:
                raise ValueError("v2 profile does not match verified provenance")
    if progress:
        print("v2 双向候选与最大权重匹配", flush=True)
    matched_sets: dict[str, list[tuple[float, Item, Item]]] = {}
    projected: list[Profile] = []
    result = compare_profiles(
        profiles[0], profiles[1], config, verified, matched_sets=matched_sets, projected=projected
    )
    result.left.source_path, result.right.source_path = map(str, source_paths)
    if progress:
        print("v2 全包产物内容分块比较", flush=True)
    result.artifact_comparison["similarity"] = compare_archives(
        left,
        right,
        config.archive_limits,
        (profiles[0].sha256, profiles[1].sha256),
        cache_root,
        use_cache,
        run,
    )
    result.diagnostics["selection"] = dict(
        selection
        or {
            "requested_mode": "owned" if verified else "heuristic",
            "registry_status": "not_provided",
            "message": "v2 direct invocation",
        }
    )
    run["rule_version"] = RULE_VERSION
    if not config.deep_verification or not ensure_tools or not include_dex:
        result.deep_verification = {
            "status": "disabled" if not config.deep_verification else "unavailable",
            "reason": "explicitly_disabled"
            if not config.deep_verification
            else "tools_skipped"
            if not ensure_tools
            else "dex_skipped",
        }
        return render_report(
            result, output, overwrite=overwrite, bundle_paths=(left, right), run_metadata=run
        )
    with tempfile.TemporaryDirectory(prefix="aab-compare-v2-jadx-") as directory:
        from .deep import verify

        evidence = verify(
            projected,
            matched_sets,
            result,
            config,
            manager,
            cache_root,
            Path(directory),
            use_cache,
            run,
            progress,
            verified,
            mapping_paths,
        )
        for path, profile in zip((left, right), profiles, strict=True):
            if input_hash(path) != profile.sha256:
                raise ValueError("input changed during deep verification")
        return render_report(
            result,
            output,
            overwrite=overwrite,
            deep_evidence=evidence,
            bundle_paths=(left, right),
            run_metadata=run,
        )
