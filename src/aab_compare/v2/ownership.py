from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict

from google.protobuf import text_format  # type: ignore[import-untyped]

from ..config import AnalysisConfig
from ..heuristic import (
    _GENERATED_CLASS,
    _PUBLIC_ASSET_PREFIXES,
    _PUBLIC_RESOURCE_PREFIXES,
    _TOOL_RESOURCE_PREFIXES,
)
from ..models import FileFingerprint
from ..ownership import OwnershipEntry, VerifiedProvenance, _asset_owner, _source_owner
from ..tools import _canonical_resource_qualifier
from .extract import manifest_items
from .model import Item, Profile
from .proto import message
from .resources import ANDROID, expanded, text_xml

OWNED = {"OWNED_SOURCE", "OWNED_GENERATED", "HEURISTIC_OWNED"}


def qualifier_name(value: str) -> str | None:
    config = message("aapt.pb.Configuration")
    for key, item in json.loads(value or "{}").items():
        setattr(config, key, item)
    text = text_format.MessageToString(config).splitlines()
    return _canonical_resource_qualifier(text or ["(default)"])


def source_manifest_index(
    verified: VerifiedProvenance,
) -> dict[str, list[tuple[Item, OwnershipEntry]]]:
    index: dict[str, list[tuple[Item, OwnershipEntry]]] = defaultdict(list)
    for owner in verified.source.entries:
        if owner.category != "manifest" or owner.source_path not in verified.manifest_contents:
            continue
        try:
            tree = text_xml(ET.fromstring(verified.manifest_contents[owner.source_path]))
            for item in manifest_items(tree, "base/manifest/AndroidManifest.xml", "parsed"):
                tag, name = item.data["selector"]
                index[f"{tag}:{name}"].append((item, owner))
        except ET.ParseError:
            continue
    return index


def assign(
    profile: Profile, config: AnalysisConfig, verified: VerifiedProvenance | None = None
) -> dict[str, int]:
    manifests = profile.metadata.get("manifests", {})
    packages = tuple(
        f"L{value['package'].replace('.', '/')}/"
        for value in manifests.values()
        if value["package"]
    )
    public = config.third_party_prefixes
    source_classes: dict[str, list[OwnershipEntry]] = defaultdict(list)
    manifest_sources = source_manifest_index(verified) if verified else {}
    if verified:
        for source_entry in verified.source.entries:
            if source_entry.category == "code":
                source_classes[source_entry.identifier].append(source_entry)
    for item in profile.items:
        item.origin, item.source_path = "UNRESOLVED", None
        owner = None
        if verified:
            if item.kind == "method" and "class" in item.data:
                original_classes = verified.r8_mapping.get(
                    item.data["class"], frozenset({item.data["class"]})
                )
                owners = [_source_owner(name, source_classes) for name in original_classes]
                identities = {(o.origin, o.source_path, o.module) for o in owners if o is not None}
                if owners and all(o is not None for o in owners) and len(identities) == 1:
                    owner = owners[0]
                elif original_classes and all(name.startswith(public) for name in original_classes):
                    item.origin = "PUBLIC_DEPENDENCY"
            elif item.dimension == "manifest":
                tag, name = item.data.get("selector", ["", ""])
                descriptor = "L" + name.replace(".", "/") + ";"
                originals = verified.r8_mapping.get(descriptor, frozenset({descriptor}))
                names = [n.removeprefix("L").removesuffix(";").replace("/", ".") for n in originals]
                source_candidates = [
                    candidate
                    for n in names or [name]
                    for candidate in manifest_sources.get(f"{tag}:{n}", [])
                ]
                attrs = item.data.get("raw_attributes", {})
                for candidate, source in source_candidates:
                    source_attrs = candidate.data["raw_attributes"]
                    # A declaration is attributable only if final effective attributes were supplied
                    # by this source. Placeholders and merged unknown attributes stay unresolved.
                    compared = {k: v for k, v in attrs.items() if k != expanded(ANDROID, "name")}
                    if all(
                        source_attrs.get(k) == v for k, v in compared.items()
                    ) and candidate.data["parents"] == item.data.get("parents"):
                        owner = source
                        break
                if descriptor.startswith(public):
                    item.origin = "PUBLIC_DEPENDENCY"
            elif item.data.get("category") == "resource":
                names = item.data.get("resource_names", [])
                qualifiers = item.data.get("configurations", ["{}"])
                matches: list[OwnershipEntry] = []
                for resource_name in names:
                    for qualifier in qualifiers or ["{}"]:
                        text_qualifier = qualifier_name(qualifier)
                        candidates = [
                            o
                            for (module, kind, q, n), o in verified.resource_provenance.items()
                            if kind == item.data.get("resource_type")
                            and q == text_qualifier
                            and n == resource_name
                            and (item.module == "base" or module.removeprefix(":") == item.module)
                        ]
                        if candidates:
                            matches.append(candidates[-1])
                identities = {(o.origin, o.source_path, o.module) for o in matches}
                if (
                    matches
                    and len(matches) == max(1, len(names)) * max(1, len(qualifiers))
                    and len(identities) == 1
                ):
                    owner = matches[0]
            elif item.data.get("category") == "asset":
                fingerprint = FileFingerprint(
                    item.path,
                    item.module,
                    "asset",
                    item.data.get("size", 0),
                    item.data.get("sha256", ""),
                )
                owner = _asset_owner(fingerprint, verified.source.entries, verified.source_sha256)
            if owner:
                item.origin = owner.origin.value
                item.source_path = owner.source_path
        elif item.kind == "method":
            cls = item.data.get("class", "")
            if _GENERATED_CLASS.search(cls):
                item.origin = "TOOL_GENERATED"
            elif cls.startswith(config.business_prefixes + packages) and cls:
                item.origin = "HEURISTIC_OWNED"
            elif cls.startswith(public) and cls:
                item.origin = "PUBLIC_DEPENDENCY"
            elif item.status in {"parsed", "partial"}:
                item.origin = "HEURISTIC_OWNED"
        elif item.dimension == "manifest":
            names = [
                item.data.get("selector", ["", ""])[1],
                *(parent[1] for parent in item.data.get("parents", [])),
            ]
            if any(
                ("L" + name.replace(".", "/") + ";").startswith(public) for name in names if name
            ):
                item.origin = "PUBLIC_DEPENDENCY"
            elif item.status in {"parsed", "partial"}:
                item.origin = "HEURISTIC_OWNED"
        elif item.data.get("category") == "resource":
            names = item.data.get("resource_names") or [item.path.rsplit("/", 1)[-1].split(".")[0]]
            if all(name.lower().startswith(_PUBLIC_RESOURCE_PREFIXES) for name in names):
                item.origin = "PUBLIC_DEPENDENCY"
            elif all(name.lower().startswith(_TOOL_RESOURCE_PREFIXES) for name in names):
                item.origin = "TOOL_GENERATED"
            else:
                item.origin = "HEURISTIC_OWNED"
        elif item.data.get("category") in {"asset", "java_resource"}:
            relative = item.path.split("/", 2)[-1].lower()
            if (
                relative.startswith(_PUBLIC_ASSET_PREFIXES)
                or (
                    "/root/META-INF/" in item.path
                    and relative.endswith((".version", ".kotlin_module"))
                )
                or relative.startswith(("license", "meta-inf/services/"))
            ):
                item.origin = "PUBLIC_DEPENDENCY"
            else:
                item.origin = "HEURISTIC_OWNED"
        if item.origin == "HEURISTIC_OWNED":
            item.source_path = f"aab://{item.path}"
    by_path: dict[str, list[Item]] = defaultdict(list)
    for item in profile.items:
        by_path[item.path].append(item)
    for entry in profile.inventory:
        items = by_path[entry["path"]]
        counts = Counter(item.origin for item in items)
        entry["origin"] = (
            next(iter(counts))
            if len(counts) == 1
            else "MIXED"
            if counts
            else "TOOL_GENERATED"
            if entry["category"] in {"build", "module_config"}
            else "UNRESOLVED"
        )
        entry["attribution_counts"] = dict(sorted(counts.items()))
        entry["scoring_destinations"] = sorted(
            {item.dimension for item in items if item.origin in OWNED}
        )
        entry["records"] = len(items)
    return dict(sorted(Counter(item.origin for item in profile.items).items()))
