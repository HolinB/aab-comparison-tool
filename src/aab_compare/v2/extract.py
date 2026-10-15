from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import replace
from pathlib import Path, PurePosixPath
from typing import Any

from ..archive import open_validated_aab
from ..config import AnalysisConfig
from .dex import extract as extract_dex
from .dex import refine_calls
from .formats import (
    binary_chunks,
    dex_header_count,
    elf,
    metadata,
    png_or_image,
    structured,
    zip_timestamp,
)
from .images import image_data
from .model import Item, Profile, byte_hash, digest, stable, tokens
from .proto import MODULE_MESSAGES, decode, plain
from .resources import Resources, attribute, clean_xml, unresolved


def category(path: str) -> str:
    parts = path.split("/")
    if path == "BundleConfig.pb" or parts[0] in {"BUNDLE-METADATA", "META-INF"}:
        return "build"
    if len(parts) > 1 and parts[1] in MODULE_MESSAGES:
        return "module_config"
    if len(parts) > 2:
        return {
            "manifest": "manifest",
            "dex": "dex",
            "res": "resource",
            "assets": "asset",
            "root": "java_resource",
            "lib": "native",
        }.get(parts[1], "unknown")
    return "unknown"


def manifest_items(tree: dict[str, Any], path: str, status: str) -> list[Item]:
    module = path.split("/", 1)[0]
    package = attribute(tree, "package")
    result: list[Item] = []

    def visit(node: dict[str, Any], ancestors: list[list[str]]) -> None:
        if "tag" not in node:
            return
        tag = node["tag"].rsplit("}", 1)[-1]
        name = attribute(node, "name")
        if (
            tag in {"activity", "activity-alias", "service", "provider", "receiver", "application"}
            and name
        ):
            name = (
                package + name
                if name.startswith(".")
                else f"{package}.{name}"
                if "." not in name
                else name
            )
        selector = [tag, name]
        # Each node keeps its complete intent-filter/parent identity. Sibling order is canonical.
        parent_context = digest(ancestors)
        attrs = dict(node.get("attributes", {}))
        identity = {"tag": node["tag"], "attributes": attrs, "parents": ancestors}
        item = Item(
            f"{path}#{len(result)}:{tag}",
            path,
            module,
            "manifest",
            tag,
            semantic_hash=digest(identity),
            features=tokens(identity),
            status=status,
        )
        item.data = {
            "selector": selector,
            "parents": ancestors,
            "parent_context": parent_context,
            "raw_attributes": node.get("raw_attributes", {}),
            "package": package,
            "tree_hash": digest(clean_xml(node, manifest=True)),
        }
        result.append(item)
        children = sorted(
            node.get("children", []), key=lambda child: stable(clean_xml(child, manifest=True))
        )
        # Bind descendants to complete intent-filter contents, preventing cross-filter matches.
        context = selector + (
            [digest(clean_xml(node, manifest=True))] if tag == "intent-filter" else []
        )
        for child in children:
            visit(child, ancestors + [context])

    visit(tree, [])
    return result


def analyze(path: Path, config: AnalysisConfig, include_dex: bool = True) -> Profile:
    import hashlib

    path = path.resolve()
    with path.open("rb") as stream:
        source_hash = hashlib.file_digest(stream, "sha256").hexdigest()
    profile = Profile(str(path), source_hash, path.stat().st_size, [])
    resources = Resources()
    with open_validated_aab(path, config.archive_limits) as archive:
        infos = sorted((x for x in archive.infolist() if not x.is_dir()), key=lambda x: x.filename)
        names = {x.filename for x in infos}
        profile.modules = sorted(
            {n.split("/")[0] for n in names if n.endswith("/manifest/AndroidManifest.xml")}
        )
        if "base" not in profile.modules:
            raise ValueError("AAB does not contain a base module manifest")
        profile.metadata["zip_comment_hash"] = byte_hash(archive.comment)
        profile.metadata["zip_order_hash"] = digest([x.filename for x in archive.infolist()])
        for module in profile.modules:
            table = f"{module}/resources.pb"
            if table in names:
                resources.add(module, archive.read(table))
        files: dict[str, tuple[Any, str, str, str | None]] = {}
        active_files: set[str] = set()

        def parse_file(name: str) -> tuple[Any, str, str, str | None]:
            if name in files:
                return files[name]
            data = archive.read(name)
            module = name.split("/", 1)[0]
            try:
                if png_or_image(data, name):
                    value, parser = image_data(data), "rgba-frames-ssim"
                elif name.endswith(".xml") and "/res/" in name:
                    tree, unknown = resources.xml(data, module)
                    value = clean_xml(tree)
                    stable(value)
                    partial = unknown or unresolved(value)
                    result = (
                        value,
                        "aapt-xml",
                        "partial" if partial else "parsed",
                        "unknown protobuf fields or unresolved references" if partial else None,
                    )
                    files[name] = result
                    return result
                else:
                    value, parser = structured(data, name)
                # Reject non-finite or otherwise non-canonical JSON numbers before an item
                # can escape the parser error path and disappear from the score denominator.
                stable(value)
                result = (value, parser, "parsed", None)
            except Exception as error:
                expected = png_or_image(data, name) or PurePosixPath(name).suffix.lower() in {
                    ".json",
                    ".xml",
                    ".properties",
                    ".svg",
                }
                result = (
                    {"raw_hash": byte_hash(data), "chunks": binary_chunks(data)},
                    "raw-chunks",
                    "failed" if expected else "unsupported",
                    str(error) if isinstance(error, ValueError) else type(error).__name__,
                )
            files[name] = result
            return result

        def reference_file(name: str) -> Any:
            if name not in names:
                return {"unresolved": True, "missing_file": name}
            if name in active_files:
                return {"unresolved": True, "cyclic_file": name}
            active_files.add(name)
            try:
                value, parser, status, _ = parse_file(name)
                return {
                    "hash": value["pixel_hash"] if parser == "rgba-frames-ssim" else digest(value),
                    "unresolved": status != "parsed",
                }
            finally:
                active_files.remove(name)

        # File-backed resources are represented by their decoded content, not paths or encoding.
        resources.file_value = reference_file
        referenced = defaultdict(list)
        for entry in resources.entries:
            if entry.value.HasField("item") and entry.value.item.HasField("file"):
                referenced[f"{entry.module}/{entry.value.item.file.path}"].append(entry)
        for info in infos:
            name = info.filename
            cat = category(name)
            module = name.split("/", 1)[0] if "/" in name and cat != "build" else "bundle"
            data = archive.read(name)
            inv: dict[str, Any] = {
                "path": name,
                "module": module,
                "category": cat,
                "size": info.file_size,
                "compressed_size": info.compress_size,
                "sha256": byte_hash(data),
                "compression": info.compress_type,
                "timestamp": zip_timestamp(info.date_time),
                "extra_hash": byte_hash(info.extra),
                "parser": "raw",
                "status": "unsupported",
                "reason": None,
                "origin": "UNRESOLVED",
                "scoring_destinations": [],
                "records": 0,
            }
            profile.inventory.append(inv)
            start = len(profile.items)
            try:
                if cat == "manifest":
                    tree, unknown = resources.xml(data, module)
                    partial = unknown or unresolved(clean_xml(tree))
                    inv.update(
                        parser="aapt-xml",
                        status="partial" if partial else "parsed",
                        reason="unknown protobuf fields or unresolved references"
                        if partial
                        else None,
                    )
                    profile.items.extend(manifest_items(tree, name, inv["status"]))
                    profile.metadata.setdefault("manifests", {})[module] = {
                        "package": attribute(tree, "package"),
                        "hash": digest(clean_xml(tree, manifest=True)),
                        "tree": tree,
                    }
                    inv["details"] = {"final_tree": clean_xml(tree, manifest=True)}
                elif cat == "dex":
                    inv["method_ids"] = dex_header_count(data)
                    if include_dex:
                        methods, problems = extract_dex(data, name, resources)
                        profile.items.extend(methods)
                        inv.update(
                            parser="androguard-cfg-v2",
                            status="partial" if problems else "parsed",
                            reason="; ".join(problems[:5]) if problems else None,
                        )
                        if problems:
                            profile.warnings.append(f"DEX 解析失败 {name}: {len(problems)} methods")
                    else:
                        inv.update(
                            parser="androguard-cfg-v2",
                            status="skipped",
                            reason="DEX analysis disabled",
                        )
                        profile.items.append(
                            Item(
                                name,
                                name,
                                module,
                                "business_code",
                                "method",
                                status="skipped",
                                reason=inv["reason"],
                                data={"denominator_known": False},
                            )
                        )
                        profile.warnings.append(f"DEX 解析失败 {name}: skipped")
                elif cat in {"resource", "asset", "java_resource"}:
                    value, parser, status, parse_reason = parse_file(name)
                    inv.update(parser=parser, status=status, reason=parse_reason)
                    image = parser == "rgba-frames-ssim" or png_or_image(data, name)
                    dimension = (
                        "images" if image else "resources" if cat == "resource" else "assets"
                    )
                    linked = referenced.get(name, [])
                    directory = name.split("/")[2] if cat == "resource" else ""
                    kind = (
                        linked[0].kind
                        if linked
                        else (
                            directory.split("-", 1)[0]
                            if directory
                            else "image"
                            if image
                            else parser
                        )
                    )
                    qualifiers = sorted({entry.qualifier for entry in linked})
                    qualifier = (
                        stable(qualifiers)
                        if qualifiers
                        else ("directory:" + directory.partition("-")[2] if directory else "")
                    )
                    semantic_hash = (
                        value["pixel_hash"] if parser == "rgba-frames-ssim" else digest(value)
                    )
                    item = Item(
                        name,
                        name,
                        module,
                        dimension,
                        kind,
                        qualifier,
                        semantic_hash=semantic_hash,
                        features=tokens(value) if not image else [],
                        status=status,
                        reason=parse_reason,
                    )
                    item.data = {
                        "sha256": inv["sha256"],
                        "size": len(data),
                        "parser": parser,
                        "category": cat,
                        "resource_names": sorted({entry.name for entry in linked}),
                        "resource_type": kind,
                        "configurations": qualifiers,
                    }
                    if image and parser == "rgba-frames-ssim":
                        item.data["image"] = value
                    if parser == "raw-chunks":
                        inv["details"] = value
                    if linked:
                        # Resource configurations are logical items even when AAPT deduplicates
                        # their backing file. Encoding and file deduplication cannot change mass.
                        for entry in sorted(linked, key=lambda x: (x.key, x.qualifier)):
                            profile.items.append(
                                replace(
                                    item,
                                    identifier=f"{name}#{entry.kind}/{entry.name}:{entry.qualifier}",
                                    kind=entry.kind,
                                    qualifier=entry.qualifier,
                                    data={
                                        **item.data,
                                        "resource_names": [entry.name],
                                        "resource_type": entry.kind,
                                        "configurations": [entry.qualifier],
                                    },
                                )
                            )
                    else:
                        profile.items.append(item)
                elif cat == "native":
                    inv["parser"] = "lief-elf"
                    inv["details"] = elf(data)
                    inv["status"] = "parsed"
                elif (
                    cat == "module_config"
                    or name == "BundleConfig.pb"
                    or name.endswith("/dependencies.pb")
                ):
                    if name.endswith("/resources.pb"):
                        inv.update(
                            parser="aapt-resources",
                            status="partial" if module in resources.problems else "parsed",
                            reason=resources.problems.get(module),
                        )
                    else:
                        typename = (
                            "android.bundle.BundleConfig"
                            if name == "BundleConfig.pb"
                            else "android.bundle.AppDependencies"
                            if name.endswith("/dependencies.pb")
                            else MODULE_MESSAGES[PurePosixPath(name).name]
                        )
                        decoded, unknown = decode(data, typename)
                        inv.update(
                            parser=typename,
                            status="partial" if unknown else "parsed",
                            reason="unknown protobuf fields" if unknown else None,
                        )
                        inv["details"] = plain(decoded)
                        if name.endswith("/dependencies.pb"):
                            profile.metadata["dependencies"] = sorted(
                                {
                                    f"{lib.maven_library.group_id}:{lib.maven_library.artifact_id}:{lib.maven_library.version}"
                                    for lib in decoded.library
                                    if lib.HasField("maven_library")
                                }
                            )
                elif cat == "build":
                    inv["details"] = metadata(data, name)
                    inv.update(parser=inv["details"]["kind"], status="parsed")
                    if inv["details"].get("semantic_status") == "unsupported":
                        inv.update(status="unsupported", reason=inv["details"].get("reason"))
                else:
                    inv["reason"] = "no registered parser; byte fingerprint retained"
            except Exception as error:
                inv.update(status="failed", reason=f"{type(error).__name__}: {error}"[:300])
                failed_dimension = (
                    "business_code" if cat == "dex" else "manifest" if cat == "manifest" else None
                )
                if failed_dimension:
                    profile.items.append(
                        Item(
                            name,
                            name,
                            module,
                            failed_dimension,
                            "method" if cat == "dex" else "manifest",
                            status="failed",
                            reason=inv["reason"],
                            data={"denominator_known": False},
                        )
                    )
                if cat == "dex":
                    profile.warnings.append(f"DEX 解析失败 {name}: {type(error).__name__}")
            inv["records"] = len(profile.items) - start
        by_path = {item["path"]: item for item in profile.inventory}
        for resource in sorted(resources.entries, key=lambda r: (r.key, r.qualifier)):
            missing_image = False
            if resource.value.HasField("item") and resource.value.item.HasField("file"):
                target = f"{resource.module}/{resource.value.item.file.path}"
                if target in names:
                    continue
                missing_image = png_or_image(b"", target)
            name = f"{resource.module}/resources.pb"
            identifier = f"{name}#{resource.kind}/{resource.name}:{resource.qualifier}"
            try:
                value = resources.canonical(resource.value, resource.module)
                item = Item(
                    identifier,
                    name,
                    resource.module,
                    "images" if missing_image else "resources",
                    resource.kind,
                    resource.qualifier,
                    semantic_hash=digest(value),
                    features=tokens(value),
                )
                item.data = {
                    "resource_names": [resource.name],
                    "resource_type": resource.kind,
                    "configurations": [resource.qualifier],
                    "category": "resource",
                    "parser": "aapt-resources",
                }
                if resource.module in resources.problems:
                    item.status, item.reason = "partial", resources.problems[resource.module]
                    item.data["denominator_known"] = False
                elif unresolved(value):
                    item.status, item.reason = "partial", "unresolved resource reference"
            except Exception as error:
                item = Item(
                    identifier,
                    name,
                    resource.module,
                    "resources",
                    resource.kind,
                    resource.qualifier,
                    status="failed",
                    reason=type(error).__name__,
                )
            profile.items.append(item)
            by_path[name]["records"] += 1
            if item.status != "parsed":
                by_path[name].update(status="partial", reason=item.reason)
        for module, problem in resources.problems.items():
            if not any(
                item.module == module and item.path.endswith("resources.pb")
                for item in profile.items
            ):
                profile.items.append(
                    Item(
                        f"{module}/resources.pb",
                        f"{module}/resources.pb",
                        module,
                        "resources",
                        "table",
                        status="failed",
                        reason=problem,
                        data={"denominator_known": False},
                    )
                )
        refine_calls(profile.items)
        profile.metadata["resource_tables"] = {
            "values": len(resources.entries),
            "problems": resources.problems,
        }
        profile.metadata["record_counts"] = dict(Counter(item.dimension for item in profile.items))
    profile.items.sort(key=lambda item: (item.module, item.identifier, item.semantic_hash))
    profile.warnings.sort()
    return profile
