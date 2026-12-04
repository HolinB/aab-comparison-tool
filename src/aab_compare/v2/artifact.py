from __future__ import annotations

from collections import Counter, defaultdict, deque
from typing import Any

from . import FILE_SHA256_RULE_VERSION
from .images import visual_similarity
from .model import Profile, digest


def compare_file_sha256(
    left: dict[str, dict[str, Any]], right: dict[str, dict[str, Any]], unchanged: list[str]
) -> dict[str, Any]:
    pairs: list[tuple[str, str | None, str | None]] = [
        ("unchanged", path, path) for path in unchanged
    ]
    remaining_left = set(left).difference(unchanged)
    remaining_right = set(right).difference(unchanged)
    by_hash: dict[str, deque[str]] = defaultdict(deque)
    for path in sorted(remaining_right):
        by_hash[right[path]["sha256"]].append(path)

    # Match whole payloads before attributing changes to paths, including filename swaps.
    for path in sorted(remaining_left):
        candidates = by_hash.get(left[path]["sha256"])
        if candidates:
            other = candidates.popleft()
            pairs.append(("moved", path, other))
            remaining_left.remove(path)
            remaining_right.remove(other)
    matched = len(pairs)
    modified = remaining_left & remaining_right
    pairs.extend(("modified", path, path) for path in sorted(modified))
    pairs.extend(("removed", path, None) for path in sorted(remaining_left - modified))
    pairs.extend(("added", None, path) for path in sorted(remaining_right - modified))

    total = len(left) + len(right)
    return {
        "rule_version": FILE_SHA256_RULE_VERSION,
        "left_files": len(left),
        "right_files": len(right),
        "matched_files": matched,
        "score": round(200 * matched / total, 6) if total else None,
        "entries": [
            {
                "status": status,
                "left": {"path": a, "sha256": left[a]["sha256"]} if a is not None else None,
                "right": {"path": b, "sha256": right[b]["sha256"]} if b is not None else None,
            }
            for status, a, b in pairs
        ],
    }


def native_difference(first: dict[str, Any], second: dict[str, Any]) -> dict[str, Any]:
    x, y = first.get("details", {}), second.get("details", {})
    fields = (
        "header",
        "load_content_hash",
        "executable_content_hash",
        "data_content_hash",
        "needed",
        "imports",
        "exports",
        "relocations_hash",
        "segments",
        "build_id_and_debug",
    )

    def prefix(a: dict[str, Any], b: dict[str, Any]) -> bool | None:
        if a["sha256"] == b["sha256"]:
            return True
        if a["size"] >= b["size"]:
            return False
        details = b.get("details", {})
        if a["size"] == details.get("structured_file_size"):
            return bool(a["sha256"] == details.get("structured_file_sha256"))
        return None

    return {
        "left": first["path"],
        "right": second["path"],
        "abi": first["path"].split("/")[2],
        "byte_equal": first["sha256"] == second["sha256"],
        "size_delta": second["size"] - first["size"],
        "status": "complete" if first["status"] == second["status"] == "parsed" else "incomplete",
        "equal": {key: x[key] == y[key] if key in x and key in y else None for key in fields},
        "trailing_bytes": {"left": x.get("trailing_bytes"), "right": y.get("trailing_bytes")},
        "trailing_sha256": {"left": x.get("trailing_sha256"), "right": y.get("trailing_sha256")},
        "left_file_is_prefix": prefix(first, second),
        "right_file_is_prefix": prefix(second, first),
        "pairing": "path" if first["path"] == second["path"] else "module_abi_load_content",
    }


def compare_artifacts(left: Profile, right: Profile) -> dict[str, Any]:
    a = {item["path"]: item for item in left.inventory}
    b = {item["path"]: item for item in right.inventory}
    unchanged: list[str] = []
    modified: list[str] = []
    repackaged: list[dict[str, Any]] = []
    native = []
    for path in sorted(a.keys() & b.keys()):
        first, second = a[path], b[path]
        byte_equal = first["sha256"] == second["sha256"]
        (unchanged if byte_equal else modified).append(path)
        packaging = [
            key
            for key in ("compression", "compressed_size", "timestamp", "extra_hash")
            if first[key] != second[key]
        ]
        if packaging:
            repackaged.append({"path": path, "changed_fields": packaging})
        if first["category"] == second["category"] == "native":
            native.append(native_difference(first, second))
    paired_a = {row["left"] for row in native}
    paired_b = {row["right"] for row in native}
    native_b: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    for path, entry in sorted(b.items()):
        if entry["category"] == "native" and path not in paired_b and entry["status"] == "parsed":
            native_b[
                entry["module"], path.split("/")[2], entry["details"]["load_content_hash"]
            ].append(path)
    for path, entry in sorted(a.items()):
        if entry["category"] == "native" and path not in paired_a and entry["status"] == "parsed":
            candidates = native_b[
                entry["module"], path.split("/")[2], entry["details"]["load_content_hash"]
            ]
            if candidates:
                other = candidates.pop(0)
                native.append(native_difference(entry, b[other]))
                paired_a.add(path)
                paired_b.add(other)
    native.sort(key=lambda row: (row["left"], row["right"]))
    native_unmatched = {
        "left": sorted(p for p, e in a.items() if e["category"] == "native" and p not in paired_a),
        "right": sorted(p for p, e in b.items() if e["category"] == "native" and p not in paired_b),
    }
    removed, added = set(a) - set(b), set(b) - set(a)
    by_hash: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    for path in sorted(added):
        item = b[path]
        by_hash[item["module"], item["category"], item["sha256"]].append(path)
    renamed = []
    for path in sorted(removed):
        item = a[path]
        candidates = by_hash[item["module"], item["category"], item["sha256"]]
        if candidates:
            candidate = candidates.pop(0)
            renamed.append({"left": path, "right": candidate, "bytes": item["size"]})
            added.remove(candidate)
    removed -= {item["left"] for item in renamed}
    # Public images still have full visual evidence; ownership only controls the six
    # main scores. A recoded SDK asset must not disappear into raw ZIP diagnostics.
    images_a = {
        item.path: item
        for item in left.items
        if item.dimension == "images"
        and a[item.path]["category"] in {"resource", "asset", "java_resource"}
    }
    images_b = {
        item.path: item
        for item in right.items
        if item.dimension == "images"
        and b[item.path]["category"] in {"resource", "asset", "java_resource"}
    }
    image_pairs = [(path, path) for path in sorted(images_a.keys() & images_b.keys())]
    image_pairs += [
        (entry["left"], entry["right"])
        for entry in renamed
        if entry["left"] in images_a and entry["right"] in images_b
    ]
    image_comparison = []
    for first_path, second_path in image_pairs:
        first_image = images_a[first_path].data.get("image")
        second_image = images_b[second_path].data.get("image")
        pixel_equal = None
        visual = None
        if first_image is not None and second_image is not None:
            pixel_equal = first_image["pixel_hash"] == second_image["pixel_hash"]
            visual = 100 * visual_similarity(first_image, second_image)
        image_comparison.append(
            {
                "left": first_path,
                "right": second_path,
                "byte_equal": a[first_path]["sha256"] == b[second_path]["sha256"],
                "pixel_equal": pixel_equal,
                "visual_similarity": visual,
                "status": "complete" if visual is not None else "incomplete",
            }
        )
    image_unmatched = {
        "left": sorted(images_a.keys() - {x for x, _ in image_pairs}),
        "right": sorted(images_b.keys() - {y for _, y in image_pairs}),
    }
    groups = {}
    for group in sorted({entry["category"] for entry in left.inventory + right.inventory}):
        group_left = [entry for entry in left.inventory if entry["category"] == group]
        group_right = [entry for entry in right.inventory if entry["category"] == group]
        left_bytes, right_bytes = (
            sum(x["size"] for x in group_left),
            sum(x["size"] for x in group_right),
        )
        # Full-byte identical objects only; a modified object's unchanged prefix is not
        # mislabeled as a byte identity percentage. Native load equality is separate.
        hashes_a = Counter((x["module"], x["sha256"], x["size"]) for x in group_left)
        hashes_b = Counter((x["module"], x["sha256"], x["size"]) for x in group_right)
        common = sum(size * count for (_, _, size), count in (hashes_a & hashes_b).items())
        groups[group] = {
            "left_entries": len(group_left),
            "right_entries": len(group_right),
            "left_uncompressed_bytes": left_bytes,
            "right_uncompressed_bytes": right_bytes,
            "identical_content_bytes": common,
            "identical_file_byte_ratio": 200 * common / (left_bytes + right_bytes)
            if left_bytes + right_bytes
            else None,
        }
    diagnostics = []
    for path in sorted(a.keys() | b.keys()):
        metadata_left, metadata_right = a.get(path), b.get(path)
        first, second = metadata_left or {}, metadata_right or {}
        entry = first or second
        assert entry is not None
        if entry["category"] in {"build", "module_config"}:
            x = first.get("details") if first else None
            y = second.get("details") if second else None
            diagnostics.append(
                {
                    "path": path,
                    "left_evidence": x,
                    "right_evidence": y,
                    "left_status": first["status"] if first else "absent",
                    "right_status": second["status"] if second else "absent",
                    "known_fields_equal": digest(x) == digest(y)
                    if x is not None and y is not None
                    else None,
                    "byte_equal": first["sha256"] == second["sha256"]
                    if first and second
                    else False,
                }
            )
    return {
        "archive_sha256_equal": left.sha256 == right.sha256,
        "file_sha256": compare_file_sha256(a, b, unchanged),
        "archive_size_delta": right.size - left.size,
        "zip_order_equal": left.metadata["zip_order_hash"] == right.metadata["zip_order_hash"],
        "zip_comment_equal": left.metadata["zip_comment_hash"]
        == right.metadata["zip_comment_hash"],
        "same_path_same_content": unchanged,
        "same_path_modified": modified,
        "renamed_same_content": renamed,
        "added": sorted(added),
        "removed": sorted(removed),
        "packaging_changes": repackaged,
        "categories": groups,
        "native": native,
        "native_unmatched": native_unmatched,
        "image_comparison": image_comparison,
        "image_unmatched": image_unmatched,
        "metadata": diagnostics,
        "modules": {"left": left.modules, "right": right.modules},
        "scope": "complete_archive_inventory",
        "byte_ratio_definition": (
            "size-weighted identity of complete uncompressed file contents within each category; "
            "not semantic similarity"
        ),
    }
