from __future__ import annotations

import xml.etree.ElementTree as ET
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .model import digest, stable
from .proto import decode, plain, qualifier

ANDROID = "http://schemas.android.com/apk/res/android"


def expanded(namespace: str, name: str) -> str:
    return f"{{{namespace}}}{name}" if namespace else name


@dataclass
class Resource:
    module: str
    package: str
    kind: str
    name: str
    qualifier: str
    resource_id: int
    value: Any

    @property
    def key(self) -> str:
        return f"{self.module}:{self.kind}/{self.name}"


class Resources:
    def __init__(self) -> None:
        self.entries: list[Resource] = []
        self.by_id: dict[tuple[str, int], list[Resource]] = defaultdict(list)
        self.by_name: dict[str, list[Resource]] = defaultdict(list)
        self.problems: dict[str, str] = {}
        self._references: dict[tuple[str, int], Any] = {}
        self.file_value: Callable[[str], Any] | None = None

    def add(self, module: str, data: bytes) -> None:
        try:
            table, unknown = decode(data, "aapt.pb.ResourceTable")
            if unknown:
                self.problems[module] = "resource table contains unknown protobuf fields"
            for package in table.package:
                for kind in package.type:
                    for entry in kind.entry:
                        rid = (
                            (package.package_id.id << 24)
                            | (kind.type_id.id << 16)
                            | entry.entry_id.id
                        )
                        for config in entry.config_value:
                            record = Resource(
                                module,
                                package.package_name,
                                kind.name,
                                entry.name,
                                qualifier(config.config),
                                rid,
                                config.value,
                            )
                            self.entries.append(record)
                            self.by_id[module, rid].append(record)
                            self.by_name[record.key].append(record)
        except Exception as error:
            self.problems[module] = f"resource table parse failed: {type(error).__name__}"

    def reference(self, reference: Any, module: str, seen: frozenset[str]) -> Any:
        rid = reference.id
        candidates = self.by_id.get((module, rid)) or self.by_id.get(("base", rid)) or []
        if not candidates and reference.name:
            short = reference.name.split(":", 1)[-1]
            candidates = (
                self.by_name.get(f"{module}:{short}") or self.by_name.get(f"base:{short}") or []
            )
        if not candidates:
            # External Android IDs and unresolved app IDs remain distinct, never a wildcard.
            return {
                "reference": reference.name or f"0x{rid:08x}",
                "unresolved": bool(rid or reference.name)
                and rid >> 24 != 1
                and not reference.name.startswith("android:"),
                "type": reference.type,
                "private": reference.private,
            }
        key = candidates[0].key
        if candidates[0].kind == "id" or key in seen or len(seen) >= 24:
            return {"reference": key, "type": reference.type, "private": reference.private}
        cache_key = (module, rid)
        if not seen and cache_key in self._references:
            return self._references[cache_key]
        target = [
            [item.qualifier, self.canonical(item.value, item.module, seen | {key})]
            for item in candidates
        ]
        result = {
            "reference_content": digest(sorted(target, key=stable)),
            "kind": candidates[0].kind,
            "module": candidates[0].module,
            "type": reference.type,
            "private": reference.private,
        }
        if not seen:
            self._references[cache_key] = result
        return result

    def id_token(self, resource_id: int, module: str) -> str | None:
        candidates = self.by_id.get((module, resource_id)) or self.by_id.get(("base", resource_id))
        if not candidates:
            return None
        # Name identity is stable under AAPT renumbering; distinct IDs never merge by value.
        return candidates[0].key

    def canonical(self, value: Any, module: str, seen: frozenset[str] = frozenset()) -> Any:
        if not hasattr(value, "DESCRIPTOR"):
            return plain(value)
        name = value.DESCRIPTOR.full_name
        if name == "aapt.pb.Reference":
            return self.reference(value, module, seen)
        if name == "aapt.pb.FileReference":
            path = f"{module}/{value.path}"
            if self.file_value is not None:
                return {"file_content": self.file_value(path)}
            # Recursion through XML file references is bounded and keeps identity.
            return {"file": path, "type": value.type}
        result: dict[str, Any] = {}
        for field, item in value.ListFields():
            if field.name in {
                "source",
                "source_pool",
                "comment",
                "parent_source",
                "tool_fingerprint",
            }:
                continue
            if field.is_repeated:
                values = [self.canonical(v, module, seen) for v in item]
                if name in {
                    "aapt.pb.Style",
                    "aapt.pb.Plural",
                    "aapt.pb.Attribute",
                    "aapt.pb.Styleable",
                    "aapt.pb.StyledString",
                }:
                    values.sort(key=stable)
                result[field.name] = values
            elif field.message_type is not None:
                result[field.name] = self.canonical(item, module, seen)
            else:
                result[field.name] = plain(item)
        return result

    def xml(self, data: bytes, module: str) -> tuple[dict[str, Any], bool]:
        if data.lstrip().startswith(b"<"):
            return text_xml(ET.fromstring(data)), False
        node, unknown = decode(data, "aapt.pb.XmlNode")
        if node.WhichOneof("node") != "element":
            raise ValueError("XML has no root element")

        def element(raw: Any) -> dict[str, Any]:
            if raw.WhichOneof("node") == "text":
                return {"text": raw.text}
            source = raw.element
            attributes = {}
            raw_attributes = {}
            for attr in source.attribute:
                key = expanded(attr.namespace_uri, attr.name)
                attributes[key] = (
                    self.canonical(attr.compiled_item, module)
                    if attr.HasField("compiled_item")
                    else attr.value
                )
                raw_attributes[key] = attr.value
            return {
                "tag": expanded(source.namespace_uri, source.name),
                "attributes": dict(sorted(attributes.items())),
                "raw_attributes": raw_attributes,
                "children": [
                    element(child)
                    for child in source.child
                    if child.WhichOneof("node") != "text" or child.text.strip()
                ],
            }

        return element(node), unknown


def text_xml(element: ET.Element) -> dict[str, Any]:
    children = []
    preserve = element.get("{http://www.w3.org/XML/1998/namespace}space") == "preserve"
    mixed = bool(element.text and element.text.strip()) or any(
        child.tail and child.tail.strip() for child in element
    )
    if element.text and (element.text.strip() or not len(element) or preserve or mixed):
        children.append({"text": element.text})
    for child in element:
        children.append(text_xml(child))
        if child.tail and (child.tail.strip() or preserve or mixed):
            children.append({"text": child.tail})
    return {
        "tag": element.tag,
        "attributes": dict(sorted(element.attrib.items())),
        "raw_attributes": dict(element.attrib),
        "children": children,
    }


def unresolved(value: Any) -> bool:
    if isinstance(value, dict):
        return value.get("unresolved") is True or any(unresolved(v) for v in value.values())
    if isinstance(value, list):
        return any(unresolved(v) for v in value)
    return False


def clean_xml(value: Any, *, manifest: bool = False) -> Any:
    if isinstance(value, list):
        return [clean_xml(item, manifest=manifest) for item in value]
    if not isinstance(value, dict):
        return value
    result = {
        key: clean_xml(item, manifest=manifest)
        for key, item in value.items()
        if key != "raw_attributes"
    }
    # Manifest sibling declaration order is not significant; multiplicity is preserved.
    if manifest and "children" in result:
        result["children"].sort(key=stable)
    return result


def attribute(node: dict[str, Any], name: str) -> str:
    raw = node.get("raw_attributes", node.get("attributes", {}))
    return str(raw.get(expanded(ANDROID, name), raw.get(name, "")))
