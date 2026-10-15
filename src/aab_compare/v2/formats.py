from __future__ import annotations

import json
import re
import struct
import xml.etree.ElementTree as ET
from pathlib import PurePosixPath
from typing import Any

from .model import byte_hash, digest
from .resources import clean_xml, text_xml


def structured(data: bytes, path: str) -> tuple[Any, str]:
    suffix = PurePosixPath(path).suffix.lower()
    if suffix == ".json":

        def pairs(values: list[tuple[str, Any]]) -> dict[str, Any]:
            result = dict(values)
            if len(result) != len(values):
                raise ValueError("duplicate JSON keys")
            return result

        return json.loads(data.decode("utf-8-sig"), object_pairs_hook=pairs), "json"
    if suffix in {".xml", ".svg"}:
        return clean_xml(text_xml(ET.fromstring(data))), "xml"
    if suffix == ".properties":
        return properties(data.decode("iso-8859-1")), "properties"
    if suffix in {".txt", ".md", ".csv", ".html", ".js", ".css", ".version", ".yaml", ".yml"}:
        return data.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n"), "text"
    raise ValueError("no semantic parser for binary content")


def properties(text: str) -> dict[str, str]:
    lines, pending = [], ""
    for line in text.splitlines():
        current = pending + (line.lstrip() if pending else line)
        slash_count = len(current) - len(current.rstrip("\\"))
        if slash_count % 2:
            pending = current[:-1]
        else:
            lines.append(current)
            pending = ""
    if pending:
        lines.append(pending)

    def unescape(value: str) -> str:
        def replace(match: re.Match[str]) -> str:
            escaped = match.group(1)
            if escaped.startswith("u"):
                return chr(int(escaped[1:], 16))
            return {"t": "\t", "r": "\r", "n": "\n", "f": "\f"}.get(escaped, escaped)

        return re.sub(r"\\(u[0-9a-fA-F]{4}|.)", replace, value)

    result = {}
    for line in lines:
        line = line.lstrip(" \t\f")
        if not line or line.startswith(("#", "!")):
            continue
        match = re.search(r"(?<!\\)(?:\\\\)*[=: \t\f]", line)
        if match:
            at = match.end() - 1
            key = line[:at]
            value = line[at:]
            value = re.sub(r"^[ \t\f]*[=:]?[ \t\f]*", "", value, count=1)
        else:
            key, value = line, ""
        result[unescape(key)] = unescape(value)
    return result


def binary_chunks(data: bytes) -> list[str]:
    return [byte_hash(data[offset : offset + 4096]) for offset in range(0, len(data), 4096)]


def elf(data: bytes) -> dict[str, Any]:
    import lief

    lief.logging.disable()
    binary = lief.ELF.parse(list(data))
    if binary is None:
        raise ValueError("not an ELF binary")
    segments, load_hashes = [], []
    extent = max(
        binary.header.header_size,
        binary.header.program_header_offset
        + binary.header.numberof_segments * binary.header.program_header_size,
        binary.header.section_header_offset
        + binary.header.numberof_sections * binary.header.section_header_size,
    )
    for segment in binary.segments:
        entry = {
            "type": str(segment.type),
            "flags": int(segment.flags),
            "virtual_address": segment.virtual_address,
            "file_offset": segment.file_offset,
            "physical_size": segment.physical_size,
            "virtual_size": segment.virtual_size,
            "alignment": segment.alignment,
            "content_sha256": byte_hash(bytes(segment.content)),
        }
        segments.append(entry)
        extent = max(extent, segment.file_offset + segment.physical_size)
        if str(segment.type).endswith("LOAD"):
            load_hashes.append(entry)
    sections: list[dict[str, Any]] = []
    for section in binary.sections:
        if not str(section.type).endswith("NOBITS"):
            extent = max(extent, section.offset + section.size)
        sections.append(
            {
                "name": section.name,
                "flags": int(section.flags),
                "size": section.size,
                "sha256": byte_hash(bytes(section.content)),
            }
        )
    relocations = sorted(
        [
            str(reloc.type),
            reloc.address,
            reloc.addend,
            reloc.symbol.name if reloc.has_symbol else None,
        ]
        for reloc in binary.relocations
    )
    return {
        "header": {
            "class": str(binary.header.identity_class),
            "endianness": str(binary.header.identity_data),
            "os_abi": str(binary.header.identity_os_abi),
            "type": str(binary.header.file_type),
            "machine": str(binary.header.machine_type),
            "entrypoint": binary.entrypoint,
            "processor_flags": binary.header.processor_flag,
        },
        "architecture": str(binary.header.machine_type),
        "entrypoint": binary.entrypoint,
        "segments": segments,
        "load_content_hash": digest(load_hashes),
        "executable_content_hash": digest([s for s in sections if s["flags"] & 4]),
        "data_content_hash": digest([s for s in sections if s["flags"] & 2 and not s["flags"] & 4]),
        "sections": sections,
        "imports": sorted(symbol.name for symbol in binary.imported_symbols),
        "exports": sorted(symbol.name for symbol in binary.exported_symbols),
        "needed": sorted(binary.libraries),
        "relocations_hash": digest(relocations),
        "relocation_count": len(relocations),
        "trailing_bytes": max(0, len(data) - extent),
        "trailing_sha256": byte_hash(data[extent:]),
        "structured_file_size": min(extent, len(data)),
        "structured_file_sha256": byte_hash(data[:extent]),
        "build_id_and_debug": [
            s
            for s in sections
            if s["name"].startswith((".debug", ".note.gnu.build-id", ".gnu_debug"))
        ],
    }


def metadata(data: bytes, path: str) -> dict[str, Any]:
    if path.upper().endswith((".MF", ".SF")):
        unfolded = re.sub(r"\r?\n ", "", data.decode("utf-8"))
        sections = []
        for section in re.split(r"\r?\n\r?\n", unfolded):
            values = {}
            for line in section.splitlines():
                if not line:
                    continue
                key, separator, value = line.partition(": ")
                if not separator or key in values:
                    raise ValueError("invalid JAR manifest section")
                values[key] = value
            if values:
                sections.append(values)
        return {
            "kind": "jar_signature_manifest",
            "sections": len(sections),
            "section_hashes": sorted(digest(s) for s in sections),
            "signature_verification": "not_performed",
        }
    if path.upper().endswith((".RSA", ".DSA", ".EC")):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.serialization.pkcs7 import load_der_pkcs7_certificates

        certs = load_der_pkcs7_certificates(data)
        return {
            "kind": "signing_certificates",
            "certificates": sorted(cert.fingerprint(hashes.SHA256()).hex() for cert in certs),
            "signature_verification": "not_performed",
        }
    if path.endswith((".prof", ".profm")):
        if data[:4] not in {b"pro\x00", b"prm\x00"} or len(data) < 8:
            raise ValueError("invalid ART profile header")
        return {
            "kind": "baseline_profile",
            "version": data[4:8].hex(),
            "payload_sha256": byte_hash(data[8:]),
            "semantic_status": "unsupported",
            "reason": "ART profile body is retained as opaque binary",
        }
    if path.endswith(("proguard.map", "mapping.txt")):
        text = data.decode("utf-8")
        classes = re.findall(r"(?m)^(\S+) -> (\S+):$", text)
        return {
            "kind": "r8_mapping",
            "classes": len(classes),
            "class_mapping_hash": digest(sorted(classes)),
            "members": len(re.findall(r"(?m)^\s+.* -> \S+$", text)),
            "compiler_headers": re.findall(
                r"(?m)^# (?:compiler|compiler_version|pg_map_id):.*$", text
            ),
            "content_sha256": byte_hash(data),
        }
    try:
        value, parser = structured(data, path)
    except ValueError as error:
        if str(error) != "no semantic parser for binary content":
            raise
        return {
            "kind": "raw-chunks",
            "semantic_status": "unsupported",
            "reason": str(error),
            "raw_hash": byte_hash(data),
            "chunks": binary_chunks(data),
        }
    if isinstance(value, dict):
        # Expose field identities and hashed values; do not publish arbitrary metadata secrets.
        return {
            "kind": parser,
            "fields": {str(key): digest(item) for key, item in sorted(value.items())},
        }
    return {"kind": parser, "value_hash": digest(value)}


def png_or_image(data: bytes, path: str) -> bool:
    return (
        PurePosixPath(path).suffix.lower()
        in {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".tif", ".tiff", ".ico", ".avif"}
        or data.startswith((b"\x89PNG", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"BM"))
        or (data.startswith(b"RIFF") and data[8:12] == b"WEBP")
    )


def zip_timestamp(value: tuple[int, ...]) -> str:
    return "-".join(str(x) for x in value)


def dex_header_count(data: bytes) -> int | None:
    return (
        struct.unpack_from("<I", data, 88)[0]
        if len(data) >= 112 and data.startswith(b"dex\n")
        else None
    )
