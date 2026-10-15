from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from google.protobuf import (  # type: ignore[import-untyped]
    descriptor_pb2,
    descriptor_pool,
    message_factory,
)

from .model import byte_hash, stable


@lru_cache(maxsize=1)
def pool() -> Any:
    directory = Path(__file__).with_name("protos")
    data = (directory / "schemas.pb").read_bytes()
    sources = json.loads((directory / "sources.json").read_text())
    if byte_hash(data) != sources["descriptor_sha256"]:
        raise ValueError("bundled protobuf descriptor checksum mismatch")
    files = descriptor_pb2.FileDescriptorSet.FromString(data)
    result = descriptor_pool.DescriptorPool()
    for file in files.file:
        result.Add(file)
    return result


def message(name: str) -> Any:
    return message_factory.GetMessageClass(pool().FindMessageTypeByName(name))()


def decode(data: bytes, name: str) -> tuple[Any, bool]:
    value = message(name)
    value.ParseFromString(data)
    known = message(name)
    known.CopyFrom(value)
    known.DiscardUnknownFields()
    unknown = known.SerializeToString(deterministic=True) != value.SerializeToString(
        deterministic=True
    )
    return value, unknown


def plain(value: Any, *, omit_sources: bool = False) -> Any:
    """Lossless for known field values; preserve oneof presence and repeated-field order."""
    if not hasattr(value, "ListFields"):
        if isinstance(value, bytes):
            return {"bytes": value.hex()}
        return value
    result: dict[str, Any] = {}
    for field, item in value.ListFields():
        if omit_sources and field.name in {
            "source",
            "source_pool",
            "comment",
            "parent_source",
            "tool_fingerprint",
        }:
            continue
        if field.is_repeated:
            result[field.name] = [plain(x, omit_sources=omit_sources) for x in item]
        elif field.message_type is not None:
            result[field.name] = plain(item, omit_sources=omit_sources)
        else:
            result[field.name] = plain(item)
    return result


MODULE_MESSAGES = {
    "resources.pb": "aapt.pb.ResourceTable",
    "assets.pb": "android.bundle.Assets",
    "native.pb": "android.bundle.NativeLibraries",
    "runtime_enabled_sdk_config.pb": "android.bundle.RuntimeEnabledSdkConfig",
}


def schema_identity() -> str:
    return str(
        json.loads(Path(__file__).with_name("protos").joinpath("sources.json").read_text())[
            "descriptor_sha256"
        ]
    )


def qualifier(config: Any) -> str:
    return stable(plain(config))
