"""Full, isolated JADX exports with exact signatures and reproducible evidence archives."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import tempfile
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import __version__
from ..archive import open_validated_aab
from ..config import AnalysisConfig
from ..tools import ToolManager
from .model import Profile, byte_hash, digest, stable

DEEP_VERSION = "jadx-crosscheck-v1.0"
JAVA_OPTIONS = ("-XX:-OmitStackTraceInFastThrow", "-XX:-ShowCodeDetailsInExceptionMessages")
FLAGS = (
    "--config",
    "none",
    "--no-res",
    "--no-inline-methods",
    "--no-inline-anonymous",
    "--no-inline-kotlin-lambda",
    "--no-move-inner-classes",
    "--no-replace-consts",
    "--no-finally",
    "--no-debug-info",
    "--no-imports",
    "--use-source-name-as-class-name-alias",
    "never",
    "--deobf-cfg-file-mode",
    "ignore",
    "--respect-bytecode-access-modifiers",
    "--integer-format",
    "decimal",
    "--comments-level",
    "warn",
    "--log-level",
    "warn",
    "--disable-plugins",
    "kotlin-metadata,kotlin-smap,rename-mappings",
)
# Literal tokens are matched before comments. Removing whitespace must not merge
# identifiers/operators or remove comment-like characters inside string literals.
_TOKEN = re.compile(
    r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*[\s\S]*?\*/|'
    r"\s+|[\w$]+|>>>=|>>>|>>=|<<=|==|!=|<=|>=|&&|\|\||\+\+|--|->|::|"
    r"\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<|>>|[^\w\s]",
    re.UNICODE,
)
_BAD = re.compile(
    r"JADX (?:ERROR|WARN)|Method not decompiled|method decompilation error|"
    r"Can't load method instructions|inconsistent code",
    re.IGNORECASE,
)
_DIAGNOSTIC_FILE = re.compile(r"(\bfile:\s+)[^\r\n]*[\\/]inputs[\\/]([^\r\n]*?\.dex)(?=\s|$)")


def normalize_failure_export(text: str) -> str:
    """JADX sometimes writes a bare exception trace instead of a source document."""
    if not text.startswith("jadx.core.utils.exceptions."):
        return text
    return _DIAGNOSTIC_FILE.sub(lambda m: m[1] + "<input>/" + m[2].replace("\\", "/"), text)


def normalize_diagnostic_comments(text: str) -> str:
    """Remove invocation paths only in comments; Java literals remain verbatim."""
    if "inputs/" not in text and "inputs\\" not in text:
        return text

    def normalize(match: re.Match[str]) -> str:
        token = match.group()
        if token.startswith(("/*", "//")):
            return _DIAGNOSTIC_FILE.sub(
                lambda m: m[1] + "<input>/" + m[2].replace("\\", "/"), token
            )
        return token

    return _TOKEN.sub(normalize, text)


def normalize_export_json(value: Any) -> Any:
    if isinstance(value, str):
        return normalize_diagnostic_comments(value)
    if isinstance(value, list):
        return [normalize_export_json(child) for child in value]
    if not isinstance(value, dict):
        return value
    result = {key: normalize_export_json(child) for key, child in value.items()}
    lines = result.get("lines")
    if isinstance(lines, list) and all(isinstance(line, dict) and "code" in line for line in lines):
        # JSON source comments can span multiple line records. Preserve line
        # boundaries and DEX offsets while processing a complete lexical stream.
        codes = [str(line["code"]) for line in lines]
        cleaned = normalize_diagnostic_comments("\n".join(codes)).split("\n")
        cursor = 0
        for line, code in zip(lines, codes, strict=True):
            count = code.count("\n") + 1
            line["code"] = "\n".join(cleaned[cursor : cursor + count])
            cursor += count
    return result


def source_tokens(source: str) -> list[str]:
    return [
        token
        for token in _TOKEN.findall(source)
        if not token.isspace() and not token.startswith(("//", "/*"))
    ]


def file_hash(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


_IMPLEMENTATION_HASH = file_hash(Path(__file__))
_MODEL_HASH = file_hash(Path(__file__).with_name("model.py"))


def graph_signature(value: str) -> str | None:
    name, mark, descriptor = value.partition("(")
    owner, dot, method = name.rpartition(".")
    if not mark or not dot:
        return None
    return "L" + owner.replace(".", "/") + ";->" + method + "(" + descriptor.replace(" ", "")


@dataclass
class Sources:
    metadata: dict[str, Any]
    methods: dict[str, dict[str, Any]]
    edges: set[tuple[str, str]]
    archive: Path
    logs: Path | None = None


def _collect(
    root: Path, module: str
) -> tuple[dict[str, dict[str, Any]], set[tuple[str, str]], dict[str, Any]]:
    source = root / "json" / "sources"
    methods: dict[str, dict[str, Any]] = {}
    edges: set[tuple[str, str]] = set()
    problems: list[str] = []
    classes = 0
    try:
        mapping = json.loads((source / "mapping.json").read_text())
    except (OSError, ValueError):
        mapping = {"classes": []}
        problems.append("missing_or_invalid_jadx_mapping_json")
    for cls in mapping.get("classes", []):
        classes += 1
        relative = Path(cls.get("json", ""))
        if not relative.parts or relative.is_absolute() or ".." in relative.parts:
            problems.append("unsafe_source_path")
            continue
        key_prefix = module + ":L" + cls["name"].replace(".", "/") + ";->"
        try:
            document = json.loads((source / relative).read_text())
        except (OSError, ValueError):
            document = {}
            problems.append("missing_class_json:" + cls["name"])
        bodies = {m["signature"]: m for m in document.get("methods", [])}
        for method in cls.get("methods", []):
            key = key_prefix + method["signature"].replace(" ", "")
            body = bodies.get(method["signature"])
            code = "\n".join(line.get("code", "") for line in (body or {}).get("lines", []))
            declaration = normalize_diagnostic_comments(str((body or {}).get("declaration", "")))
            tokens = source_tokens(code)
            state = "decompiled" if body and tokens else "omitted"
            comments = "\n".join(
                t for t in _TOKEN.findall(code + declaration) if t.startswith(("/*", "//"))
            )
            stub = re.search(
                r"throw new (?:java\.lang\.)?UnsupportedOperationException"
                r'\("Method not decompiled:',
                code,
            )
            if _BAD.search(comments) or stub:
                state = "decompile_error"
            value = {
                "status": state,
                "source_hash": digest(tokens) if state == "decompiled" else None,
                "token_count": len(tokens),
                "signature": method["signature"],
                "source": f"{module}/json/sources/{relative.as_posix()}",
                "java_source": f"{module}/java/sources/{relative.with_suffix('.java').as_posix()}",
                "declaration": declaration.strip(),
            }
            if key in methods:
                value["status"] = "ambiguous"
                value["source_hash"] = None
            methods[key] = value
    graph_available = False
    unresolved_graph_edges = 0
    try:
        graph = json.loads((root / "json" / "callgraph.json").read_text())
        nodes = {node["id"]: graph_signature(node["method"]) for node in graph["nodes"]}
        for edge in graph["edges"]:
            if edge.get("resolved") is not True:
                unresolved_graph_edges += 1
                continue
            first, second = nodes.get(edge["from"]), nodes.get(edge["to"])
            if first and second:
                edges.add((module + ":" + first, module + ":" + second))
        graph_available = True
    except (OSError, ValueError, KeyError, TypeError):
        problems.append("missing_or_invalid_jadx_call_graph")
    return (
        methods,
        edges,
        {
            "classes": classes,
            "declared_methods": len(methods),
            "source_methods": sum(m["status"] == "decompiled" for m in methods.values()),
            "java_files": sum(1 for _ in (root / "java" / "sources").rglob("*.java")),
            "graph_available": graph_available,
            "internal_graph_edges": len(edges),
            "unresolved_graph_edges": unresolved_graph_edges,
            "problems": sorted(set(problems)),
        },
    )


def _run(
    manager: ToolManager, inputs: list[Path], root: Path, config: AnalysisConfig, fmt: str
) -> dict[str, Any]:
    output = root / fmt
    output.mkdir(parents=True)
    environment = dict(os.environ)
    for label in ("CONFIG", "CACHE", "TMP"):
        directory = root / (".jadx-" + label.lower())
        directory.mkdir(exist_ok=True)
        environment[f"JADX_{label}_DIR"] = str(directory)
    environment["JAVA_OPTS"] = " ".join(("-Xmx" + config.java_max_heap, *JAVA_OPTIONS))
    # Host JVM option injections can alter tool behavior outside the cache identity.
    environment.pop("JDK_JAVA_OPTIONS", None)
    environment.pop("JAVA_TOOL_OPTIONS", None)
    environment.pop("_JAVA_OPTIONS", None)
    command = [
        str(manager.executable("jadx")),
        *FLAGS,
        "--threads-count",
        "1",
        "--output-format",
        fmt,
    ]
    if fmt == "json":
        command.extend(["--call-graph", "json"])
    command.extend(["-d", str(output), *map(str, inputs)])
    started = time.monotonic()
    status, code = "finished", None
    log = root / (fmt + ".log")
    with log.open("wb") as stream:
        try:
            completed = subprocess.run(
                command,
                stdout=stream,
                stderr=subprocess.STDOUT,
                env=environment,
                timeout=config.subprocess_timeout_seconds,
                check=False,
            )
            code = completed.returncode
        except subprocess.TimeoutExpired:
            status = "timeout"
        except OSError as error:
            status = "failed"
            stream.write(type(error).__name__.encode())
    return {"status": status, "exit_code": code, "seconds": round(time.monotonic() - started, 6)}


def _archive(root: Path, output: Path) -> None:
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(root.rglob("*")):
            relative = path.relative_to(root)
            if (
                not path.is_file()
                or path.is_symlink()
                or any(p.startswith(".") for p in relative.parts)
            ):
                continue
            if path.suffix not in {".java", ".json", ".log"}:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            # Only remove invocation-specific locations from tool metadata/comments.
            if path.suffix == ".json":
                try:
                    document = json.loads(text)
                    if isinstance(document, dict) and "dex" in document:
                        document["dex"] = Path(document["dex"]).name
                    text = stable(normalize_export_json(document)) + "\n"
                except ValueError:
                    text = normalize_failure_export(text)
            elif path.suffix == ".log":
                continue
            else:
                text = normalize_diagnostic_comments(normalize_failure_export(text))
            info = zipfile.ZipInfo(relative.as_posix(), (1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, text.encode())


def decompile(
    bundle: Path,
    profile: Profile,
    config: AnalysisConfig,
    manager: ToolManager,
    cache_root: Path,
    work: Path,
    use_cache: bool,
    run: dict[str, Any],
    side: str,
    progress: bool,
) -> Sources:
    spec = next(spec for spec in manager.specs if spec.name == "jadx")
    java_home = os.environ.get("JAVA_HOME")
    java = str(Path(java_home) / "bin" / "java") if java_home else "java"
    version_environment = {
        key: value
        for key, value in os.environ.items()
        if key not in {"JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"}
    }
    try:
        java_version = subprocess.run(
            [java, "-version"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
            env=version_environment,
        ).stderr.strip()
    except (OSError, subprocess.TimeoutExpired):
        java_version = "unavailable"
    binaries = {
        str(p.relative_to(manager.executable("jadx").parent.parent)): file_hash(p)
        for p in sorted(manager.executable("jadx").parent.parent.rglob("*.jar"))
    }
    identity = {
        "input_sha256": profile.sha256,
        "version": DEEP_VERSION,
        "implementation": _IMPLEMENTATION_HASH,
        "model_implementation": _MODEL_HASH,
        "package_version": __version__,
        "python_version": platform.python_version(),
        "jadx": spec.version,
        "release_sha256": spec.sha256,
        "executable": file_hash(manager.executable("jadx")),
        "libraries": binaries,
        "flags": FLAGS,
        "java_options": JAVA_OPTIONS,
        "timeout": config.subprocess_timeout_seconds,
        "heap": config.java_max_heap,
        "java": java_version,
        "platform": platform.system(),
        "effective_jobs": 1,
    }
    key = digest(identity)
    cached = cache_root / "deep-v1" / key
    if use_cache:
        try:
            data = json.loads((cached / "index.json").read_text())
            if (
                data["identity"] == json.loads(stable(identity))
                and (file_hash(cached / "sources.zip") == data["metadata"]["sources_sha256"])
                and data["payload_sha256"]
                == digest([data["metadata"], data["methods"], data["edges"]])
                and (cached / "logs.zip").is_file()
            ):
                run.setdefault("deep_cache", {})[side] = "hit"
                return Sources(
                    data["metadata"],
                    data["methods"],
                    {tuple(e) for e in data["edges"]},
                    cached / "sources.zip",
                    cached / "logs.zip",
                )
        except (OSError, ValueError, KeyError, TypeError):
            pass
    run.setdefault("deep_cache", {})[side] = "miss" if use_cache else "disabled"
    work.mkdir(parents=True)
    export = work / "exports"
    export.mkdir()
    methods, edges, modules = {}, set(), {}
    dex_entries = sorted(entry["path"] for entry in profile.inventory if entry["category"] == "dex")
    with open_validated_aab(bundle, config.archive_limits) as archive:
        for module in sorted({p.split("/", 1)[0] for p in dex_entries}):
            inputs = []
            for number, name in enumerate(p for p in dex_entries if p.split("/", 1)[0] == module):
                data = archive.read(name)
                expected = next(e["sha256"] for e in profile.inventory if e["path"] == name)
                if byte_hash(data) != expected:
                    raise ValueError("DEX changed between content analysis and JADX export")
                target = work / "inputs" / module / f"classes{number + 1}.dex"
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                inputs.append(target)
            root = export / module
            invocations = {}
            for fmt in ("json", "java"):
                if progress:
                    print(f"JADX 全量反编译 {side}/{module} ({fmt})", flush=True)
                invocations[fmt] = _run(manager, inputs, root, config, fmt)
            found, links, coverage = _collect(root, module)
            methods.update(found)
            edges.update(links)
            modules[module] = {
                **coverage,
                "dex_files": len(inputs),
                "invocations": {
                    fmt: {k: v for k, v in value.items() if k != "seconds"}
                    for fmt, value in invocations.items()
                },
            }
            run.setdefault("jadx", {}).setdefault(side, {})[module] = invocations
    archive_path = work / "sources.zip"
    _archive(export, archive_path)
    logs_path = work / "logs.zip"
    with zipfile.ZipFile(logs_path, "w", compression=zipfile.ZIP_DEFLATED) as logs:
        for path in sorted(export.rglob("*.log")):
            content = path.read_text(errors="replace").replace(str(work), "<work>")
            logs.writestr(path.relative_to(export).as_posix(), content)
    metadata = {
        "tool": "jadx",
        "tool_version": spec.version,
        "tool_release_sha256": spec.sha256,
        "input_sha256": profile.sha256,
        "flags": list(FLAGS),
        "java_options": list(JAVA_OPTIONS),
        "modules": modules,
        "sources_sha256": file_hash(archive_path),
        "all_modules_attempted": True,
        "threads_count": 1,
        "determinism": "single_threaded_jadx; no_finally_extraction; sorted_dex_inputs",
        "source_formats": ["java", "jadx_json"],
    }
    sources = Sources(metadata, methods, edges, archive_path, logs_path)
    # Failed and timed-out attempts are retained as evidence but retried next run.
    successful = all(
        # JADX 1.5.6: 3 = finished export with method errors, 1/2 = process/load failure.
        v["status"] == "finished" and v["exit_code"] in {0, 3}
        for m in modules.values()
        for v in m["invocations"].values()
    )
    successful &= all(m["classes"] > 0 and m["java_files"] > 0 for m in modules.values())
    if use_cache and successful:
        cached.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".jadx-", dir=cached.parent) as temp:
            temporary = Path(temp)
            shutil.copyfile(archive_path, temporary / "sources.zip")
            shutil.copyfile(logs_path, temporary / "logs.zip")
            (temporary / "index.json").write_text(
                stable(
                    {
                        "identity": identity,
                        "metadata": metadata,
                        "methods": methods,
                        "edges": sorted(edges),
                        "payload_sha256": digest([metadata, methods, sorted(edges)]),
                    }
                )
            )
            if not cached.exists():
                os.rename(temporary, cached)
            else:
                for name in ("sources.zip", "logs.zip", "index.json"):
                    (temporary / name).replace(cached / name)
            sources.archive = cached / "sources.zip"
            sources.logs = cached / "logs.zip"
    return sources


def method_source(sources: Sources, key: str) -> str | None:
    method = sources.methods.get(key)
    if not method:
        return None
    try:
        with zipfile.ZipFile(sources.archive) as archive:
            value = json.loads(archive.read(method["source"]))
        body = next(m for m in value["methods"] if m["signature"] == method["signature"])
        return (
            str(body["declaration"])
            + " {\n"
            + "\n".join(line["code"] for line in body["lines"])
            + "\n}"
        )
    except (OSError, KeyError, ValueError, StopIteration):
        return None
