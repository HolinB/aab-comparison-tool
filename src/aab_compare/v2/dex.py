from __future__ import annotations

import json
import re
from collections import Counter
from typing import Any

from .model import Item, digest, stable
from .resources import Resources

_TYPE = re.compile(r"L[^;]+;")
_PLATFORM = ("Ljava/", "Ljavax/", "Landroid/", "Lkotlin/", "Lkotlinx/", "Landroidx/")


def shape(value: str) -> str:
    # Unresolved types retain their identity. Resolved local types are aligned later,
    # using the complete multi-DEX class graph, rather than a universal wildcard.
    return value.replace(" ", "")


def opcode(name: str) -> str:
    return re.sub(r"/(?:range|jumbo|from16|16|32|4|high16|2addr|lit8|lit16)$", "", name)


def extract(data: bytes, path: str, resources: Resources) -> tuple[list[Item], list[str]]:
    from loguru import logger

    logger.disable("androguard")
    from androguard.core.dex import DEX, Operand  # type: ignore[import-untyped]

    vm = DEX(data)
    module = path.split("/", 1)[0]
    result, problems = [], []
    for cls in vm.get_classes():
        class_schema = [
            shape(str(cls.get_superclassname())),
            sorted(shape(str(x)) for x in cls.get_interfaces()),
            sorted([shape(f.get_descriptor()), f.get_access_flags()] for f in cls.get_fields()),
            sorted([shape(m.get_descriptor()), m.get_access_flags()] for m in cls.get_methods()),
        ]
        class_shape = digest(class_schema)
        fields = [[f.get_name(), shape(f.get_descriptor())] for f in cls.get_fields()]
        for method in cls.get_methods():
            identifier = f"{method.get_class_name()}->{method.get_name()}{method.get_descriptor()}"
            code = method.get_code()
            if code is None:
                continue
            try:
                instructions = list(method.get_instructions())
                offsets, cursor = {}, 0
                for instruction in instructions:
                    offsets[cursor] = instruction
                    cursor += instruction.get_length()
                actual = {
                    offset: ins
                    for offset, ins in offsets.items()
                    if not ins.get_name().endswith("-payload")
                }
                indexes = {offset: index for index, offset in enumerate(actual)}
                indexes[cursor] = len(actual)
                parameters = range(
                    code.get_registers_size() - code.get_ins_size(), code.get_registers_size()
                )
                registers = {register: index for index, register in enumerate(parameters)}
                program: list[str] = []
                edges: list[list[Any]] = []
                calls: list[str] = []
                constants: list[str] = []
                boundaries = {0, len(actual)}
                for offset, instruction in actual.items():
                    name = instruction.get_name()
                    operands: list[Any] = []
                    for operand in instruction.get_operands():
                        kind = int(operand[0])
                        if kind == int(Operand.REGISTER):
                            number = int(operand[1])
                            operands.append(
                                ["register", registers.setdefault(number, len(registers))]
                            )
                        elif kind == int(Operand.OFFSET):
                            target = offset + int(operand[1]) * 2
                            if name in {"packed-switch", "sparse-switch"}:
                                payload = offsets[target]
                                switches = [
                                    [int(key), indexes[offset + int(branch) * 2]]
                                    for key, branch in zip(
                                        payload.get_values(), payload.get_targets(), strict=True
                                    )
                                ]
                                operands.append(["switch", switches])
                                edges.extend(
                                    [indexes[offset], destination, f"case:{key}"]
                                    for key, destination in switches
                                )
                                boundaries.update(destination for _, destination in switches)
                            elif name == "fill-array-data":
                                operands.append(
                                    ["array-data", digest(bytes(offsets[target].get_data()).hex())]
                                )
                            else:
                                destination = indexes[target]
                                operands.append(["target", destination])
                                edges.append([indexes[offset], destination, opcode(name)])
                                boundaries.add(destination)
                        elif kind == int(Operand.LITERAL):
                            literal = int(operand[1])
                            resource = resources.id_token(literal & 0xFFFFFFFF, module)
                            normalized = (
                                ["resource", resource] if resource else ["literal", literal]
                            )
                            operands.append(normalized)
                            constants.append(digest(normalized))
                        else:
                            raw = str(operand[-1])
                            if name.startswith("const-string"):
                                normalized = ["string", digest(raw)]
                                constants.append(digest(normalized))
                            elif name.startswith("invoke"):
                                calls.append(raw)
                                normalized = [
                                    "call",
                                    raw
                                    if raw.startswith(_PLATFORM)
                                    else shape(
                                        raw.split("->", 1)[-1][raw.split("->", 1)[-1].find("(") :]
                                    ),
                                ]
                            else:
                                normalized = ["reference", raw]
                            operands.append(normalized)
                    if name.endswith("/2addr") and operands:
                        operands.insert(1, operands[0])
                    program.append(stable([opcode(name), operands]))
                    index = indexes[offset]
                    if name.startswith(("if-", "goto", "return", "throw")) or "switch" in name:
                        boundaries.add(index + 1)
                        if not name.startswith(("goto", "return", "throw")) and index + 1 < len(
                            actual
                        ):
                            edges.append([index, index + 1, "fallthrough"])
                handlers = code.get_handlers()
                exceptions = []
                if handlers:
                    handler_map = {h.get_off() - handlers.get_off(): h for h in handlers.get_list()}
                    for region in code.get_tries():
                        start = indexes[region.get_start_addr() * 2]
                        end = indexes[(region.get_start_addr() + region.get_insn_count()) * 2]
                        handler = handler_map[region.get_handler_off()]
                        catches: list[list[Any]] = [
                            [shape(vm.get_cm_type(h.get_type_idx())), indexes[h.get_addr() * 2]]
                            for h in handler.get_handlers()
                        ]
                        if handler.get_size() <= 0:
                            catches.append(["all", indexes[handler.get_catch_all_addr() * 2]])
                        exceptions.append([start, end, catches])
                        boundaries.update([start, end])
                        boundaries.update(int(c[1]) for c in catches)
                ordered = sorted(boundaries)
                actual_names = [instruction.get_name() for instruction in actual.values()]
                for boundary in ordered[1:-1]:
                    previous = actual_names[boundary - 1]
                    if not previous.startswith(("if-", "goto", "return", "throw")) and (
                        "switch" not in previous
                    ):
                        edges.append([boundary - 1, boundary, "fallthrough"])
                blocks = [
                    digest(program[start:end])
                    for start, end in zip(ordered, ordered[1:], strict=False)
                    if start < end
                ]
                identity = [
                    program,
                    sorted(edges, key=stable),
                    exceptions,
                    shape(method.get_descriptor()),
                    method.get_access_flags(),
                ]
                item = Item(
                    identifier,
                    path,
                    module,
                    "business_code",
                    "method",
                    weight=len(program),
                    semantic_hash=digest(identity),
                    features=program,
                )
                item.data = {
                    "class": method.get_class_name(),
                    "descriptor": shape(method.get_descriptor()),
                    "class_context": class_shape,
                    "class_schema": class_schema,
                    "class_fields": fields,
                    "edges": edges,
                    "blocks": blocks,
                    "exceptions": exceptions,
                    "calls": calls,
                    "constants": constants,
                    "instruction_count": len(program),
                    "access_flags": method.get_access_flags(),
                    "literal_hash": digest([identity, calls]),
                    "literal_features": program,
                    "literal_descriptor": shape(method.get_descriptor()),
                    "literal_calls": [digest(shape(target)) for target in calls],
                }
                result.append(item)
            except Exception as error:
                problems.append(f"method parse failed: {identifier} ({type(error).__name__})")
                result.append(
                    Item(
                        identifier,
                        path,
                        module,
                        "business_code",
                        "method",
                        status="failed",
                        reason=type(error).__name__,
                        data={"class": method.get_class_name(), "denominator_known": False},
                    )
                )
    return result, problems


def refine_calls(items: list[Item]) -> None:
    """Use target implementation and caller context without trusting obfuscated local names."""
    methods = {
        (item.module, item.identifier.replace(" ", "")): item
        for item in items
        if item.kind == "method" and item.status == "parsed"
    }
    classes = {
        (item.module, item.data["class"]): item.data["class_schema"] for item in methods.values()
    }

    def class_key(module: str, name: str) -> tuple[str, str]:
        return (module, name) if (module, name) in classes else ("base", name)

    identities = {key: "local" for key in classes}

    def structural_type(value: str, module: str, known: dict[tuple[str, str], str]) -> str:
        return _TYPE.sub(lambda m: known.get(class_key(module, m.group()), m.group()), value)

    for _ in range(3):
        updated = {}
        for key, schema in classes.items():
            updated[key] = digest(structural_type(stable(schema), key[0], identities))
        identities = updated
    counts = Counter((key[0], value) for key, value in identities.items())
    # Structural renaming requires a unique local identity. Ambiguous types keep
    # their names so two distinct but similarly shaped classes cannot collapse.
    identities = {
        key: "Lstruct/" + value + ";" if counts[key[0], value] == 1 else key[1]
        for key, value in identities.items()
    }
    class_fields = {
        (item.module, item.data["class"]): item.data["class_fields"] for item in methods.values()
    }

    def normalize(value: str, module: str) -> str:
        def substitute(match: re.Match[str]) -> str:
            return identities.get(class_key(module, match.group()), match.group())

        field = re.fullmatch(r"(L[^;]+;)->([^\s(:]+)(?:\s+|:)(\[*(?:L[^;]+;|[ZBSCIJFD]))", value)
        if field:
            owner, name, descriptor = field.groups()
            known = class_fields.get(class_key(module, owner), [])
            if sum(kind == descriptor for _, kind in known) == 1:
                value = f"{owner}->field:{descriptor}"
        return _TYPE.sub(substitute, shape(value))

    def normalize_value(value: Any, module: str) -> Any:
        if isinstance(value, str):
            return normalize(value, module)
        if isinstance(value, list):
            return [normalize_value(child, module) for child in value]
        return value

    for item in methods.values():
        item.features = [
            stable(normalize_value(json.loads(token), item.module)) for token in item.features
        ]
        item.data["descriptor"] = normalize(item.data["descriptor"], item.module)
        item.data["exceptions"] = json.loads(
            normalize(stable(item.data["exceptions"]), item.module)
        )
        item.data["class_context"] = identities[item.module, item.data["class"]]
        item.semantic_hash = digest(
            [
                item.features,
                sorted(item.data["edges"], key=stable),
                item.data["exceptions"],
                item.data["descriptor"],
                item.data["access_flags"],
            ]
        )
    base_hashes = {key: value.semantic_hash for key, value in methods.items()}
    target_counts = Counter(
        (item.module, item.data["class_context"], base_hashes[key]) for key, item in methods.items()
    )
    callers: dict[tuple[str, str], list[str]] = {}
    for item in methods.values():
        normalized = []
        for target in item.data["calls"]:
            target = target.replace(" ", "")
            key = (item.module, target)
            if key not in methods:
                key = ("base", target)
            if key in methods:
                context = methods[key].data["class_context"]
                identity = ["local", base_hashes[key], context]
                if target_counts[key[0], context, base_hashes[key]] > 1:
                    # Equal bodies are insufficient evidence to merge distinct call targets.
                    identity.append(target)
                normalized.append(identity)
                callers.setdefault(key, []).append(
                    base_hashes[item.module, item.identifier.replace(" ", "")]
                )
            else:
                # Unknown targets keep identity instead of becoming a generic 'invoke'.
                normalized.append(["external", target])
        item.data["call_features"] = [digest(target) for target in normalized]
        item.semantic_hash = digest([item.semantic_hash, normalized])
    for key, item in methods.items():
        item.data["caller_context"] = digest(sorted(Counter(callers.get(key, [])).items()))
