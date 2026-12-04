from __future__ import annotations

from collections import Counter

from .model import Dimension, Result
from .scoring import ScoredResult

NAMES = {
    "business_code": "业务代码",
    "long_methods": "长方法（代码子集）",
    "images": "图片",
    "resources": "其他资源",
    "manifest": "Manifest",
    "assets": "Assets / Java 资源",
}


def escape(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ").replace("`", "\\`")


def percent(value: float | None) -> str:
    if value is None:
        return "N/A"
    if 99.995 <= value < 100:
        return "<100%"
    return f"{value:.2f}%"


def row(*values: object) -> str:
    return "| " + " | ".join("未知" if value is None else str(value) for value in values) + " |"


def overall_markdown(result: ScoredResult) -> list[str]:
    overall = result.overall_similarity
    status = overall["status"]
    owned_text = (
        percent(overall["score"])
        if status == "complete"
        else f"{percent(overall['estimated_score'])}（估算）"
        if status == "estimated"
        else "N/A（双方没有适用的计分内容）"
        if status == "not_applicable"
        else "不可确定（存在不能估算的内容）"
    )
    artifact = result.artifact_comparison.get("similarity")
    lines = [
        "",
        "## 两项相似度",
        "",
        "| 比例 | 结果 | 比较口径 |",
        "|---|---:|---|",
        row("自有内容相似度", f"**{owned_text}**", "业务代码及自有资源的规范化静态内容"),
        row(
            "全包产物相似度",
            f"**{percent(artifact['score'])}**" if artifact else "未计算",
            "全部解压文件内容分块，按字节量加权；包括公共依赖与构建/签名文件",
        ),
        "",
    ]
    if artifact:
        lines += [
            f"全包规则 `{artifact['rule_version']}`；状态 `{artifact['status']}`。"
            f"A/B 解压内容 {artifact['left_bytes']} / {artifact['right_bytes']} 字节，"
            f"相同分块匹配 {artifact['matched_bytes']} 字节。",
            "分块在模块、类别和 ABI 内按重复次数一对一计量；"
            "公式为 `200 × 匹配分块字节 / (A 解压字节 + B 解压字节)`。"
            "ZIP 压缩、目录头、顺序与文件名不计入该内容比例；其变化在产物诊断中保留。",
            "内容分块忽略桶内顺序，局部修改可能影响整个分块；该比例不是语义分数或字节编辑距离。"
            "大型 SDK、Native 或 mapping 文件会按实际字节量影响结果。",
            "",
        ]
    lines += [
        "### 自有内容计分",
        "",
        f"规则 `{overall['rule_version']}`；状态 `{status}`。"
        "权重是代码为主的工程初始值，尚未用标注数据集校准。",
        "",
        "| 内容 | 配置权重 | 有效权重 | 采用的相似度 | 综合贡献（百分点） | 依据 |",
        "|---|---:|---:|---:|---:|---|",
    ]
    basis_names = {
        "complete_dimension": "完整维度结果",
        "known_fields_estimate": "已知字段估算；未知字段未比较",
        "parsed_subset_estimate": "已解析子集外推估算",
        "both_sides_absent": "双方不适用；权重移除",
        "zero_configured_weight": "配置权重为零",
        "candidate_truncated": "候选计算截断；无法估算",
        "unresolved_attribution": "存在未确定归属；无法估算",
        "no_usable_evidence": "证据不足；保留未知权重",
    }
    for key, component in overall["components"].items():
        basis = basis_names[component["basis"]]
        original = component["unbounded_estimate"]
        if original is not None and original != component["score_used"]:
            basis += f"；原估算 {percent(original)} 限制在已知上下界内"
        points = component["contribution"]
        lines.append(
            row(
                NAMES[key],
                percent(component["configured_weight"]),
                percent(component["effective_weight"]),
                percent(component["score_used"]),
                f"{points:.4f}" if points is not None else "N/A",
                basis,
            )
        )
    lines += [
        "",
        f"完整维度占有效权重 {percent(overall['complete_weight'])}；"
        f"估算维度 {percent(overall['estimated_weight'])}；"
        f"无法估算 {percent(overall['missing_weight'])}。这些是权重比例，不是准确率或解析覆盖率。",
        "长方法已包含在业务代码中，不重复计权。公共依赖、Native、签名与构建元数据"
        "保留在独立诊断；JADX 核验也不重复计分。",
    ]
    if status in {"estimated", "indeterminate"}:
        lines += [
            f"固定权重与当前维度边界下的保守范围：{percent(overall['minimum_score'])}"
            f"–{percent(overall['maximum_score'])}。无法确定维度分母时使用其完整 0–100% 域；"
            "该范围不是统计置信区间。",
            "估算假设已知字段或已解析子集能够代表未解析内容，可能存在选择偏差；"
            "不能据此将单项不可确定结果提升为完整语义结论。"
            if status == "estimated"
            else "未知维度没有按零分或满分填充，也没有从分母中删除。",
        ]
    if overall["sensitivity"]:
        lines += [
            "",
            "权重敏感性（其余维度按原比例分配；非准确率校准）："
            + "；".join(
                f"代码权重 {percent(item['business_code_weight'])} → "
                f"{'估算 ' if item['status'] == 'estimated' else ''}{percent(item['score'])}"
                for item in overall["sensitivity"]
            )
            + "。",
        ]
    lines += [
        f"JADX 深度核验状态：`{result.deep_verification['status']}`。"
        "覆盖与分歧见下方核验明细；综合比例衡量规范化静态内容，不证明运行时行为等价。",
    ]
    return lines


def deep_markdown(result: Result) -> list[str]:
    deep = result.deep_verification
    lines = ["", "## JADX 源码深度交叉核验", "", f"状态：`{deep['status']}`。"]
    if "sides" not in deep:
        return lines + [f"原因：`{deep.get('reason', 'not_run')}`；未形成源码交叉验证结论。", ""]
    lines += [
        "全模块、全 DEX 导出 Java 与结构化源码；逐方法关联 R8 mapping、DEX 指令和 JADX 调用图。",
        "六项分数仍描述规范化静态内容。下面的核验结果独立展示；静态证据一致不表示业务行为等价。",
        "",
        "| 侧 | 可读方法 / DEX 方法 | 指令覆盖率 | mapping 来源 / 唯一方法 | "
        "调用边一致 / 分歧方法 | 完整静态调用链方法 |",
        "|---|---:|---:|---|---:|---:|",
    ]
    for side, values in deep["sides"].items():
        coverage = values["instruction_coverage"]
        mapping = values["mapping"]
        lines.append(
            row(
                side,
                f"{values['recovered_methods']} / {values['dex_methods']}",
                percent(coverage * 100 if coverage is not None else None),
                f"{mapping['source']} / {mapping.get('unique_method_identities', 0)}",
                f"{values['edge_agreement_methods']} / {values['edge_disagreement_methods']}",
                values["complete_chain_methods"],
            )
        )
    lines += ["", "| 核验结果 | 全包配对 | 自有配对 |", "|---|---:|---:|"]
    names = {
        "corroborated_static_agreement": "源码、DEX 与可覆盖静态调用链一致",
        "corroborated_difference": "源码与 DEX 均发现差异",
        "call_chain_difference": "本方法一致，间接调用内容变化",
        "review_required": "证据分歧，需复核",
        "partial_agreement": "本方法证据一致，间接调用覆盖不完整",
        "unavailable": "缺少可交叉核验的源码或 DEX",
    }
    comparisons = deep["comparisons"]
    for outcome, count in comparisons["outcomes"].items():
        lines.append(
            row(names.get(outcome, outcome), count, comparisons["owned_outcomes"].get(outcome, 0))
        )
    lines += [
        "",
        f"未配对方法 A/B：{comparisons['unpaired_left']} / {comparisons['unpaired_right']}。"
        "配对同时覆盖全部内容匹配与 R8/原始签名对应关系；这些关系可能不同，数量不能相加计分。",
        "调用链采用完整强连通分量图核验，不设路径深度截断。覆盖显式静态目标，"
        "反射、虚调用实际分派、JNI 与动态加载仍有边界。缺失 mapping、内联歧义、"
        "JADX 失败或省略的方法均保留，不能推断为验证通过。",
        "",
        "- [全部方法配对核验](evidence/deep/comparisons.jsonl)",
    ]
    for side, values in deep["sides"].items():
        lines.append(
            f"- {side}：[全量 Java/JSON 源码]({values['source_archive']})；"
            f"[逐方法覆盖与调用链](evidence/deep/{side}/methods.jsonl)；"
            f"[完整调用图](evidence/deep/{side}/graph.json)。"
        )
        if values.get("tool_logs"):
            lines.append(f"  [JADX 完整日志]({values['tool_logs']})。")
    if deep["key_methods"]:
        lines += [
            "",
            "### 关键方法实现核验",
            "",
            "| 结果 | A | B | 完整实现证据 |",
            "|---|---|---|---|",
        ]
        for value in deep["key_methods"]:
            lines.append(
                row(
                    names[value["outcome"]],
                    escape(value["left_original"] or value["left"]),
                    escape(value["right_original"] or value["right"]),
                    f"[查看]({value['evidence']})",
                )
            )
    return lines


def markdown(result: Result) -> str:
    strategy = result.ownership["strategy"]
    lines = [
        "# AAB 内容相似与产物差异报告",
        "",
        f"- 规则：`{result.rule_version}`；输出：Schema v{result.schema_version}。",
        f"- 归属：`{strategy}`。六项明细保留，长方法属于业务代码子集。",
        "- 相似度描述规范化静态特征；解析覆盖、归属依据和文件字节变化分别展示。",
        "- 启发式归属不能证明源码归属；下列百分比不表示准确率或来源概率。"
        if strategy == "heuristic_aab"
        else "- 严格归属仅采用本次验证的构建证据，未确认归属的最终内容保留在诊断中。",
    ]
    if isinstance(result, ScoredResult):
        lines += overall_markdown(result)
    lines += [
        "",
        "## 输入",
        "",
        "| 项目 | A | B |",
        "|---|---|---|",
        f"| 文件 | `{escape(result.left.source_path)}` | `{escape(result.right.source_path)}` |",
        f"| SHA-256 | `{result.left.sha256}` | `{result.right.sha256}` |",
        f"| 大小 | {result.left.size} | {result.right.size} |",
        "",
        "## 六项自有内容结果",
        "",
        "| 维度 | 内容相似度 | 状态 | A 被 B 覆盖 | B 被 A 覆盖 | 已解析并归属 A / B |",
        "|---|---:|---|---:|---:|---|",
    ]
    for key, dimension in result.dimensions.items():
        assert isinstance(dimension, Dimension)
        score = (
            percent(dimension.score)
            if dimension.score is not None
            else "不可确定"
            if dimension.status == "incomplete"
            else "N/A"
        )
        parse = dimension.parsing
        coverage_a = (
            percent(dimension.left_coverage * 100)
            if dimension.denominator["parsed_left"]
            else "N/A"
        )
        coverage_b = (
            percent(dimension.right_coverage * 100)
            if dimension.denominator["parsed_right"]
            else "N/A"
        )
        if dimension.status == "incomplete":
            coverage_a += "（部分）"
            coverage_b += "（部分）"
        lines.append(
            row(
                NAMES[key],
                score,
                dimension.status,
                coverage_a,
                coverage_b,
                f"{parse['left']['scored']}/{parse['left']['total']} / "
                f"{parse['right']['scored']}/{parse['right']['total']}",
            )
        )
    lines += ["", "## 分母与证据质量", ""]
    for key, dimension in result.dimensions.items():
        assert isinstance(dimension, Dimension)
        mass = dimension.denominator
        lines.append(
            f"- {NAMES[key]}：单位 `{mass['unit']}`；"
            f"A/B 总量 {mass['left']} / {mass['right']}，匹配量 {mass['matched_mass']:.4f}。"
        )
        if dimension.partial_score is not None:
            lines.append(
                f"  已解析且归属明确部分的分数：{percent(dimension.partial_score)}；"
                "不能替代最终分。"
            )
        known = dimension.metrics.get("known_fields_comparison")
        if known:
            lines.append(
                f"  包含部分解析记录的已知字段分数：{percent(known['score'])}；"
                "未知字段未参与，该分数不能替代最终分。"
            )
        if dimension.minimum_score is not None:
            lines.append(
                f"  已知分母下的保守区间：{percent(dimension.minimum_score)}"
                f"–{percent(dimension.maximum_score)}。"
            )
        for warning in dimension.warnings:
            lines.append(f"  {escape(warning)}")
    lines += deep_markdown(result)
    artifact = result.artifact_comparison
    lines += [
        "",
        "## 全包产物差异",
        "",
        f"- 完整 AAB 字节一致：{artifact['archive_sha256_equal']}；"
        f"大小变化 {artifact['archive_size_delta']:+} 字节。",
        f"- 同路径同内容 {len(artifact['same_path_same_content'])}；"
        f"同路径修改 {len(artifact['same_path_modified'])}；"
        f"改名同内容 {len(artifact['renamed_same_content'])}；"
        f"新增 {len(artifact['added'])}；删除 {len(artifact['removed'])}。",
        f"- ZIP 打包属性变化 {len(artifact['packaging_changes'])} 项；"
        f"条目顺序一致：{artifact['zip_order_equal']}。",
        "",
        "| 类别 | A / B 条目 | A / B 解压字节 | 完整文件内容一致的字节比例 | 相同分块字节比例 |",
        "|---|---:|---:|---:|---:|",
    ]
    for key, values in artifact["categories"].items():
        ratio = values["identical_file_byte_ratio"]
        text = percent(ratio)
        lines.append(
            row(
                key,
                f"{values['left_entries']} / {values['right_entries']}",
                f"{values['left_uncompressed_bytes']} / {values['right_uncompressed_bytes']}",
                text,
                percent(
                    artifact.get("similarity", {}).get("categories", {}).get(key, {}).get("score")
                ),
            )
        )
    lines += [
        "",
        "上表按完整文件是否一致统计。顶部全包比例使用内容分块，可保留已修改文件中的"
        "相同内容；两者的粒度不同，都不表示语义相似度。",
        "",
        "### 文件 SHA-256 规则",
        "",
    ]
    file_sha256 = artifact.get("file_sha256")
    if file_sha256 is None:
        lines.append("本次报告的文件 SHA-256 匹配率未计算。")
    else:
        lines += [
            f"规则 `{file_sha256['rule_version']}`。A 有 {file_sha256['left_files']} 个文件，"
            f"B 有 {file_sha256['right_files']} 个文件，其中 {file_sha256['matched_files']} 对"
            f"文件的完整 SHA-256 相同。文件匹配率为 **{percent(file_sha256['score'])}**。",
            "",
            "匹配率按 `200 × 匹配对数 / (A 文件数 + B 文件数)` 计算。"
            "计入同路径同内容（`unchanged`）与异路径同内容（`moved`）。"
            "剩余条目分别标记为同路径修改（`modified`）、新增（`added`）或删除（`removed`）。",
            "",
            "[逐文件 SHA-256 配对明细](evidence/file-sha256.jsonl)",
        ]
    lines += [
        "",
        "### 全包图片",
        "",
        f"全包图片配对 {len(artifact['image_comparison'])} 项；"
        f"规范化像素一致 {sum(x['pixel_equal'] is True for x in artifact['image_comparison'])} 项。"
        "包含公共依赖图片，其视觉证据见 JSON，不计入自有主分。",
        f"未配对图片：A {len(artifact['image_unmatched']['left'])}，"
        f"B {len(artifact['image_unmatched']['right'])}。",
        "",
        "### Native 加载内容",
        "",
        row(
            "文件",
            "ABI",
            "文件字节相同",
            "加载段内容相同",
            "可执行节相同",
            "大小变化",
            "尾部字节 A / B",
            "保留完整 A 前缀",
        ),
        "|---|---|---|---|---|---:|---:|---|",
    ]
    for native in artifact["native"]:
        lines.append(
            row(
                f"`{escape(native['left'])}`",
                native["abi"],
                native["byte_equal"],
                native["equal"]["load_content_hash"],
                native["equal"]["executable_content_hash"],
                f"{native['size_delta']:+}",
                f"{native['trailing_bytes']['left']} / {native['trailing_bytes']['right']}",
                native["left_file_is_prefix"],
            )
        )
    lines += [
        "",
        f"- 未配对 Native：A {len(artifact['native_unmatched']['left'])}，"
        f"B {len(artifact['native_unmatched']['right'])}；路径与原始证据见 JSON。",
        "",
        "## 模块、构建与签名证据",
        "",
        f"- 模块 A：{escape(', '.join(artifact['modules']['left']))}",
        f"- 模块 B：{escape(', '.join(artifact['modules']['right']))}",
        "- 下表仅比较声明信息和可解析字段；证书指纹不等于签名有效性验证。",
        "",
        "| 文件 | 已知字段一致 | 原始字节一致 | 解析状态 A / B |",
        "|---|---|---|---|",
    ]
    for item in artifact["metadata"]:
        lines.append(
            row(
                f"`{escape(item['path'])}`",
                item["known_fields_equal"],
                item["byte_equal"],
                f"{item['left_status']} / {item['right_status']}",
            )
        )
    lines += ["", "## 归属证据", "", "| 归属 | A 逻辑项 | B 逻辑项 |", "|---|---:|---:|"]
    for origin in sorted(result.ownership["left"].keys() | result.ownership["right"].keys()):
        lines.append(
            row(
                origin,
                result.ownership["left"].get(origin, 0),
                result.ownership["right"].get(origin, 0),
            )
        )
    lines += [
        "",
        "## 全包解析覆盖",
        "",
        "| 侧 | 文件条目 | 完整解析 | 部分 | 失败 | 不支持语义 | 跳过 |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for side, entries in result.inventory.items():
        states = Counter(entry["status"] for entry in entries)
        lines.append(
            row(
                side,
                len(entries),
                states["parsed"],
                states["partial"],
                states["failed"],
                states["unsupported"],
                states["skipped"],
            )
        )
    lines += [
        "",
        "每个 ZIP 文件条目的指纹、解析器、状态、归属和计分去向均见 "
        "[analysis.json](data/analysis.json)。未知二进制仅具备字节证据。",
        "",
        "## 匹配证据",
        "",
    ]
    for key, dimension in result.dimensions.items():
        lines += [f"### {NAMES[key]}", "", "| 相似度 | A | B | 证据 |", "|---:|---|---|---|"]
        for finding in dimension.findings:
            link = f"[查看]({finding.evidence_path})" if finding.evidence_path else "—"
            lines.append(
                row(
                    percent(finding.similarity),
                    f"`{escape(finding.left)}`",
                    f"`{escape(finding.right)}`",
                    link,
                )
            )
        lines.append("")
    lines += [
        "## 告警",
        "",
        *[f"- {escape(warning)}" for warning in result.warnings],
        "",
        "## 规则说明",
        "",
        "- 分数为 200 × 共同质量 / 双方总质量；双向覆盖各除以本侧总质量。",
        "- 代码按规范化指令量，图片/资源/Assets 按逻辑项数量；长方法是代码子集。",
        "- 匹配为对称最大权重一对一分配；图片采用规范化像素与含颜色、透明度的 SSIM。",
        "- 100% 表示已比较的规范化特征一致，不是运行时行为证明。",
        "- v4 与 legacy v3 规则不同，分数不可直接横向比较。",
        "",
    ]
    return "\n".join(lines)
