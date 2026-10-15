# 0.4.0 默认 JADX 深度交叉核验

从 0.4.0 起，CLI 的 auto、heuristic 和严格 owned 比较默认运行全量 JADX 深度交叉核验。它使用已固定的 JADX 1.5.6，并与 0.3.0 的 DEX 指令、控制流及归属结果共同工作。内容规则版本为 `content-v2.1`，包含 `deep_verification`；六项内容分及 `aggregate: null` 保留。本次综合计分扩展输出 Schema v5，另增 [overall_similarity](OVERALL_SIMILARITY.md)，源码核验的范围和证据格式保持原口径。

```bash
uv run aab-compare old.aab new.aab --offline

# 最终 AAB 未包含 R8 mapping 时，显式提供与该产物对应的文件：
uv run aab-compare old.aab new.aab --offline \
  --left-mapping old-mapping.txt --right-mapping new-mapping.txt
```

## 默认处理范围

1. 按模块提取并核验全部 DEX 的 SHA-256，交给隔离配置的 JADX。每个模块分别导出完整 Java 和官方结构化 JSON 源码，同时导出内部调用图。不使用 single-class、不按 Top 证据筛选类。公共 SDK 也反编译并记录，但不参与自有内容分数。
2. 用 JADX `mapping.json` 的原始类名、完整方法签名关联结构化方法体。重载、内部类和不同模块分别建档。JADX 重构时省略的构造方法、synthetic 方法、含诊断警告或失败的方法，以及 DEX 解析缺口均逐条保留。
3. 读取 R8 类映射和成员原型，按返回类型、参数类型、数组及混淆类映射找到实际 DEX 方法。仅唯一对应关系用于原始方法对齐；内联帧、类合并或原型变化不能唯一还原时保留歧义。
4. 核验所有业务代码、长方法内容匹配对，并补充全包中可唯一按 R8 原始身份或运行时签名对齐的对应方法。核对方法体 Java token、规范化 DEX、mapping 身份，以及 JADX/Androguard 独立得到的显式内部调用边。
5. 将完整调用图折叠为强连通分量，对包含循环的整张有向图计算可达实现指纹。末端方法变化会沿任意长度的静态调用链传播到上游；不设路径深度截断。缺少源码或调用边证据也会向上游传播，不能把未知链当作相同。

`max_findings_per_dimension` 与 `max_source_evidence` 仅控制摘要、源码实例展示。即使设为 0，也会执行全量反编译、配对核验和明细写入。关键方法优先展示自有方法中的证据分歧、调用链变化、不可核验情况，再按指令权重排序；源码证据使用完整签名对应的方法体。

## mapping 依据

- `verified_provenance`：严格模式直接使用已核验并固定的 mapping 原始字节快照；不会在核验中重新读取可变构建目录。显式提供的文件若与快照不同则报错。
- `embedded`：mapping 来自当前 AAB 的 `BUNDLE-METADATA/`，报告保存条目名与 SHA-256。存在多个候选时不擅自选择。
- `external`：来自 `--left-mapping` / `--right-mapping`。报告保存文件路径、原始 SHA-256 和运行时方法命中率，归属为 `user_declared`。方法命中不能证明它来自本次构建。
- `absent` / `invalid` / `ambiguous`：没有可确认的 mapping；仍进行 DEX 与源码核验，但完整核验状态保留缺口。

源码保留 JADX 的输出名称，R8 用于独立身份交叉核验，不通过盲目替换标识符把不同实现变为相同。mapping 元数据扩展和原始内容保存在压缩副本中；解析结论限于已处理的类/成员身份。R8 内联、参数优化、类合并、后续加固和源码结构重写均可能降低唯一映射覆盖率。

## 结果与比例

`deep_verification.sides` 分别报告 DEX 方法数量、成功恢复方法数量、按已知 DEX 指令量计算的覆盖率、源码解析状态、mapping 覆盖、调用边分歧以及可覆盖的完整静态调用链方法数量。DEX 分母未知时不输出指令覆盖比例。

| 配对结论 | 含义 |
|---|---|
| `corroborated_static_agreement` | 方法源码 token、规范化 DEX 和已覆盖静态调用链均一致 |
| `corroborated_difference` | 源码和 DEX 都存在特征差异 |
| `call_chain_difference` | 本方法证据一致，但间接调用的实现或关系不同 |
| `review_required` | mapping、源码/DEX 或独立调用图间有分歧，需要复核 |
| `partial_agreement` | 本方法证据一致，但间接调用链有缺口 |
| `unavailable` | 方法源码或 DEX 不可用，不可形成交叉结论 |

六项主分依旧衡量规范化静态内容。代码维度的 `metrics.deep_verification` 显示该维度全部匹配对的核验状态，不把反编译失败当作 0 分，也不把相同源码当作运行时等价证明。原始身份对应关系与内容最大权重匹配可能不同，诊断同时展示两者，配对数量不能相加或作为新综合分。未配对方法仍在两侧全量方法清单中。

所有源文件被尝试反编译，不意味着所有方法均可还原。`partial` 是明确的覆盖状态；`complete` 也只针对已定义的静态证据。虚调用的实际分派、反射、JNI、动态加载和运行时数据没有被穷尽。Java token 比较忽略空白和注释，保留标识符、操作符、字面量和顺序；不同反编译形式可能导致分歧，需要沿证据复核。

## 输出与重现

```text
evidence/deep/
├── comparisons.jsonl             # 全部配对，含主分匹配所属维度
├── method-001.txt                # 关键方法的双方完整实现
├── left/
│   ├── sources.zip               # 全模块 Java、JSON 源码及 JADX 调用图
│   ├── jadx-logs.zip             # 工具原始诊断（运行信息，不要求字节重现）
│   ├── mapping.txt.gz            # 实际采用的 mapping 原始内容（存在时）
│   ├── methods.jsonl             # 每个 DEX 方法的解析、映射及调用链状态
│   └── graph.json                # DEX 与 JADX 的完整显式内部调用图
└── right/                       # 与 left 对称
```

`deep-v1/` 独立缓存包含输入 SHA-256、核验器代码、JADX release 与实际可执行文件/JAR 哈希、JVM 版本、平台及运行配置。源文件归档和索引校验后才复用；缓存损坏会重建。完成但含反编译错误的部分输出可以缓存，并继续保留错误；超时或启动失败会在下一次运行重试。`--no-cache` 同时关闭画像和 JADX 缓存。运行耗时、工具日志与缓存命中不参与稳定 `analysis.json` / Markdown。

源码归档仅规范化诊断注释和明确的 JADX 失败堆栈中的临时输入路径；Java 字符串字面量、DEX 偏移和错误状态保留。JVM 使用 `-XX:-OmitStackTraceInFastThrow` 与 `-XX:-ShowCodeDetailsInExceptionMessages`，避免同一异常因执行次数不同而省略堆栈或改变空指针附加信息。这些选项纳入缓存身份和报告元数据，工具日志仍独立保留。

默认每次 JADX 调用最大堆为 `4g`，超时为 1800 秒；Java 和 JSON 是两次全量导出。深度核验固定单线程并使用 `--no-finally`：实包重复导出定位到 finally 区域提取使极少数方法的恢复结果波动。禁用这项重构后，异常处理保留为显式 try/catch，不删除真实异常边；不能把反编译器波动当作输入差异。可通过 TOML 的 `java_max_heap`、`subprocess_timeout_seconds` 调整内存和超时；`--jobs` 保留用于 legacy，不改变深度核验的固定输出选项。首次运行比 0.3.0 更耗时和磁盘空间，后续复用全量源码缓存。

只在需要显式关闭时使用 `--no-deep-verification` 或 TOML `deep_verification = false`，报告会标明 `disabled`。跳过工具/DEX 会标明 `unavailable`。低层 `v2.compare_profiles` 只比较已有画像，标明 `not_run`；完整集成应使用 CLI 或 `cli.execute_compare(..., engine_version="v2", mode="heuristic")`。旧 Python 调用默认和 `--mode legacy` 仍走 v1/v3，不启动这套默认深度核验。
