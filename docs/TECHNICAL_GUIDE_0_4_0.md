# AAB Compare 0.4.0 技术设计与结果解读

本文适用于 `aab-compare 0.4.0` 的默认 v2 引擎和 Schema v5。2026-12-04 补充了逐文件 SHA-256 规则。Nearish 实例沿用 2026-10-14 保存的验证数据。

## 1. 两个比例分别回答什么

| 输出 | 回答的问题 | 计量范围 | JSON 位置 |
|---|---|---|---|
| 自有内容相似度 | 按当前归属规则确定的应用内容，其规范化静态特征有多相似？ | 业务代码、其他资源、图片、非图片 Assets / Java 资源、Manifest | `overall_similarity` |
| 全包产物相似度 | 两个 AAB 的全部解压文件内容，有多少相同分块？ | 自有内容、公共 SDK、Native、未知二进制、构建元数据、签名文件 | `artifact_comparison.similarity` |

两项都使用 0–100 的百分数，但分母和含义不同，不能再把它们平均成第三个总分。自有内容采用逻辑对象及指令特征；全包产物采用实际解压字节量。长方法仍独立展示，但已经属于业务代码，不能重复加权。

“自有”始终需要结合 `ownership.strategy` 解读。`heuristic_aab` 表示包名、路径和 Manifest 等启发式归属；`strict_provenance` 表示经过核验的构建输入归属。二者都独立展示无法确认的对象。公共 SDK 不进入自有主分，但仍进入全包画像、字节比较和 JADX 核验。

默认同时执行 JADX 全量源码交叉核验。源码恢复覆盖率、mapping 依据和调用链分歧作为独立证据，不能把反编译失败直接折算成内容不同，也不能用高相似度替代运行时验证。

## 2. 版本与兼容关系

| 层次 | 当前值 | 作用 |
|---|---|---|
| 安装包版本 | `0.4.0` | CLI、依赖和发布产物版本 |
| 默认内容规则 | `content-v2.1` | 类型化解析、归属、匹配和静态核验 |
| 自有内容融合规则 | `owned-weighted-v1` | 五项互斥内容的权重、估算及范围 |
| 全包分块规则 | `artifact-chunks-v1` | 所有解压文件的分块与计量 |
| 逐文件 SHA-256 规则 | `file-sha256-v1` | 完整文件配对、匹配率与逐条路径证据 |
| 默认报告 | Schema v5 | 六项维度、两项比例、源码核验、产物诊断和清单 |
| 历史兼容入口 | `--mode legacy`，Schema v3 | 原 v1 八维算法、权重和等级 |

0.3.0 引入 v2 完整静态分析及 Schema v4；0.4.0 增加默认 JADX 深度核验，后续综合计分扩展使用 Schema v5。v5 中 `aggregate` 仍为 `null`，新自有内容分写入 `overall_similarity`，不复用 legacy 的综合分。

默认 CLI 计算 `artifact_comparison.similarity` 和 `artifact_comparison.file_sha256`。两项在 v5 Schema 中均为可选，缺失表示该次比较未计算此项。低层 `v2.runner.compare_profiles` 能使用画像中的文件哈希完成逐文件比较，分块比例需要完整 CLI 读取 AAB 或其分块缓存。旧 Python 入口 `cli.execute_compare` 默认使用 v1，新 Python 集成须显式选择 `engine_version="v2"` 和适用模式。

新旧规则的分数不能直接横向比较。做版本趋势分析时，应固定输入、规则、工具版本、归属证据和配置，或用新规则重新分析历史样本。

## 3. 安装、比较与归属模式

运行环境为 Python 3.11+、Java 17+ 和 uv。分析在本机完成；Python 依赖和固定外部工具需要提前安装，首次安装可能访问网络。

```bash
uv sync --extra dev --python 3.11
uv run aab-compare tools install --tool-dir .aab-compare-cache/tools

uv run aab-compare A.aab B.aab \
  --tool-dir .aab-compare-cache/tools \
  --cache-dir .aab-compare-cache/profiles \
  --offline \
  -o output/a-vs-b
```

`--offline` 禁止分析工具下载，不替代 Python 环境安装。首次运行会读取完整文件、解析所有模块并导出全部 DEX 源码；重复运行复用缓存。普通双 AAB 比较读取现有产物，不执行 Gradle。

| 模式 | 归属行为 | 适用场景 |
|---|---|---|
| `auto`，默认 | 查找并重新核验本机 registry 中的严格证据；找不到或失效时转启发式 | 日常双文件比较 |
| `heuristic` | 强制使用 AAB 启发式规则 | 只有最终 AAB，或明确需要相同启发式口径 |
| `owned` | 使用指定 ownership 配置和有效 provenance lock；证据不符合要求时报错 | 需要以自有源码和构建记录确定范围 |
| `legacy` | 运行原 v1 算法，输出 v3 | 复现历史结果 |

严格模式先从 [ownership 示例](../ownership.example.toml) 配置两个项目的源码根、variant、最终 AAB 和批准的生成内容，再执行：

```bash
uv run aab-compare prepare my-projects.ownership.toml
uv run aab-compare A.aab B.aab \
  --mode owned --ownership-config my-projects.ownership.toml \
  --offline -o output/owned-comparison
```

`prepare` 只执行配置中明确写出的 `prepare_task`；未配置的一侧核验现有产物。严格比较在临时快照中固定 AAB、mapping、资源合并记录和源码输入，避免分析期间读取到另一次构建的文件。registry 仅用于发现配置，不是归属证明。具体字段和锁文件约束见 [使用说明](USAGE.md)。

若最终 AAB 不含 R8 mapping，可明确提供各侧文件：

```bash
uv run aab-compare A.aab B.aab --offline \
  --left-mapping A-mapping.txt --right-mapping B-mapping.txt \
  -o output/with-mapping
```

外部 mapping 会记录路径、SHA-256 和实际方法命中情况，标记为用户声明；方法命中不能证明其构建来源。严格模式以已验证快照为准，冲突的外部 mapping 会被拒绝。

## 4. 从输入到报告的处理过程

```mermaid
flowchart TD
    A[两侧 AAB 与可选 provenance] --> B[归档校验与完整文件清单]
    B --> C[类型化解析和原始画像缓存]
    C --> D[按当前证据投影归属]
    D --> E[双向候选与最大权重匹配]
    E --> F[六项内容结果与自有内容比例]
    C --> G[文件变化和 ELF 等产物诊断]
    B --> H[完整解压内容分块与全包比例]
    E --> I[JADX 源码、R8 mapping 与调用链交叉核验]
    F --> J[同一结果对象生成 JSON 和 Markdown]
    G --> J
    H --> J
    I --> J
```

首先拒绝非法 ZIP 路径、符号链接、重复条目和超出限制的归档，要求存在 base Manifest。每个文件条目进入 inventory，即使格式未知、无法解析或不参与主分也保留记录。

原始画像与归属分离：同一解析结果可以在当前 provenance 或启发式规则下重新投影。全包分块另外顺序读取全部解压内容，使用独立缓存。源码核验复用已建立的方法关系，并补充全包可唯一对应的方法。

## 5. 每种 AAB 内容如何处理

| 内容 | 当前比较规则 | 计分去向与边界 |
|---|---|---|
| DEX 方法 | 规范化寄存器和编码宽度，保留运算、条件、类型、常量、调用目标；提取真实跳转、switch 和异常边 | 业务代码；长方法为其中子集。空特征不自动匹配满分 |
| `resources.pb` | 固定 AAPT protobuf，解析 string、style、array、plurals、数值、颜色与引用；保留模块、类型和配置 | 其他资源；图片引用转入图片逻辑项。未知字段导致部分解析 |
| 编译 XML / Vector | 命名空间、树结构、类型化属性值及可解析引用 | 其他资源；只有规范化内容一致才视为该逻辑项一致 |
| `res/`、Assets、`root/` 位图 | EXIF、ICC 到 sRGB、RGBA、透明像素、动画顺序/时长/循环、Nine-patch 信息 | 图片维度；感知哈希筛选后仍需颜色和透明度检验 |
| 最终 Manifest | 完整树、父子身份、属性、组件、权限、SDK、深链、queries、provider、meta-data 和交付声明 | 自有可归属节点进入 Manifest；最终全树保留产物诊断 |
| 非图片 Assets、`root/` Java 资源 | JSON、XML、properties、文本使用各自的规范化规则 | Assets 维度；不把所有可打印字符串当成完整语义 |
| Native ELF | 头、加载段、可执行和数据节、导入导出、依赖、重定位、对齐、调试、Build ID、尾部 | 全包字节和结构诊断；暂不提供 Native 自有语义分 |
| 模块和交付配置 | BundleConfig、native/assets targeting、运行时 SDK 配置和模块 Manifest | 全包诊断；保留模块、ABI、语言、密度、纹理和交付变化 |
| 依赖、构建和签名 | 可解析坐标、版本标记、mapping 类/成员与编译器信息、签名清单和证书指纹 | 声明与解析证据单列；不计入自有主分，字节计入全包 |
| 字体、音视频、模型、未知二进制、baseline profile 正文 | 原始指纹、分块或可识别头部 | 保留清单及全包字节证据；不宣称已完成语义解析 |

JSON 忽略对象键顺序和格式性空白，但保留数组顺序、类型和真实值，拒绝静默覆盖重复键。XML 保留混合内容的有效空白；properties 解析转义和续行；普通文本仅规范化 BOM 和换行，不推断 JS、CSS、YAML 或 CSV 的语言语义。

资源 ID 只有在能解析为明确资源身份或内容时才规范化，无法解析的引用不统一改成通配符。模块和配置限定符参与分组，防止把不同语言、夜间模式或密度随意混配。同一底层文件可支持多个资源配置逻辑项，原始字节统计按文件去重。

严格归属区分自有源码、批准生成、公共依赖、工具生成和未知；启发式另记候选自有。未知内容仍会影响完整性，不能通过删除未知对象提高自有分数。Native 来源未被证明时显示未知，不再直接当作公共 SDK。

## 6. 自有内容的匹配与计算

### 6.1 单个对象的相似度

代码先合并结构规范化和具体类型/调用身份两路精确候选。相同特征可得到 1；不满足精确一致的较长方法使用下列内部特征比例。这些是**方法内部的比较系数**，与最终五个内容维度的权重不同。

| 方法特征 | 内部系数 |
|---|---:|
| 连续三个规范化指令构成的特征片段 | 55% |
| 控制流和异常处理边 | 25% |
| 调用特征 | 15% |
| 常量特征 | 5% |

各特征使用多重集合 Dice 比例；两侧都没有的特征不参与该方法分母，其余系数重新归一。结构通道与可用的具体身份通道取较高结果，近似结果上限低于 1，默认接受阈值为 `min_method_similarity = 0.70`。少于 `min_method_instructions = 12` 条指令的方法不做这种宽松近似，要求规范化实现、类上下文与调用方上下文一致。

图片先比较规范化全部帧的像素身份；不完全一致时，检查动画/Nine-patch、宽高比和 pHash 距离，再计算 32×32 预乘 RGBA 表示的 Gaussian SSIM。颜色与透明度分别检验，默认接受阈值为 0.90；近似通过不等于原始分辨率逐像素一致。非图片的类型化对象使用规范化精确相等，变化的逻辑项不因局部字段相同而直接获得满分。

### 6.2 一对一选择与分母

候选来自精确匹配及双向近似召回，MinHash 固定 seed 为 1；小候选桶可全量枚举。合并候选后，对等价对象分组并用带容量的二分图最大权重匹配求解，每个对象最多使用一次。固定排序和 A/B 规范方向，避免贪心顺序影响结果。最大权重只针对实际召回的候选图，不表示穷举了所有可能的语义等价实现。

令 `s(a,b)` 为 0–1 的对象相似度，`w` 为对象质量：代码用规范化指令数，其余维度用逻辑项数量。

```text
M_i = Σ matched(a,b) min(w_a, w_b) × s(a,b)
S_i = 200 × M_i / (W_Ai + W_Bi)
coverage_Ai = M_i / W_Ai
coverage_Bi = M_i / W_Bi
```

例如 A 有 10 个图片逻辑项，B 有 20 个，其中 10 对完全相同，则图片分为 `200 × 10 / 30 = 66.67%`，A 被覆盖 100%，B 被覆盖 50%。B 中重复增加相同图片也不能让 A 的同一项匹配两次。

双方确认没有适用内容时为 N/A；一侧确认没有、另一侧有可确定内容时为 0。解析失败、归属未知或候选截断时，最终维度 `score` 为 `null`，另列完整解析且归属明确部分的 `partial_score`。已知字段结果独立放在 `metrics.known_fields_comparison`；两者都不能冒充完整语义分数。

### 6.3 五个维度的最终权重

| 维度 | 默认权重 | 设计依据 |
|---|---:|---|
| 业务代码 | 60% | 实现、条件、调用与控制流是主要静态证据 |
| 其他资源 | 15% | 布局、类型化值、Vector 和配置描述界面与内容 |
| 图片 | 15% | 视觉内容提供独立证据，避免编码字节大小主导 |
| Assets / Java 资源 | 5% | 非图片结构化数据与文本提供补充证据 |
| Manifest | 5% | 组件、权限、深链等有价值，但模板重叠较常见 |

若某项双方均确认 N/A，移除该项并归一化剩余权重。未知维度不会被删除；配置为零则明确排除。长方法、公共 SDK、Native、构建信息和 JADX 不额外重复计权。

```text
I = 配置权重大于零且不为双方确认 N/A 的维度
effective_weight_i = 100 × configured_weight_i / Σ(i ∈ I) configured_weight_i
S_owned = Σ(i ∈ I) effective_weight_i × S_i / 100
```

五项配置必须为有限非负数且合计 100，可写小数。使用 [配置示例](../aab-compare.example.toml) 的 `[content_weights]`；legacy 的 `[weights]` 独立生效。

### 6.4 权重来源与估算状态

2026-10-14 查阅的公开方案包括 [JPlag](https://github.com/jplag/JPlag)、[FSquaDRA](https://github.com/zyrikby/FSquaDRA)、[FSquaDRA2](https://github.com/zyrikby/FSquaDRA2)、[SimiDroid](https://github.com/lilicoding/SimiDroid) 和 [LibScout](https://github.com/reddr/LibScout)。它们支持结构化代码、对称分母、资源分类、公共代码过滤和分层解释等原则；没有给出可直接用于这里的通用五项权重。

因此 `60/15/15/5/5` 是明确可配置的工程初始值，不是论文结论或数据集拟合的最优比例。逐来源的方法与限制见 [自有内容计分依据](OVERALL_SIMILARITY.md)。报告额外展示代码权重上下浮动 10 个百分点的敏感性。Native 密集、纯素材或 Web 内容占主导的应用尤其需要结合范围和配置解读。

| 综合状态 | 点分数字段 | 含义 |
|---|---|---|
| `complete` | `score` | 所有有效维度都有完整分数 |
| `estimated` | `estimated_score`；`score = null` | 有部分解析维度，但每个有效维度都有可用点估计 |
| `indeterminate` | 两者都为 `null` | 至少一个有效维度没有充分证据可作点估计 |
| `not_applicable` | 两者都为 `null` | 没有适用且权重大于零的内容 |

估算优先使用部分 protobuf 的已知字段结果；否则只在完整分母已知且已有解析内容时使用子集外推。归属未知、候选截断或无证据不能按这种方式填分。估算假设已解析部分能代表缺失内容，可能有选择偏差，并且不会改变原维度的 incomplete 状态。

`complete_weight`、`estimated_weight`、`missing_weight` 是有效权重占比，不是准确率或解析覆盖率。上下界按维度的可用范围加权；分母无法确定的维度使用整个 0–100% 域。范围以当前归属和规则为条件，不是统计置信区间。

## 7. 全包分块与逐文件 SHA-256

### 7.1 分块字节比例

分块对象是每个 ZIP 文件条目的**解压字节序列**。固定 Gear64 内容边界算法：最小块 2,048 字节，最大块 32,768 字节，边界掩码 8,191；末尾保留剩余块。完整 SHA-256 加块长度用于识别相同分块。

分块只在同一“模块 / 内容类别 / Native ABI”内匹配；同桶重复块按出现次数取交集，块顺序不参与。所有文件均计数，空文件权重为零。

```text
M = Σ chunk_length × min(count_A, count_B)
S_artifact = 200 × M / (payload_bytes_A + payload_bytes_B)
coverage_A = M / payload_bytes_A
coverage_B = M / payload_bytes_B
```

这里直接以字节量为自然权重，不再设代码、Native 或元数据的类别比例。每类分母和分数在 `categories` 中列出，便于解释大型文件的影响。仅一侧零分母时总分为 0，该侧覆盖率为 null；双方零分母时结果 N/A。

范围包括 mapping、公共依赖、签名和未知二进制；ZIP 目录头、压缩编码、顺序、注释和文件名不进入内容分母，它们通过既有打包诊断和路径清单表达。相同解压内容重新压缩时，该分数保持 100%；跨模块或跨类别移动文件会改变分块所属组，可能改变分数。

内容边界有助于在插入或追加后重新匹配主体，但局部修改也可能使整个块失配；尾部追加会改变原来的尾块。因此该比例不是最小字节编辑距离，也不是精确未修改字节占比。100% 仅表示同组分块多重集合一致，不能推出文件组织、顺序或整个 AAB 字节完全相同；完整一致仍查看 AAB SHA-256。

`status = complete` 表示全部文件字节已读取、长度已核对并计入分母，不能提升语义解析或源码核验状态。读取失败或输入哈希变化会终止此次比较，不生成伪完整分数。更完整的缓存和边界说明见 [全包产物规则](ARTIFACT_SIMILARITY.md)。

### 7.2 如何复算逐文件匹配率

例如 A 有 3 个文件，B 有 4 个，其中一对同路径同内容、一对改名同内容、一对同路径内容修改，B 还新增一个文件。此时 `matched_files = 2`，匹配率为 `200 × 2 / (3 + 4) = 57.142857%`。大文件与空文件各计一个条目。报告按两位小数显示为 57.14%。每对文件的原始路径和哈希可在 `evidence/file-sha256.jsonl` 逐行核对。[逐文件规则与边界](ARTIFACT_SIMILARITY.md#文件-sha-256-规则)

## 8. 默认 JADX 深度交叉核验

### 8.1 核验范围与执行方式

固定使用 JADX 1.5.6。按模块输入全部 DEX，分别执行完整 Java 与官方 JSON 源码导出，并提取内部调用图；不按 Top 证据数量筛选类，公共依赖也进入全量导出。

方法通过原始类名和完整签名关联，重载、内部类、模块分别记录。R8 按类、参数、返回类型及数组原型关联实际 DEX 方法；只把唯一关系用于身份对齐。内联、类合并、原型变化或后续加固造成的歧义单列。

对所有主分代码匹配对以及全包唯一身份对应关系，交叉比较：

1. Java token：忽略注释和格式，保留标识符、字面量、操作符和顺序。
2. 规范化 DEX 指令、控制流和调用特征。
3. R8 原始身份及映射依据。
4. JADX 与 Androguard 独立提取的显式内部调用边。
5. 沿整个静态调用图可达的实现与覆盖状态。

完整调用图折叠为强连通分量处理递归和循环，再传播可达实现指纹。链末端的方法变化或证据缺失会传到上游，不设路径深度截断。这里的完整指已提取的静态显式关系；反射、虚调用实际分派、JNI、动态加载及运行时输入不在穷尽证明范围内。

### 8.2 mapping 和方法结论

| mapping 来源 | 可支持的结论 |
|---|---|
| `verified_provenance` | 使用与严格输入绑定的原始字节快照 |
| `embedded` | 来自当前 AAB 的明确条目，保存条目名和哈希 |
| `external` | 用户指定文件，保存哈希并核验实际方法命中，不能单独证明构建来源 |
| `absent` / `invalid` / `ambiguous` | 保留缺口，继续可用的 DEX / 源码核验 |

| 方法配对状态 | 解读 |
|---|---|
| `corroborated_static_agreement` | 源码、DEX 与可覆盖静态调用链均一致 |
| `corroborated_difference` | 源码和 DEX 都发现特征差异 |
| `call_chain_difference` | 本方法一致，间接调用实现或关系不同 |
| `review_required` | 源码、DEX、mapping 或独立调用图有分歧 |
| `partial_agreement` | 本方法证据一致，但调用链覆盖不完整 |
| `unavailable` | 缺少可用源码或 DEX，无法交叉核验 |

全量尝试不保证全部方法恢复。JADX 省略的方法、错误方法和未配对方法均保留记录。原始身份配对与内容最佳匹配可能不同，数量不能相加当作分母，也不进入两项比例的额外权重。

### 8.3 可重现性与资源消耗

深度核验固定单线程和 `--no-finally`，保留显式 try/catch；实包验证中发现的 finally 重构波动已通过固定选项处理。JVM 固定异常输出选项，源码归档仅规范化明确的诊断路径，真实字符串、DEX 偏移和错误状态保留。

默认每次 JADX 调用最大堆 `4g`、超时 1800 秒；Java 和 JSON 为两次全量导出，时间不是整个比较任务的统一上限。`--jobs` 仅影响 legacy，不改变深度核验固定单线程行为。首次分析需要额外时间和磁盘；源码和逐方法证据由后续缓存复用。

`--no-deep-verification` 或 `deep_verification = false` 会明确标记 disabled，不影响两项静态比例的计算。没有 DEX 时为 not_applicable；低层仅画像比较为 not_run。更多证据格式及失败处理见 [深度核验说明](DEEP_VERIFICATION.md)。

## 9. 报告字段、证据与消费者契约

```text
output/a-vs-b/
├── report.md
├── data/
│   ├── analysis.json
│   └── schema.json
├── evidence/
│   ├── file-sha256.jsonl
│   ├── business_code/、long_methods/、images/ 等摘要
│   └── deep/
│       ├── comparisons.jsonl
│       ├── method-001.txt 等关键实现
│       ├── left/  sources.zip、methods.jsonl、graph.json、jadx-logs.zip
│       └── right/ 与 left 对称；存在 mapping 时保留 mapping.txt.gz
└── logs/run.json
```

关键 JSON 字段：

| 字段 | 消费要求 |
|---|---|
| `schema_version` / `rule_version` | 先确认接口和算法版本 |
| `overall_similarity` | 按 status 选择 score 或 estimated_score；不得把 null 转成 0 |
| `artifact_comparison.similarity` | 读取全包比例、字节分母、类别和限制；旧 v5 缺字段时显示未计算 |
| `artifact_comparison.file_sha256` | `left_files`、`right_files` 为两侧文件数，`matched_files` 为完整哈希相同的配对数，`score` 为文件匹配率，`entries` 与 JSONL 明细逐条对应 |
| `dimensions` | 六项内容结果及分母、部分结果、解析覆盖、归属和匹配证据 |
| `deep_verification` | 独立读取整体状态、两侧覆盖、映射、配对结论和调用链证据 |
| `inventory.left/right` | 每个文件的路径、模块、类别、字节数、哈希、解析器、状态、原因、归属和计分去向 |
| `ownership` / `diagnostics` | 查看归属策略、模式选择和解析诊断 |
| `config_snapshot` | 记录本次阈值、权重及配置 |
| `aggregate` | 新版固定为 null；只在 legacy 使用旧含义 |

以下节选来自 Nearish 历史报告，该次比较早于逐文件 SHA-256 规则。做完整 Schema 校验时使用原报告的 `data/analysis.json`。

```json
{
  "schema_version": 5,
  "rule_version": "content-v2.1",
  "aggregate": null,
  "overall_similarity": {
    "rule_version": "owned-weighted-v1",
    "status": "estimated",
    "score": null,
    "estimated_score": 50.413726,
    "complete_weight": 80.0,
    "estimated_weight": 20.0,
    "minimum_score": 34.261707,
    "maximum_score": 50.868849
  },
  "artifact_comparison": {
    "similarity": {
      "rule_version": "artifact-chunks-v1",
      "status": "complete",
      "score": 43.862645,
      "left_bytes": 186567744,
      "right_bytes": 97617264,
      "matched_bytes": 62325531
    }
  },
  "deep_verification": {"status": "partial"}
}
```

Markdown 与 JSON 由同一结果对象生成；展示上限不限制计分或逐方法核验。`logs/run.json` 和 JADX 原始日志属于运行诊断，不要求字节重现。比较缓存和无缓存结果时，应固定输入路径和所有配置，分别检查稳定报告与运行日志。

## 10. Nearish OFF / ON 实例

本节为 2026-10-14 验证记录，输入是独立 OFF、最终 ON 和 OFF-repeat。源码与六项内容证据来自此前已完成的全量分析；增加双比例时重新读取 AAB 做分块，并复用相同输入的源码核验，不重新运行 Gradle 或 JADX。

| 比较 | 自有内容 | 全包产物 |
|---|---:|---:|
| OFF / ON | 50.413726%（估算） | 43.862645% |
| ON / OFF | 50.413726%（估算） | 43.862645% |
| OFF / ON 缓存复算 | 50.413726%（估算） | 43.862645% |
| OFF / OFF-repeat | 100%（估算） | 100% |

自有内容的贡献如下，长方法 16.731511% 仅作为代码子集明细，不再次计入：

| 维度 | 权重 | 采用相似度 | 综合贡献（百分点） | 状态 |
|---|---:|---:|---:|---|
| 业务代码 | 60% | 21.427118% | 12.856271 | 完整维度 |
| 其他资源 | 15% | 96.965841% | 14.544876 | 已知字段估算 |
| 图片 | 15% | 87.222222% | 13.083333 | 完整维度 |
| Assets / Java 资源 | 5% | 100% | 5.000000 | 已解析子集外推 |
| Manifest | 5% | 98.584906% | 4.929245 | 完整维度 |

完整维度占有效权重 80%，估算占 20%。按当前规则的保守范围为 34.261707%–50.868849%。代码权重调整为 50% / 60% / 70%，其余适用项保持相对比例时，估算分别为 57.660377% / 50.413726% / 43.167074%。这些是权重敏感性结果，没有用这组样本拟合权重或证明通用准确率。

全包读取 OFF 的 2,658 个文件和 ON 的 3,065 个文件，分母为 186,567,744 / 97,617,264 解压字节，相同分块为 62,325,531 字节：

```text
200 × 62,325,531 / (186,567,744 + 97,617,264) = 43.862645%
```

A / B 双向分块覆盖为 33.406381% / 63.846832%。构建元数据由 97,579,379 字节变为 773,166 字节，显著影响全包分母；业务代码的自有权重不受这类文件大小支配。

全部 32 个 Native 库各追加 65 字节，完整原文件前缀保留，加载内容一致。Native 分块相似度为 99.440641%；由于原尾块失配，它不能解释成精确未修改字节比例。文件 SHA 变化、加载内容相同和分块高度重合可以同时成立。

JADX 核验保持 partial：OFF / ON 可读方法为 111,090 / 100,062，DEX 方法为 121,658 / 109,833，指令覆盖约 94.52% / 94.46%。OFF mapping 来自产物内嵌内容；ON 使用显式提供的外部 mapping，仍标记 user_declared。OFF-repeat 与 OFF 字节完全相同也不会使不支持的语义内容变成已解析，因此自有 100% 继续保留估算标记。

完整输入哈希、源码归档哈希、覆盖和各次验证见 [JADX 验证记录](VERIFICATION_0_4_0.md)、[综合分验证](VERIFICATION_OVERALL.md) 和 [双比例验证](VERIFICATION_DUAL_SIMILARITY.md)。本机正式报告在 `output/dual-similarity/nearish-off-on/`，原始 AAB、反编译源码、报告和缓存不随 Git 仓库分发。

## 11. 缓存、预算与失败处理

| 缓存 | 身份包含的主要信息 | 复用规则 |
|---|---|---|
| `v2/` | AAB 哈希、画像/规则/Schema、解析器代码、运行库版本、解析配置、DEX 能力 | 只存原始画像，每次按当前归属重新投影；改变融合权重可复用 |
| `deep-v1/` | AAB 哈希、核验器、JADX release 与实际程序/JAR、JVM、平台和选项 | 校验源码归档和索引后复用；超时或启动失败下次重试 |
| `artifact-v1/` | AAB 哈希、分块规则、实现及分类器哈希、归档限制 | 校验缓存摘要，损坏则重算，原子写入 |

新旧画像缓存隔离。`--no-cache` 关闭上述读取和写入；复算不会因 Top 证据数变化改变实际分数。输入读取前后核对哈希，严格模式还核对锁定快照。

默认保护预算包括 4 GiB 输入、16 GiB 总解压量、2 GiB 单条目、200,000 个条目和 200 倍压缩比；可通过 `[archive_limits]` 配置。图片最多 256 帧、总解码像素一亿。方法大桶近似召回每项最多 256 个候选，总候选边上限一百万；触顶或求解异常会标记不完整，不静默把部分计算当最终分。候选近似召回本身也不构成穷尽语义匹配保证。

| CLI 退出码 | 含义 |
|---:|---|
| 0 | 报告生成完成；仍需读取估算、partial 和归属状态 |
| 2 | 输入、配置、provenance 或输出目录错误 |
| 3 | 外部工具安装或校验失败 |
| 4 | DEX 核心解析失败，或 JADX 超时、启动失败、未恢复任何方法等核心导出失败 |
| 5 | 未预期内部错误 |

JADX 自身退出码 3 表示完成但存在方法错误，可保存部分输出；它不等于本工具的退出码 3。部分方法省略或反编译失败仍在报告中显示 partial。不要仅凭 CLI 返回 0 判定全部语义或源码核验通过。

直接双文件入口只刷新带有合法 `.aab-compare-output` 标记的受管理输出目录；未知目录、符号链接等会被拒绝。保留旧结果时指定新的 `-o` 路径。

## 12. 实现位置与验证证据

| 模块 | 职责 |
|---|---|
| [cli.py](../src/aab_compare/cli.py)、[config.py](../src/aab_compare/config.py) | CLI 模式、默认核验、配置校验和退出码 |
| [runner.py](../src/aab_compare/v2/runner.py)、[model.py](../src/aab_compare/v2/model.py) | 原始画像缓存、归属投影、完整比较流程 |
| [extract.py](../src/aab_compare/v2/extract.py) | 全文件清单、分类、解析器调度 |
| [dex.py](../src/aab_compare/v2/dex.py)、[resources.py](../src/aab_compare/v2/resources.py)、[images.py](../src/aab_compare/v2/images.py)、[formats.py](../src/aab_compare/v2/formats.py) | DEX、资源、图片、结构化文本及 ELF 等格式 |
| [proto.py](../src/aab_compare/v2/proto.py)、[protos](../src/aab_compare/v2/protos/README.md) | 固定官方 schema、来源和 descriptor 校验 |
| [ownership.py](../src/aab_compare/v2/ownership.py) | 自有、批准生成、公共、工具生成及未知归属 |
| [matching.py](../src/aab_compare/v2/matching.py)、[scoring.py](../src/aab_compare/v2/scoring.py) | 对象相似度、一对一匹配、分母、综合权重与估算 |
| [artifact.py](../src/aab_compare/v2/artifact.py)、[artifact_similarity.py](../src/aab_compare/v2/artifact_similarity.py) | 文件/ELF 诊断、全包分块和独立缓存 |
| [deep.py](../src/aab_compare/v2/deep.py)、[deep_jadx.py](../src/aab_compare/v2/deep_jadx.py)、[deep_mapping.py](../src/aab_compare/v2/deep_mapping.py) | 源码导出、方法对齐、mapping 和完整静态调用链 |
| [schema.py](../src/aab_compare/v2/schema.py)、[report.py](../src/aab_compare/v2/report.py) | JSON 契约及双比例 Markdown 报告 |

固定协议来源为 [Android AAB 格式](https://developer.android.com/guide/app-bundle/app-bundle-format) 和 [Bundletool 1.18.3](https://github.com/google/bundletool/tree/1.18.3/src/main/proto)。仓库保留 schema 原文、许可证、生成 descriptor 和 [来源哈希清单](../src/aab_compare/v2/protos/sources.json)，分析时不下载协议，也不依赖现场 protoc。

已记录的验证分阶段进行，不能把它们相加声称当前仓库拥有同等数量的常驻测试：

| 阶段 | 验证记录 | 主要覆盖 |
|---|---|---|
| v2 完整内容引擎 | [VERIFICATION_V2](VERIFICATION_V2.md) | 重编码、改色、DEX 条件、资源 ID、模块/配置、解析失败和对称性 |
| 0.4.0 深度核验 | [VERIFICATION_0_4_0](VERIFICATION_0_4_0.md)，258 项 | 含 34 项临时测试；真实 javac → D8 → JADX、mapping、递归及长链、缓存和实包重现 |
| 自有内容融合 | [VERIFICATION_OVERALL](VERIFICATION_OVERALL.md)，250 项 | 含 26 项临时测试；权重、N/A、估算、范围、Schema 和真实样本复算 |
| 双比例 | [VERIFICATION_DUAL_SIMILARITY](VERIFICATION_DUAL_SIMILARITY.md)，237 项 | 含 13 项临时测试；分块、重复计量、隔离、缓存、对称性和安装包 |
| 逐文件 SHA-256 | 2026-12-04，双向 CLI 样例 | 3 个与 4 个文件中匹配 2 对，两个方向均为 57.142857%。JSONL 与 JSON 明细逐条一致，4 份历史 v5 报告通过新 Schema 校验 |

上述各轮临时测试及支持文件按项目要求在记录结果后删除。原有 9 个测试文件、224 项测试保留；生产编译、Ruff、Mypy、打包及安装检查的实际结果记在相应验证记录中。新增规则回归时应继续覆盖受控反例，并区分源码静态证据、产物证据和设备运行证据。

需要判断改动是否影响实际业务时，应沿关键方法分歧、资源和 Manifest 差异继续做针对性设备测试。当前两项比例及源码核验都不证明运行时、网络、支付、性能或发布结果；签名证书指纹也不等于签名有效性校验。
