# 自有内容综合相似度

本规则在 0.4.0 的完整静态分析与默认 JADX 交叉核验之上，增加一个可解释的综合比例。它回答“按当前归属规则确定的应用内容，有多少规范化特征相似”，不回答作者是否抄袭、运行时行为是否等价，也不是任何应用商店的判定概率。

报告同时显示独立的 [全包产物相似度](ARTIFACT_SIMILARITY.md)，后者计量所有解压文件的内容分块。本文的五项权重只控制自有内容比例，公共 SDK、Native 或构建文件的字节量不会改变它。

## 公开方案与采用的原则

以下是一手开源资料，检索于 2026-10-14。没有发现可直接作为本项目五个内容维度权重的通用实证比例。

| 来源 | 实际方法 | 本项目采用的原则 | 不能由该来源推出的结论 |
|---|---|---|---|
| [JPlag](https://github.com/jplag/JPlag)，[similarity 实现](https://github.com/jplag/JPlag/blob/main/core/src/main/java/de/jplag/JPlagComparison.java) | 结构化 token 匹配；匹配 token 总量除以两侧比较分母之和；支持排除 base code | 代码结构优先、对称分母、公共基础代码单独处理 | 它没有给出 Android 图片、资源和 Manifest 的固定权重 |
| [FSquaDRA](https://github.com/zyrikby/FSquaDRA)；DBSec 2014，*Fast Detection of Repackaged Applications* | 使用 APK 文件摘要集合的 Jaccard 相似度；证书是否相同单列 | 非代码资源能提供重打包识别证据，签名与内容分开 | 文件摘要相同不等于语义比较，无法直接处理同图重编码 |
| [FSquaDRA2](https://github.com/zyrikby/FSquaDRA2)；NordSec 2016，*Evaluation of Resource-based App Repackaging Detection in Android* | [metrics.py](https://github.com/zyrikby/FSquaDRA2/blob/master/metrics.py) 实现 Dice、Jaccard、Cosine 等；[resource_score_extractor.py](https://github.com/zyrikby/FSquaDRA2/blob/master/resource_score_extractor.py) 按资源类别分别输出指标 | 资源需要分类；相似系数、粒度和内容类别必须明确 | 多种相似系数的比较不是跨维度融合权重的证明 |
| [SimiDroid](https://github.com/lilicoding/SimiDroid)；TrustCom 2017，*Identifying and Explaining Similarities in Android Apps* | [配置](https://github.com/lilicoding/SimiDroid/blob/master/simidroid_config.xml) 提供 METHOD、COMPONENT、RESOURCE 层级 | 综合结果仍需保留方法、组件和资源解释 | 多层比较本身不能证明某个固定比例最优 |
| [LibScout](https://github.com/reddr/LibScout) | 基于原始库 JAR/AAR 画像识别 Android 第三方库及版本 | 排除共享 SDK 对应用自有相似度的抬升 | 本项目的启发式 SDK 过滤并不因此拥有 LibScout 的识别保证 |

这些资料支持比较哪些证据以及如何定义分母。它们不提供这里的 `60/15/15/5/5`。检测阈值、最短 token 长度、召回参数和相似系数内部权重也不能当作本项目的跨维度权重。

## 默认权重的推导与适用范围

对于“自有内容整体相似度”，将业务实现作为主要证据，给予 60%；剩余 40% 表达界面内容、数据及声明。资源和图片各占 15%，让布局、值、Vector 和位图拥有独立份额；非图片 Assets 和 Manifest 各占 5%。这是工程先验：在没有跨应用标注样本的条件下，选择清晰、可调整且不会被公共 SDK 或文件体积主导的比例。

| 维度 | 默认权重 | 原因 |
|---|---:|---|
| 业务代码 | 60% | 业务实现、条件、常量、控制流与调用关系是主要证据；通常比包名和打包元数据更能描述实现复用 |
| 其他资源 | 15% | 类型化资源值、布局、Vector、配置和引用体现界面与内容 |
| 图片 | 15% | 视觉内容能跨混淆保留；使用含颜色、透明度的规则，避免压缩字节差异主导 |
| Assets / Java 资源 | 5% | 非图片 JSON、文本等补充应用数据；图片已经移到图片维度 |
| Manifest | 5% | 组件、深链、权限与交付声明有价值，但公共模板和配置重叠较常见 |
| 长方法 | 不单独计权 | 已在业务代码的指令分母内，再给权重会重复奖励同一内容 |

批准的生成内容沿用现有归属规则；公共 SDK、工具生成、未知归属、Native、签名、构建元数据不直接混入这五项。Native 暂无自有语义主分，因此这个比例不是“整个 AAB 的所有语义都已比较”。Native 密集应用、纯素材包和 Web 应用应结合诊断，并根据目标调整权重。

JADX 全量源码、R8 mapping、关键方法和跨方法调用链核验继续默认开启，用于解释与交叉验证 DEX 证据。它与代码来自同一产物，不能再次独立加权；也不能把“源码恢复率”乘到相似度上，将反编译失败解释为内容不同。分歧与覆盖缺口仍独立展示。

## 计算与不确定性

各维度保持原有对称规则：`S_i = 200 M_i / (W_Ai + W_Bi)`。融合规则为：

```text
I = 配置权重大于 0 且并非双方确认不适用的维度
effective_weight_i = 100 × configured_weight_i / Σ(i ∈ I) configured_weight_i
overall = Σ(i ∈ I) effective_weight_i × S_i / 100
```

先聚合未四舍五入的贡献，最终保存六位小数、展示两位。所有配置必须恰含上述五项、为有限非负数且合计 100。证据展示上限不进入计算。交换 A/B 或调整输入、字典顺序不改变结果。

- **complete**：所有有效维度有完整分数。写入 `overall_similarity.score`。
- **estimated**：至少一项不完整，但所有有效维度都有可用点估计。完整项采用原分；部分 protobuf 优先采用已知字段结果；没有已知字段结果时，仅在完整分母已知且存在已解析内容的情况下，使用已解析子集外推。写入 `estimated_score`，`score` 保持 `null`。若估算超过该维度的已知上下界，限制到边界并保留 `unbounded_estimate`。
- **indeterminate**：存在无法给出点估计的有效维度，包括候选截断、未确定归属、缺少维度、无解析证据，或仅有分母未知的解析子集。两个点分数字段都为 `null`；不会填 0、50、100 或删除未知权重。
- **not_applicable**：没有适用且权重大于零的内容，分数及范围均为 `null`。

一侧存在、另一侧确认没有的完整维度仍为 0；仅双方确认不适用才移除权重并归一化。配置为零的维度也明确标记 excluded。

估算隐含“已知字段或已解析子集能够代表缺失内容”的假设，可能存在选择偏差。已知字段缺失属性值时，未知部分甚至可能恰好包含真实差异。估算不会改变原维度的 `incomplete`、`score: null` 或 `final_score_eligible: false`。

保守范围按每项上下界进行同样的加权：完整项为其分数；分母已知的不完整项采用已有上下界；无法建立上下界时只能使用该维度的完整 `[0, 100]` 域。这个范围以当前归属和比较规则为条件，**不是统计置信区间**，也不包含启发式归属出错的概率模型。

`complete_weight`、`estimated_weight`、`missing_weight` 表示各状态占有效权重的比例，不是准确率、方法恢复率或解析覆盖率。解析和归属证据仍从六项维度读取。

综合状态 `complete` 只表示计分维度完整，不表示 JADX 全量核验完成或无分歧。消费者还应读取独立的 `deep_verification.status`、逐方法核验和归属策略；报告会在综合结果旁提示核验状态。

## 权重敏感性与后续校准

报告自动以有效代码权重上下各浮动 10 个百分点，其余适用内容保持原比例，展示结果变化。默认即比较代码 50%、60%、70%。这能说明结论对政策选择有多敏感，不是训练或校准。

若以后需要声称某组权重优于其他组合，应建立包含独立应用、同源版本、换皮、重混淆、资源替换、相同公共 SDK、Native 密集应用的标注集合；按应用家族划分训练与保留验证集，避免同家族泄漏；对权重、误报、漏报和排序指标共同评估，并单独记录标签定义。当前 Nearish OFF/ON/OFF-repeat 只作为回归控制，不用于拟合权重或宣称普遍准确率。

## 配置与接口

```toml
[content_weights]
business_code = 60
resources = 15
images = 15
assets = 5
manifest = 5
```

通过 `aab-compare A.aab B.aab --config weights.toml` 使用。部分配置覆盖默认值后仍必须合计 100；小数权重受支持。仅改变融合权重可复用原始画像，最终报告记录完整配置并重新融合。

默认 JSON 升级为 **Schema v5**，使用 `overall_similarity`，内部规则版本为 `owned-weighted-v1`。`score` 只放完整分数；消费方需要根据 `status` 决定是否展示 `estimated_score`。每项 `components` 记录配置/有效权重、采用分数、分数来源和贡献，`sensitivity` 记录权重变化后的结果。

内容匹配规则继续是 `content-v2.1`，包版本仍为 0.4.0。旧 Schema v4 定义保留，已有报告不修改；legacy 仍为 v3，使用原来的八项 `[weights]`、`aggregate` 和等级。新综合分不复用 legacy `aggregate`，新旧分数不能直接比较。
