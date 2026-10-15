# v2 升级验证记录

验证日期：2026-10-14。原始基线为 `17005ef`，工作区开始时干净；原有 224 项测试保留。

## 清理前的验收证据

完整测试运行通过 **269 项**，包含原有 224 项与本轮 45 项临时验收。临时验收涉及：

- 相同像素以不同 PNG 压缩等级编码仍为 100%；颜色、透明度和单像素变化不被标为完全一致。
- 动画帧/时长、EXIF 方向和 Nine-patch 信息。
- 资源 ID 重排、文件/名称改名、文件去重与配置逻辑分母；数值属性与有效空白差异。
- Manifest exported 与深链变化、配置/模块边界、Assets 图片路由、root 内容。
- JSON 格式变化、properties 转义/续行；未知二进制、损坏 protobuf、未知字段及非有限数值均保留缺口。
- 最大权重匹配优于贪心的反例、一对一重复内容、交换双方、输入顺序、证据上限、候选预算和缓存重现。
- 严格 provenance 验证快照、源码变动后的拒绝、未知归属无确定分母、公共方法解析失败不进入自有分母。
- 真实 `javac --release 8` + Android D8 编译的 10 个 DEX 变体：条件、常量、参数顺序、调用目标、字段及同步标志改变可区分；可唯一对齐的改名保持一致；switch 跳转和异常区域实际提取成功。

命令：`.venv/bin/pytest -q --basetemp=.superpowers/v2-validation`，结果 `269 passed in 7.36s`。首次使用指定临时目录时父目录尚未创建，导致 fixture setup 错误；创建父目录后重新运行通过，未修改生产实现来规避该环境问题。

离线真实 CLI 冒烟验证已通过：默认 auto 输出 v4，legacy 输出 v3，均通过对应 JSON Schema。没有运行 Gradle 或改动输入 AAB。Bundletool 1.18.3 官方协议 descriptor 使用 libprotoc 29.3 重新生成后逐字节一致，SHA-256 为 `ee6f780f476162d5d79a36438d0893a22de77a456edca2896b12abd4cd984b39`。

## 真实样本

使用 Nearish Hardening 1.4.2 的独立 OFF、ON、OFF-repeat 控制产物。输入哈希：

- OFF / OFF-repeat：`d4f5d72b29066e70158cf2bc42323a3d51bde15c89b2984a7c85980739a1c8cb`
- ON：`cde5a20dee245501664f4028a6d03c165d1488eb5ee032fbe6d42b228300a1d5`

| 维度 | 最终分 | 已完整解析且归属明确部分 | 状态 |
|---|---:|---:|---|
| business_code | 21.427118% | — | complete |
| long_methods | 16.731511% | — | complete |
| images | 87.222222% | — | complete |
| resources | 不可确定 | 3.102678% | incomplete |
| manifest | 98.584906% | — | complete |
| assets | 不可确定 | 100.000000% | incomplete |

资源中包含部分解码记录的**已知字段分数为 96.965841%**，不替代最终分。ON 的资源表和部分 XML 含固定官方协议无法识别的字段；字体及未知二进制缺少语义解析，因此相应最终结果仍不可确定。仅比较完整解析子集会排除大量 ON 资源，所以其 3.102678% 也不能解释为整包资源的最终相似度。

实包验证完成：

- OFF 与 OFF-repeat 的 AAB SHA-256 相同。可完整比较的四项维度为 100%；资源和 Assets 的完整解析部分为 100%，未支持内容仍保持不可确定。
- 交换 OFF/ON 后六项分数和部分分数相同，双向覆盖率互换。
- 新解析后再命中缓存，`analysis.json` 和 `report.md` 字节一致；运行耗时只进入 `run.json`。
- OFF 的 2,658 个文件条目与 ON 的 3,065 个文件条目全部进入清单，包括 OFF 的 176 个 root 条目与模块 protobuf。
- 32 个 Native 库均变化 +65 字节，全部保留完整 OFF 文件前缀；加载、可执行和数据内容单列比较，加载内容 32/32 一致。
- 69 张 `chatkit/emoji` Assets PNG 全部进行像素/视觉比较，均为 100%。它们按已知 SDK 前缀归为公共依赖，排除在自有主分之外。另以公共 PNG 重新压缩的临时内存探针验证“文件字节改变、像素一致、主分不被抬高”。
- 全包状态：OFF 完整解析 2,594、不支持语义 64；ON 完整解析 2,339、部分解析 641、不支持语义 85。没有被隐瞒的解析失败，也没有候选截断。

全包图片诊断补充后，复用已验证的原始画像更新产物诊断，并再次校验四份 v4 Schema、Native 前缀、69 张公共图片、A/B 视觉对称和缓存报告一致性；六项内容结果未改变。

报告保留在工具管理的 `output/v2-verification/nearish-off-on/`、`nearish-off-repeat/`、`nearish-on-off/` 和 `nearish-cached-repeat/`。真实输入和这些生成报告不进入版本控制。该组样本验证的是受控性质与具体产物事实，未据此估算普遍准确率。


## 临时测试清理

清理前已记录上述 269 项通过结果。随后删除本轮新增的 `tests/test_v2_task.py`、对应 bytecode、项目内临时 fixture 目录和本轮测试缓存条目。没有修改或删除原有测试文件。Java/D8 与 CLI 的临时输入由 TemporaryDirectory 自动清理。

## 清理后的生产验证

- 原有 224 项测试再次通过，`224 passed in 1.22s`；原有测试文件没有变更。
- `python -m compileall -q src` 通过。
- `ruff check .` 通过，无新增忽略规则。
- `mypy src` 通过，覆盖 30 个源码文件。
- `uv build --offline` 成功生成 0.3.0 wheel 与 sdist。
- wheel/sdist 含官方 proto、descriptor、来源哈希和许可文本，不含本轮临时测试或测试 bytecode。
- 在临时目录安装 wheel，隔离 editable 路径后，v4 解析、自比较与 Schema 校验通过；安装及探针输入已自动清理。
- 复核 `git diff --check`、测试文件差异和暂存区；无空白错误、无原有测试差异、无暂存文件。
