# ProtoLens

**Adversarial Multi-Agent State Reasoning for Deep Protocol Vulnerability Discovery**

ProtoLens 是一个面向有状态网络协议的缺陷发现系统。它把协议状态机作为一等对象，从 RFC 规范和实现代码中分别构建 FSM，利用多智能体对抗推理定位高风险状态，再把这些状态转化为可执行的、路径感知的 fuzzing 任务。

当前仓库以 AFLNet/AFL 为基础，ProtoLens 的第一阶段目标不是替换现有 fuzzing 引擎，而是在其上方增加“协议理解、状态推理、路径规划、冲突驱动测试生成”四类能力。

## 目标

## 当前实现完整性（2026-09）

当前代码已经形成 LLM-native FSM 到 AFLNet 的闭环：在线模型检索权威 RFC 并构建 SpecificationFSM，模型分块读取项目源码并构建 ImplementationFSM，模型分批比较两侧语义，程序组装 UnifiedFSM/DivergenceMap，随后执行多 Agent 推理、路径规划、seed 生成、AFLNet campaign 和动态反馈分析。

本轮完整性审查修复了以下会影响结果可信度的问题：

1. seed 改为 AFLNet 可直接按协议边界解析的原始请求流，不再错误添加 4 字节长度前缀。
2. AFLNet 二进制解析、目标参数分隔、构建命令、campaign 超时进程组清理及 `replayable-crashes`/`replayable-hangs` 收集形成闭环。
3. FSM 同边合并保留规范和实现两侧证据，并检测 `action_mismatch`。
4. 第三方兼容 LLM 支持额外 Header、完整 endpoint、本地免密服务、可选 `response_format` 和 Markdown JSON 围栏。
5. 单个 Agent 失败不会丢失整轮结果，配置快照会脱敏认证 Header，重复运行会清理旧 finding 与旧生成语料。

当前已经继续补齐的能力：

1. FSM 构建链路不再调用 `RFCParser`。SpecificationFSMBuilder 强制模型通过 Responses API `web_search` 检索 RFC Editor/IETF 最新规范、更新和废止关系，并使用严格 JSON Schema 返回结果。
2. FSM 构建链路不再调用 `StaticAnalysis`。ImplementationFSMBuilder 本地只读取、筛选和分块源码文本，所有状态、guard、action、错误路径语义均由模型恢复，并校验每条边的源码原文证据。
3. FSMMerger 由模型分批判断语义匹配和差异，由程序生成稳定 ID、组装图、合并原始证据和生成 `transition_sources`；完整性校验禁止静默遗漏任一输入 transition。
4. TCP reset、half-close、reconnect、TLS handshake 已通过 `TransportAwareHarness` 提供显式关闭的 socket 级执行骨架；TLS renegotiation 在标准 Python TLS 栈无法真实执行时会标记 `supported=false`，不伪造成功。
5. 动态 AFLNet 输出分析、响应状态映射、闭环再规划建议、crash replay、删除式最小化和报告汇总已接入 pipeline。
6. `mutation_points` 已生成 AFLNet queue weight schedule，并在仓库根目录 `afl-fuzz.c` 中通过 `AFLNET_PROTO_SCHEDULE` 接入 power score 调整。

因此，当前结论是“研究型 MVP 已具备 LLM-native 端到端审计闭环；模型判断仍需通过证据校验和后续动态测试确认，生产级跨层 harness 和多 worker AFLNet 并行调度仍需要继续工程化”。FSM 构建阶段不提供离线规则 fallback；模型、联网或 Schema 输出失败会终止构建并保留对话审计记录。

### 核心目标

1. 从协议规范和实现代码中自动构建协议 FSM。
2. 发现规范 FSM 与实现 FSM 的分歧，并把分歧作为高优先级异常信号。
3. 使用 Attacker、Defender、Cross-Layer 三类 agent 对协议状态进行对抗性分析。
4. 将推理冲突和 FSM 分歧转换为可复现的 fuzzing 目标。
5. 复用 AFLNet 的网络 fuzzing 能力，逐步增强其状态感知调度与输入生成。

### 非目标

1. 不在 MVP 阶段实现完整的通用协议解析器。
2. 不在第一版中完全替换 AFLNet 的队列调度、覆盖率反馈和 crash 管理。
3. 不要求 LLM 直接生成最终 exploit，只要求生成可验证的状态路径、假设和测试策略。
4. 不把 agent 推理结果直接视为程序异常结论，所有高危信号都必须经过动态验证。

## 总体架构

```text
Phase 1: FSM Construction
  OpenAI Responses API + web_search (RFC Editor / IETF)
        |
        v
  Source Code Text Chunks -> LLM TransitionFacts -> EvidenceTable
        |                                      |
        v                                      v
  ImplementationFSMBuilder -> target capabilities
        |                         |
        |                         v
        |              SpecificationFSMBuilder + scoped RFC web search
        |                         |
        +-------------------------+
                    |
                    v
             分批语义判断 + 程序组装 -> UnifiedFSM + DivergenceMap

Phase 2: Adversarial State Reasoning
  UnifiedFSM + DivergenceMap + Code Context
        |
        v
  DirectionGenerator
        |
        v
  AttackerAgent + DefenderAgent + CrossLayerAgent
        |
        v
  ConflictDetector -> PrioritizedConflictSet

Phase 3: State-Aware Test Synthesis
  PrioritizedConflictSet + UnifiedFSM
        |
        v
  PathPlanner -> CandidatePaths -> PathCalibrator -> Selected PlannedStatePath
        |
        v
  PathAwareFuzzer / CrossLayerFuzzer
        |
        v
  AFLNet Execution + Crash / Hang / Coverage Reports
```

## 当前代码详细执行流程

本节描述当前仓库中 `protolens` 包的真实执行顺序。所有路径均以 `ProtoLensConfig.run_dir` 为实验工作目录，除 `build_command` 构建目标外，AFLNet 的启动命令只允许来自 JSON 配置中的 `aflnet.cmd` 字段。

### 0. CLI 分发入口

程序入口是 `protolens/main.py` 中的 `main()`：

```text
main(argv)
  -> build_parser()
  -> argparse 解析子命令
  -> args.func(args)
  -> 将返回 dict 以 JSON 打印到 stdout
```

当前子命令：

1. `init`：生成初始 `config.json`。
2. `build-impl`：只分析源码，生成 TransitionFact、EvidenceTable 和 ImplementationFSM。
3. `build-spec`：读取实现能力，按限定范围检索 RFC 并生成 SpecificationFSM。
4. `merge-fsm`：读取两个已完成 FSM，生成 UnifiedFSM 和 divergence。
5. (`build-fsm`：按 `build-impl -> build-spec -> merge-fsm` 恢复执行，默认复用有效 checkpoint。)
6. `reason`：读取已有 FSM/divergence，运行 agent 和 conflict detector。
7. `fuzz`：读取已有 FSM/conflict，规划路径并准备或执行 AFLNet。
8. `run`：端到端串行执行 `init_run -> build_fsm -> reason -> synthesize_and_fuzz -> write_report`。

异常处理统一在 `main()` 中完成：普通模式只输出可读错误；`--debug` 会输出 traceback，并把详细日志写入 `run_dir/protolens.log`。

### 1. 配置加载与校验

所有非 `init` 子命令首先调用：

```text
ProtoLensConfig.load(config_path)
  -> json.load()
  -> ProtoLensConfig.from_dict()
  -> AFLNetConfig.from_dict()
  -> TransportHarnessConfig.from_dict()
  -> LLMConfig.from_dict()
  -> FSMBuildConfig.from_dict()
  -> ProtoLensConfig.validate()
```

配置处理规则：

1. `spec_paths`、`source_root`、`run_dir` 会相对配置文件所在目录解析为绝对路径；`spec_paths` 仅作为旧配置中的 RFC 文件名提示，不读取或解析其内容。
2. `aflnet.cmd` 可以是 shell 字符串或 JSON 字符串数组；如果第一个元素是带目录的相对路径，会相对配置文件目录解析。
3. `aflnet.dry_run=false` 时必须配置 `port` 和 `aflnet.cmd`。
4. `run_command` 只是配置快照/人工参考字段，不作为 AFLNet 启动入口。
5. `AFLNetAdapter._build_command()` 只返回 `config.aflnet.cmd`，不展开占位符、不合成命令、不从其他字段兜底。
6. FSM 构建要求在线 `llm.provider`，并要求服务实现 Responses API、Web Search 和 Structured Outputs；离线 provider 不会触发规则 fallback。
7. `fsm_build.rfc_queries` 控制 RFC 检索问题，`analysis_scope` 定义两侧共用的分析范围，未配置或为空时两侧继承旧字段 `rfc_analysis_scope`；`compact_fsm` 默认开启共同状态抽象与保守缩图，`target_supported_extensions_only=true` 时可选扩展必须先出现在实现 TransitionFact 的能力列表中。`allowed_rfc_domains` 限制权威来源，`max_web_search_calls` 防止模型只搜索而不输出。RFC URL 按文档身份规范化，去除搜索跟踪片段并识别 RFC Editor/IETF 的 HTML、TXT、PDF、info、errata 和 datatracker 路径。模型若引用尚未出现在搜索结果中的 RFC，系统不会重建大型 FSM，而是分批执行只打开缺失 URL 的小型定向 Web Search；结构化验证输出失败时，已完成工具调用中的来源证据仍会保留。补证后仍未验证的来源不允许进入 FSM。`source_extensions`、`ignore_directories`、`chunk_chars`、`max_file_bytes` 控制源码语料读取。

### 2. `init` 执行流程

```text
cmd_init(args)
  -> 创建 run_dir
  -> 写 run_dir/config.json
  -> 返回 {"config": ..., "run_dir": ...}
```

`init` 不会生成默认 `aflnet.cmd`。如果后续要真实启动 AFLNet，开发者必须在 JSON 的 `aflnet.cmd` 中显式写入完整命令。`init` 默认生成 `llm.provider=openai`、模型、`fsm_build`、`monitor_agent`、`transport_harness` 和 `path_calibration` 配置；`path_calibration.enabled=false`，不会自动启动目标探测。可通过 `--llm-provider`、`--llm-model`、`--rfc-query` 覆盖模型与 RFC 检索参数。

### 3. Pipeline 初始化

所有执行型子命令都会构造 `ProtoLensPipeline(config)`，初始化组件如下：

```text
ArtifactStore(run_dir)
StageCheckpointStore(run_dir/checkpoints/fsm_stages.json)
Logger(run_dir/protolens.log)
SpecificationFSMBuilder
ImplementationFSMBuilder
FSMMerger
DirectionGenerator
LLMClient.from_config(llm)（由三个 FSM 组件和三个 reasoning agent 共享）
AttackerAgent / DefenderAgent / CrossLayerAgent
ConflictDetector
PathPlanner
PathCalibrator
StateAwareTestSynthesizer
CrossLayerFuzzer
PathAwareFuzzer(AFLNetAdapter)
AFLNetDynamicAnalyzer
AFLNetStateMapper
SeedFeedbackAnalyzer
CrashReplayVerifier
ClosedLoopReplanner
TransportAwareHarness
```

### 4. 分阶段 FSM 构建与断点续跑

```text
build_fsm(force=false)
  -> build_implementation()
     -> 源码文件 SHA-256 + 配置 + 模型形成 implementation fingerprint
     -> checkpoint 有效则直接读取工件，否则生成 TransitionFact/EvidenceTable/ImplementationFSM
  -> build_specification()
     -> 从范围筛选保留的 TransitionFact 提取 message_type/trigger 能力，不传源码证据
     -> RFC 范围 + 能力 + 配置 + 模型形成 specification fingerprint
     -> checkpoint 有效则直接读取工件，否则执行限定范围的 RFC web search
  -> merge_fsms()
     -> 两侧 FSM 文件 SHA-256 + 模型 + 批次限制形成 merge fingerprint
     -> checkpoint 有效则直接读取工件，否则恢复已验证比较批次并完成剩余语义判断/本地组装
  -> 原子更新 checkpoints/fsm_stages.json
```

checkpoint 同时校验输入 fingerprint、应有工件集合及每个输出文件的 SHA-256。源码、构建范围、实现能力、模型配置或上游 FSM 任一变化都会使对应阶段失效；前置阶段成功重建后会删除下游 checkpoint。`--force` 忽略指定阶段 checkpoint，`build-fsm --force` 和 `run --force-fsm` 强制重建全部 FSM 阶段。失败阶段不会写完成记录，因此再次执行会从最后一个成功阶段恢复。

ImplementationFSM 还会将每个通过校验的源码块原子保存到 `checkpoints/implementation_chunks/<fingerprint>/chunk_XXXXX.json`。中途请求失败或最终组装失败后，重跑相同命令会复用这些块；读取时重新检查内容 SHA-256、JSON Schema、文件覆盖和源码证据。损坏的块只重做该块。fingerprint 包含完整源码清单、分块设置、目标、模型和解析环境变量后的实际网关地址；重试次数、超时等传输设置不使缓存失效。`--force` 同时跳过分块缓存。全源码都返回空 facts 时会丢弃本轮空缓存，避免后续运行被空结果锁住。

FSM 对话审计日志跨运行追加保存，每条记录包含开始时间、schema/stage、原始响应和校验失败原因。结构化结果的 Schema 校验和语义校验共用有界重试预算；空 states/transitions、重复状态、未知端点、错误协议、缺失事实映射等都在接受结果前验证并向模型反馈。传输重试由 LLMClient 负责，耗尽后 recorder 不再次重复整组请求。最终错误标明组件和 schema，方便从 `findings/fsm_implementation.llm.jsonl` 等文件定位。

共享响应入口对规范、实现和合并 FSM 的缺失 `protocol` 从受信任的请求上下文补齐，缺失 `version` 补为 `null`（仅当 Schema 允许空值）。未提供的状态说明记为空字符串，未提供的状态级引用在 Schema 允许空列表时记为 `[]`；边上必须存在的证据不适用此规则。每项处理在对话记录的 `normalizations` 中保存字段路径及原因。已有值不覆盖，类型错误和协议冲突仍拒绝；不补造状态、边或证据内容。此处理先于 Schema 校验和缺失字段定向补全，因此多字段同时遗漏也可恢复。

两个 FSM 共用 `fsm_build.analysis_scope` 与 `compact_fsm`。例如：

```json
{
  "fsm_build": {
    "analysis_scope": [
      "服务端控制连接的建立与关闭",
      "认证、权限与命令顺序，包括异常输入和失败路径",
      "数据连接的建立、传输与关闭，以及所需前置行为",
      "目标实现有支持证据的可选扩展及其协议依赖"
    ],
    "compact_fsm": true,
    "target_supported_extensions_only": true
  }
}
```

`analysis_scope=[]` 继承旧 `rfc_analysis_scope`，所以现有配置也会将相同范围应用于实现侧。范围列表描述分析行为；状态抽象规则由共用的 `modeling_policy` 提供。`compact_fsm=false` 关闭抽象粒度提示和本地缩图，但仍进行共同范围筛选。没有状态数硬上限，不截断图或证据。

实现侧先提取并保存全部原始 TransitionFact/EvidenceTable，再由模型逐条判定 include、exclude 或 uncertain。请求每批最多 32 条，超过约 60000 字节时继续拆分，单条事实及其证据不截断。每条判断必须覆盖一个已知事实 ID，引用该事实自己的证据，并说明适用的范围条目与理由；只有明确完全在范围外的事实才排除。混合行为、依赖不明或是否适用不确定时保留，初始化、清理、认证、错误处理等范围内行为的前置依赖也须保留。每批结果独立缓存，改变范围会重做筛选和组装，但不重做已验证的源码提取。全部被排除时明确报错，不生成空图。

`implementation_scope.json` 保存完整筛选决定、范围及保留事实 ID。`implementation_transition_facts.json` 仍保存所有事实，并包含 `included_fact_ids` 和 `scope_decisions`；仅保留事实进入组装，保留集合仍须被输出转换完整覆盖。`scope_status=pending` 的事实工件不能用于 build-spec。规范侧根据同一范围和保留的实现能力生成图；范围内强制行为不因实现未找到而删除，已考虑但不纳入的规范行为及来源、理由记录在 uncertainties 中。可选扩展仍遵守 `target_supported_extensions_only`。

两侧生成阶段使用同一状态粒度：状态表达影响后续命令合法性、权限或连接行为的持久条件，瞬时动作优先表达为转换的 guard/action/error_handling。行为等价且角色一致的别名由模型归并；不同条件、权限和错误路径不得为缩小图而合并。生成后由 `protolens/fsm/abstraction.py` 做保守的本地归并：只有说明文本完全相同、角色一致且后续标记行为在分区细化中等价的状态可以合并；初始状态、空说明状态、没有出边的状态单独保留。转换仅在映射后的端点和 trigger/message_type/guard/action/error_handling 全部相同时去重，引用取并集，置信度取保守最小值。不按不可达性删除状态，也不进行模糊语义匹配。

`metadata.abstraction` 保存缩图前后计数、状态和转换成员映射，以及受影响元素的原始声明；审计中的证据以内容指纹关联合并图上的原始引用，避免在实现 FSM metadata 重复存储源码摘录。实现图的 `metadata.transition_fact_ids` 同步归并，仍可追溯到全部保留事实。范围及抽象策略参与阶段指纹和组装缓存；合并时拒绝两侧策略不一致的工件，旧图与新图混用需要重新执行 build-fsm。比较结果仅描述所选范围，不把被排除的行为计作 missing/extra。

#### 4.1 SpecificationFSMBuilder

规范 FSM 构建只走在线模型：

```text
SpecificationFSMBuilder.build(config, implementation_capabilities)
  -> 只接收 TransitionFact 中去重后的 message_type/trigger 能力
  -> 生成默认协议查询或读取 fsm_build.rfc_queries
  -> LLMClient.responses_json(web_search=true, tool_choice=required)
  -> SSE 保留 response.output_item.done 中已完成的搜索记录，补回终止响应遗漏的 output 项和来源字段；要求搜索但仍没有实际搜索记录时，在客户端有界重试后报告工具记录缺失并保留原始响应，不进入缺字段修补
  -> max_web_search_calls 限制工具调用；有实际 Web Search 记录时，空正文、非 JSON 正文或缺少必需顶层字段都会触发无工具 Schema 补全请求。补全结果仍无效时只重试最终 JSON，反馈具体错误，不重复检索；耗尽后保留最后正文与检索记录
  -> 无工具补全使用专门的最终结果指令，替换研究阶段要求先搜索的指令；回放搜索记录时同时保留兼容网关放在 output_text/choices 中、未写入 output 消息的研究正文
  -> 最终正文提取不回退读取 reasoning_content、encrypted_content 或工具参数。JSON 解析接受 BOM 和完整代码围栏，拒绝混入说明文字、HTML、多个 JSON 对象或非对象结果；完整 Schema 和 FSM 语义仍由 builder 校验
  -> 构建层仍遇到缺失 fsm/sources 时，若已有实际搜索记录及来源，保留原任务范围、实现能力、原始研究正文和搜索输出，单独请求生成缺失的根字段；已有字段不覆盖，恢复的来源须在搜索记录中出现且属于权威域名。该请求独立使用有界重试，失败不重启整轮检索，无检索来源时仍拒绝补造
  -> 缺字段时按 Schema 递归收集所有缺失位置，验证已有值、实际检索记录和来源域名后，将可修复字段一次性提交给无工具补全请求。响应 Schema 为每个缺失位置分配独立字段，本地仅写入这些位置，不覆盖已有值；状态角色只能选择已声明名称。根字段恢复后仍缺失状态名、来源 URL 或证据文本等核心数据时拒绝补造。补全结果重新执行完整 Schema、图结构和来源证据校验，记录 metadata.field_repairs；仅含角色字段时保留 metadata.state_role_repairs。补全耗尽重试后不会重启检索。客户端对缺少顶层说明字段的可解析结果交由此流程处理，避免提前重生整张图
  -> status=incomplete 且 reason=max_output_tokens 时保留原始响应：已完成 Web Search 的请求回放原始输入、搜索输出和加密推理上下文后进入无工具收口，其他请求按 2 倍提高 max_output_tokens 后重试；收口预算最低 24000，逐次倍增，上限 128000
  -> 失败的 incomplete 原始响应及 usage 会写入 findings/fsm_*.llm.jsonl，便于区分模型输出耗尽与空响应
  -> Web Search 仅允许 rfc-editor.org / datatracker.ietf.org / ietf.org
  -> 根据共同 analysis_scope 分析；默认覆盖控制连接、认证与命令顺序、数据连接及适用安全扩展
  -> 可选扩展仅在目标实现能力列表存在对应命令/触发条件时纳入
  -> 排除文件内容、目录展示、纯注册表元数据和无关应用语义
  -> 模型解析 RFC update/obsolete 链和最新适用规范
  -> 模型输出 FSM、RFC source URL、latestness rationale、uncertainties
  -> 校验确实执行 web_search、声明 URL 出现在真实搜索 source 列表且属于允许域、每条边携带 RFC URL 证据
  -> `RFC 959 Section 4.1` 等文本引用会映射到已声明且已验证的 RFC URL；仍缺 URL 的边进入小型 Schema 修复，只能复用原 excerpt 和已验证 URL，或删除 socket/library/runtime 等非规范 transition
  -> 协议展示名称与配置 ID 做通用等价校验，例如 `FTP (File Transfer Protocol)` 归一为 `ftp`；原始标签写入 metadata.model_protocol_label，不同协议如 SFTP 仍拒绝
  -> 客户端递归校验完整 JSON Schema，再校验状态、边、initial/terminal/error state 和置信度
```

本阶段不读取本地 RFC 文本、不使用正则抽取、没有 RTSP/FTP 特例，也没有离线 fallback。输出 `ProtocolFSM` 中的每条 `StateTransition` 必须携带权威 RFC URL/章节证据，用于后续 divergence、agent 和 report 审计。

#### 4.2 ImplementationFSMBuilder

实现 FSM 构建只把源码文本交给模型分析：

```text
ImplementationFSMBuilder.build(config)
  -> 遍历 source_root，按配置过滤源码后缀和生成目录
  -> 读取文本并按 chunk_chars 切块；本地不做任何协议语义抽取
  -> 每个 chunk 调用模型，只输出 TransitionFact[]、analyzed_files 和 uncertainties
  -> chunk 输出立即校验证据；唯一的纯空白差异映射回源码原文字节并修正行号
  -> 省略号/改写/错误路径证据只对失败的 transition 发起修复：模型选择当前 chunk 的源码片段和局部行号范围，本地直接复制原文并记录真实字符位置，保留已验证事实
  -> 修复不得修改或丢弃 transition；不受源码支持的边明确标记 unresolved，仍要求模型重生，重试耗尽则构建失败
  -> 本地把完全相同的源码证据去重到 EvidenceTable，TransitionFact 只保留 evidence_ids
  -> 小规模 compact TransitionFact 一次组装；大规模先从全部 facts 提取去重候选状态及必要转移上下文，统一状态定义，再按最多 64 条及序列化字节预算分批生成边和 fact_ids，不传源码摘录。目录输入以 candidate_states 索引表示端点，context_fields 定义上下文行字段；精确去重 trigger/message_type/guard/action/error_handling 语义组合，不携带事实 ID、证据 ID 或置信度，不截断或丢弃不同条件与错误路径
  -> 全局目录显式返回 state_aliases（原候选名到规范状态名），必须覆盖所有未按原名声明的候选，禁止冲突映射或引用不存在的状态；别名仅由模型依据上下文判断。转移批次只传当前事实端点相关的状态声明及别名，完整状态目录留在本地供引用修复与最终校验使用；别名保存在 impl_fsm.metadata.state_aliases
  -> 全局目录的别名表不合法时，固定已有状态声明、角色和无歧义合法映射；重复合法映射去重，越界或冲突行不作为覆盖依据，原表保留审计。程序枚举尚未被声明或合法映射覆盖的候选，逐候选独立请求与重试，必填 alias 用 Schema 固定为当前候选名，禁止重输出整张别名表。模型依据完整去重转换上下文选择原目录中的等价状态，或按当前候选原名补充一个遗漏声明；补充声明必须显式提供描述、置信度和角色，且不能新增初始状态。新声明不成为本轮其他候选的别名目标，不按缩写、名称相似度或处理顺序猜测等价。全部完成后检查候选覆盖、映射唯一性、Schema 和状态角色，原表、逐项决策及新增声明保存在状态声明修复审计与目录 checkpoint；修复耗尽报告具体候选并立即中止，不再次重生成整张目录。缓存恢复仍只做本地校验，本地合成目录不受单次模型响应的状态数量上限限制。
  -> 全局目录与每个已校验转移批次立即原子写入 checkpoints/implementation_assembly/<fingerprint>/。指纹绑定组装版本、协议、目标、源码清单与根目录、入口点、模型配置、全部事实和证据；批次另绑定输入状态目录和当前事实。缓存恢复检查内容哈希、Schema、状态身份、事实覆盖及源码证据，不调用 LLM 修复缓存；损坏缓存重新生成。批次缓存只保存转移结果、新增状态及修复审计，不重复存整张目录。输出截断时保存拆分安排，重跑直接恢复已成功子批；--force 跳过读取缓存。已有目录的单批回退任务直接恢复分批流程，不重复尝试此前过大的整图请求
  -> 组装与引用修复请求只传事实的规范 id 和语义字段，不传 model_id/evidence_ids；完整组装与每个转移批次的 fact_ids Schema 均枚举当前请求允许的事实 ID。模型误用证据 ID 时，仅在完整事实集合中该证据唯一属于一个当前批次事实时恢复规范 ID，并记录原值；共享证据不会展开为多个事实，也不凭 ev_ 前缀推断。仍无法确定的引用按单条转换定向修复，只返回固定 transition_id、fact_ids 和 rationale，保留已合法引用及其他语义字段，不重写其他转换。单值引用可转数组，重复引用去重；缺失、歧义或越界引用不能自动绑定到尚未覆盖的事实。定向修复耗尽则严格中止并保留已验证源码块缓存，最后仍检查全部事实覆盖、状态引用和源码证据
  -> 单次完整组装耗尽输出预算时切换为分批组装；转移批次因 max_output_tokens 截断时二分重试，单条仍失败则明确终止，不接受截断结果；结构或语义不合格输出仍使用配置重试预算
  -> assembler 在每个状态声明中输出 is_initial/is_terminal/is_error 布尔属性；本地生成标准 FSM 的初始/终止/错误状态引用，避免模型单独维护名称列表导致悬空引用；必须恰有一个初始状态
  -> 同名且角色属性一致的重复状态声明在计数和图校验前合并，保留所有不同描述并取最低置信度；不改动边或推断名称别名。完整组装和全局状态目录共用角色冲突修复：每次仅发送一个冲突名称的原始声明、冲突字段及关联事实，无法从原始端点或既有转换找到关联时保留全部 compact facts，不按名称相似度挑证据。模型以稳定 record_id 返回 same_state/distinct_states/uncertain；只有 same_state 且提供明确布尔角色、至多 16 个合法支持事实和非空 rationale 时，才修改冲突角色并继续合并，一致角色保持原值。不同身份或证据不足时严格中止，不投票、不按 CLOSED/EXIT 等名称推断，不强行合并。定向修复耗尽不会重生成整张目录，已验证源码块缓存保留。修改仅作用于局部候选，通过恰好一个初始状态及完整图校验后才发布；原声明、角色变更、支持事实、理由及同名合并记录保存在 metadata.state_declaration_repairs，原始响应保留在对话日志
  -> 未声明的边端点按最多 8 个、相关转移与事实序列化约 24 KB 分组管理，组内逐端点请求与重试；单个超大端点上下文不截断。每次固定 transition_id 和 source/target 侧，只返回一项修复及至多一个新声明，避免一个错误重生成其他端点。候选仅包含本轮修复开始前的已有状态及当前 transition 的 fact_ids 在同侧端点上的真实名称；允许纠正 assembler 写错的名称，不要求真实名称等于原错误名称。本轮刚新增的状态不能因处理顺序而成为其他端点的无条件别名候选。新增声明不能新增初始状态。每项说明建议不超过 600 字符、新状态描述建议不超过 400 字符；这两项仅为输出建议，完整长文本保留在结果及审计中，不截断、不改成占位说明，也不因超长触发重试。该规则同时适用于全局状态目录、状态引用修复和事实引用修复；rationale 仍须为非空字符串。支持 fact ID 最多 16 个，禁止重输出整张状态表或图。每个端点按配置预算独立重试，失败不再触发外层重生成转移批次；耗尽后严格中止并保留已验证源码块缓存。程序仅在本地候选上应用端点修改和受支持声明，保留其余边属性和全部 fact_ids；各项校验身份覆盖、来源及状态角色，全部完成后再校验完整 FSM，记录 metadata.state_reference_repairs 及 repair_batch。不会猜测补标点或接受残缺 JSON
  -> 新引入状态的 supporting_fact_ids 由程序按当前 transition 的已验证 facts、精确同侧端点名称恢复，取稳定排序后的至多 16 个直接支持项，保留原模型引用及恢复原因。这只恢复已知关联，不推断状态、角色或新行为。对原有状态的语义别名，仍要求模型选择本转换的支持事实并提供 rationale；不存在同侧事实支持的新名称仍拒绝，不拿 source 的事实充当 target 支持，也不为缺失论据生成默认值
  -> 分批组装同样执行端点修复；已有状态定义和角色保持不变，事实支持的遗漏声明仅在整批校验成功后加入全局状态表，供后续批次使用。失败候选不修改共享状态；修复审计中的 transition_id 同步为最终批次前缀 ID，并保留原始 ID 和批次编号
  -> 本地按 fact_ids 恢复内存中的证据并执行最终精确原文校验；两侧随后执行共同保守缩图并保留映射
  -> 校验协议名、FSM 结构和每条 transition 的源码证据
  -> evidence.excerpt 必须是已读取源码中的精确原文，否则构建失败
  -> ImplementationFSM 和 UnifiedFSM 同样归一到配置协议 ID，避免模型展示名称传播到后续组件
```

空白或无状态语义的 chunk 可以返回空 TransitionFact 数组，全部 chunk 合并后不允许为空。超出 `max_file_bytes` 的源码会明确报错并终止，不会跳过后伪称已分析。`implementation_evidence_table.json` 是结构化 FSM 工件中源码摘录的唯一存储位置；`implementation_transition_facts.json` 和 `impl_fsm.json` 只保存 `evidence_ids`。`merge-fsm` 在内存中解析引用后再调用 FSMMerger。自动恢复、丢弃和重试过的证据只记录位置和摘要，不在 FSM metadata 重复保存源码原文；LLM 原始结果及 rejected 状态保留在 `findings/fsm_implementation.llm.jsonl` 供调用审计。

完整实现图组装后、保守缩图前，执行不受路径规划预算限制的有向 BFS，检查初始状态能否到达全部保留状态；不能在单个转移批次上提前判断全图连通性。`implementation_connectivity.json` 保存入口、可达数量、不可达状态及转换、修复前后结果和模型决策。若存在不可达状态，模型基于已验证事实返回修复增量：对齐语义等价且终止/错误角色一致的状态别名、纠正有事实支持的入口，或恢复事实已明确表达的初始化、线程交接、回调及分发步骤。已有转换的请求、guard、action、message_type 和事实引用保持不变；不根据名称猜边，不将内部事件改成客户端请求，也不删除未解决的孤立状态。修复必须通过完整事实覆盖、状态引用、精确源码证据和最终可达性校验。

修复响应仅包含模型提出的图变更和依据，不再要求模型重抄 `unresolved_states`。程序在应用并验证增量后执行有向 BFS，生成报告中的剩余不可达状态，并据此决定源码恢复和最终成功状态；缓存增量恢复时同样重新计算。这样可避免大型状态列表中的拼写、遗漏或重复导致有效修复被拒绝，实际仍不可达的图不会被视为成功。

若现有事实不足以解释剩余连接，构建会带着保留状态和全图事实回查源码。每个源码块附带有大小上限的跨文件引用上下文，按状态轮流排列已验证摘录，并在保留一个入口证据锚点的同时，优先选择此前源码块和恢复轮次较少提供的摘录，避免排序靠前的状态反复占满上下文；唯一匹配的摘录附带邻近源码，重复短摘录不猜测其所在函数。跨文件关系的证据必须来自实际提供的源码片段，遗漏的上下文记录在报告中。恢复结果独立缓存于 `checkpoints/implementation_connectivity_source/`，原始源码提取缓存不被覆盖。新增事实后若仍有不可达状态，再进行全局别名、入口和关系校正；已通过校验的部分修复作为下一轮源码恢复的输入，最多执行三轮，没有新增事实且图未变化时提前停止。各轮别名组合为最终规范映射，最新校正诊断保存于 `source_reconciliation`，逐轮源码恢复、校正及可达性结果保存于 `source_recovery_rounds`，停止原因保存于 `recovery_stop_reason`。恢复事实按当前规范端点、转换语义及证据去重，模型 ID、块顺序或置信度变化不单独构成新关系。

恢复及再次校正后仍无法连通时，构建明确失败并保留 `unresolved_states`、报告和已验证源码/组装缓存，不发布成功的实现阶段 checkpoint；命令行错误同时列出剩余状态数量和部分状态名。连通性修复不能凭空补造事实。已验证的修复增量在源码恢复前保存于 `checkpoints/implementation_connectivity/`，包括尚需继续恢复的部分修复，恢复时重新验证；部分修复缓存不代表实现阶段成功。报告纳入最终阶段工件校验。实现阶段指纹包含组装及连通性版本，升级后旧的最终 FSM 和旧版关系恢复缓存自动失效，但仍可复用原始源码块和兼容的组装缓存。重建建议执行 `build-fsm --config ...`，随后重新 `reason`、`fuzz`；无需为了启用此修复而加 `--force`。

源码块响应在通用扩展字段过滤之前执行格式规范化，主请求及同块重试共用该入口：`facts` / `transitions` 映射为 `transition_facts`，已知 `result` / `data` / `output` / `implementation` / `fsm` 对象包装中的字段提升到结果根节点；重复字段冲突时拒绝选择其一。单个事实和以事实 ID 为键的对象可无损转换为数组，键与事实内 ID 冲突时仍拒绝。遗漏或 null 的 uncertainties 只记作未提供说明并保存审计，不推断分析确定性；结构化说明保留为 JSON 文本。transition_facts 和 analyzed_files 缺失或 null 均不能补造为空或复制请求清单来伪称已分析，仍要求模型在原块内补齐，并通过完整文件覆盖和原文证据校验。完整结构错误路径写入对话日志，重试反馈按大小限制返回诊断；校验重试统一由源码块外层循环计数，终止错误显示实际块校验尝试次数，不再只显示内层单次调用的 `after 1 attempt(s)`。传输异常仍由客户端处理，已经验证的其他块缓存可继续复用。

源码证据元数据在首次分析和单事实修复中使用同一规范化入口：单个 evidence 对象转为数组，sourceType/type 和 confidenceScore/confidence_score 先归一为规范字段，冲突仍拒绝。仅当字段遗漏时，source_type 由源码分析上下文补为 code；证据 confidence 记为保守的 0.0，并在审计中标明模型未评分，不表示程序评估过支持强度，也不继承转换置信度。选择源码范围的证据修复使用同一缺省评分规则。显式 null、非法值仍需修复；location、excerpt、转换语义及转换自身的 confidence 不按此规则补造。元数据规范化后仍必须通过完整 Schema、文件覆盖和源码原文校验，真正缺失的信息耗尽定向修复后严格中止。

内部的分块恢复缓存会保存完整且已验证的块结果（含源码摘录），以便在最终 EvidenceTable 尚未生成时恢复；它不是对外 FSM 工件。新的分块缓存仅能恢复该版本写出的检查点，旧运行没有检查点的源码块仍需分析一次。

TransitionFact 条目同样在扩展字段过滤前恢复明确别名，例如 source_state/from_state/state_before → source、target_state/to_state/state_after → target、messageType → message_type、actions/side_effects → action、errorHandling/on_error → error_handling。别名冲突仍拒绝，复杂值继续接受结构校验，不通过字符串化改变其语义。若根结果结构和文件覆盖完整，而某个事实仍缺字段或字段类型非法，则仅针对该事实请求补齐，返回同一结果结构及完整 TransitionFact；请求带原源码、全部字段问题和固定身份，禁止删除或替换事实；该事实尚未通过验收，允许依据源码联动修正内部语义，不锁定未验证字段的值或数组长度，其他事实不参与重写。缺少有效 ID 时程序为该块中的事实位置生成稳定修复 ID。source、target、trigger、行为、置信度和证据均不得由程序猜测；message_type、guard、action、error_handling 虽允许 null，模型仍必须显式给出值或说明无法恢复的语义，不能仅因字段缺失自动填 null。单事实结构修复没有递归补全，耗尽配置预算立即中止并保留已验证块缓存，不再次重生成整块；补齐后仍执行原文证据校验和必要的源码范围修复。

置信度字符串只有明确的数字或百分数可直接转为数值；high/medium/low 等标签没有预设数值映射。公共格式规范化保留无法转换的原值，由结构校验收集完整错误路径，避免提前抛错绕过定向修复。首次源码分析和单事实修复共用置信度补齐流程：当事实其余结构有效时，每次仅提交一条事实及其源码上下文，模型按稳定 record_id 返回需补齐的转换或证据评分（最多 13 项），程序检查 ID 完整覆盖、唯一性和 0–1 有限数值后，仅更新对应 confidence 字段。原值及修复值保留在审计中；其他结构仍缺失时先执行原有事实修复。评分请求不递归修复，耗尽预算严格中止并保留已验证缓存，不能因标签无效自动降为 0 或重写整块。

#### 4.3 FSMMerger

合并判断的主请求和定向修复都在输出 Schema 中限定本次 record_id 与候选 ID；多记录请求使用候选并集，随后逐记录校验其实际范围，单记录修复只允许该记录的候选。请求中的 identity_scope 明确 query_id 仅为比较主体，不能写入 matches、differences[].candidate_id、unrelated_ids 或 uncertain_ids；普通比较不允许 null 候选，unmatched 判断才可使用 null。新增请求提示与枚举计入请求字节预算，但不改变已有语义记录的缓存身份。单候选比较若把 query 和 candidate 同列为同一类别，或为双方重复提供内容完全相同的差异记录，可仅移除冗余 query 引用并保留原值审计；仅有 query 的判断、不同类别、不同差异内容、多候选歧义及其他外来 ID 均不自动改写，仍走定向语义修复和严格失败策略。

模型负责语义判断，程序负责身份、来源和图结构：

```text
spec_fsm + impl_fsm
  -> 程序为两侧输入状态、转换和证据生成稳定 ID
  -> 有界候选块：语义比较 state alias / trigger / guard / action / error handling
  -> records[{record_id, assessment, matches, differences, unrelated_ids, uncertain_ids, rationale}]
  -> 格式兼容 -> 结构校验 -> 候选覆盖、引用、角色和端点语义校验
  -> 只补齐不完整记录；主请求和修复请求使用同一记录 Schema 和 record_id
  -> 程序合并等价元素，保留差异路径，恢复全部原始引用
  -> 程序生成 UnifiedFSM + DivergenceMap + transition_sources
  -> 校验图引用及每个 spec/impl transition 恰好保留一次
```

比较会覆盖两侧的所有候选，不把未比较的候选视为无对应关系。默认每次最多 4 条判断记录、每条最多 16 个候选，请求内容预算为 60000 字节并预留反馈空间；证据按 ID 在请求中去重，候选块超过预算时继续拆分。单个比较仍超限时明确报错，不截断证据。可以通过 `fsm_build.merge_batch_records`（1..16）、`merge_candidate_limit`（1..64）和 `merge_request_bytes`（至少 8000）调整。完整候选覆盖会增加大图的请求次数；记录数和候选数限制约束单次请求的规模。

完整且有效的记录不重生成。以稳定 record_id 对整条判断原子验收：结构不完整或语义无效的记录尚未成为已验证事实，定向修复可以整体修订该记录，返回同一 Schema 和原 record_id；其他已验收记录固定不变。候选分类数组允许补充、移除或调整顺序，不按错误结果的数组长度或位置锁定，而重新检查请求候选 ID、分类互斥及完整覆盖。缺少差异条目的 kind、severity、rationale 等分析值时不分配默认值。明确标为不确定的候选写入 metadata.uncertainties，并保留两侧原始路径。只有所有对侧转换都已比较且没有已知或未决对应关系时，才单独请求 missing/extra 判断，避免把分块边界误报为差异。跨批次的等价关系若与差异判断矛盾，会拒绝组装并标明记录 ID。

记录级 `records[*].rationale` 是审计说明：遗漏、null 或空白时写入明确的“模型未提供说明，未推断语义论据”标记；已有 explanation/reason/summary/notes 注解可保留为说明，结构化注解以 JSON 表达。超长注解保留在原始响应中，记录级字段只写明保存位置与缺省原因，审计附带摘要，不截断后冒充完整论据。此处理同样适用于主请求、修复请求和单候选子判断，不因此再次请求模型。`differences[*].rationale` 则是差异结论的实际论据，继续要求非空且符合结构；不能用记录说明、审计标记或任意默认文字补造。

字段兼容采用 `utils/json_schema.py` 中的声明式 FieldPolicy，并通过 Schema 路径区分语义字段、容器和审计说明。默认将字段视为真实语义信息；只有显式登记的字段才能使用别名、单项容器转换或缺省说明，不采用 Schema 的 default 来补造分析。四类分类容器遗漏或为 null 时可恢复为 `[]`，但空容器只是没有提供分类，候选覆盖校验仍会找出未判断的候选，不能据此推断 unrelated 或 complete。缺少记录 ID 只在请求身份唯一时从上下文补齐，多记录不按数组位置认领。未知或冲突身份保留在审计中，缺少的已知请求另行定向修复。规则由记录契约和请求上下文决定，不按 RTSP、FTP 或其他协议分支。

共享结构校验器一次收集所有失败字段的路径、约束和原因，原始响应、修复前的完整结构问题与格式处理均写入对话审计。比较记录中嵌套的 kind、severity 或真实 rationale 缺失，也会定位到对应 candidate_id，只重评该候选；无法定位时才逐个重评本块候选。主请求、记录修复和单候选修复共用 Schema 与字段策略。修复上下文超过预算时可省略尚未验证的模型提案和缩减诊断文本，但原任务与输入证据不截断，完整诊断仍留在日志。

真实语义信息在有界修复后仍不完整时严格中止本轮合并，保留所有已验证 checkpoint，不生成本轮完整合并结果；不能将修复失败自动改成 uncertain、unrelated 或任意差异类型来完成任务。模型明确作出的不确定判断仍按既有规则保留。

状态可以没有直接引用。此时从原始图中选择至多一条出边和一条入边作为 `evidence_context`，保留所选转换的原始行为字段及全部引用，并标记来源、方向、相邻转换总数和是否覆盖全部相邻转换。它们是带出处的局部上下文，不是新增的状态直接证据，不能据样本推断缺失行为或完整状态语义；统一图中的状态直接引用不因此改写。请求收集、差异校验及差异工件恢复使用同一证据范围，差异可携带实际用于比较的转换上下文引用，输入索引保存上下文来源。两侧直接引用及上下文均为空的候选在主请求、子判断和修复请求中均显式列入 `evidence_constraints`；模型须对无法判断的候选明确选择 uncertain，不能无证据分配差异类型和严重程度。程序不自动替换模型判断，拒不满足约束时仍按修复预算严格中止。

合并结果构建版本与语义记录契约分开：本次证据上下文变更更新结果构建版本，使完整合并结果重新组装；仍使用同一记录契约，输入未改变且通过重新校验的记录缓存继续复用，带新上下文或新证据约束的记录按实际请求指纹重新判断。

`assessment` 是摘要，不与 `uncertain_ids` 强制双向等价。有明确未决候选时，程序将摘要同步为 `uncertain` 并记录原值；摘要为 `uncertain` 而候选列表为空时，保留为整条判断未决（`metadata.uncertainties.scope=record`）。该记录的匹配和差异仅保留在审计记录中，不用于合并元素、生成确定的差异或推断 missing/extra；其查询与整个候选块均受不确定性保护。候选身份、分类互斥及完整覆盖校验继续执行。不会因空的未决列表而擅自把不确定判断改为 complete。

枚举归一化在主请求和修复请求中使用相同的候选上下文。`assessment` 的大小写和明确的完成／未决同义词统一规范化；误填 `unrelated`、`equivalent`、`different` 等关系类别或遗漏摘要时，仅在四类候选分类具有合法结构、互斥且完整覆盖本次请求候选集合时，由程序生成完成度摘要。unmatched 任务还必须已有明确的 missing/extra 差异记录，不能从空结果推导完成。差异 kind 统一处理大小写、空格、连字符及驼峰拼写，severity 只规范化明确的 P0/P1/P2 编号表达。未分类候选、未知 ID、歧义类别和无法解释的优先级继续定向修复，不从 high/low 等标签擅自分配 P 编号；所有归一化保留原值与原因。

候选覆盖校验分别列出 missing、foreign、conflicting 和 duplicate ID，并回传本次允许的 ID 清单。返回原始名称／转换 ID 时，仅在当前候选块内具有唯一且精确的对应关系时归一到稳定 ID；同类完全重复的 ID 和相同差异条目去重，不按位置或模糊相似度猜测。比较记录结构不完整或覆盖无效时，保留能够独立通过结构及语义校验的分类，只把遗漏、冲突或无效候选拆成单候选判断；这些子判断使用同一记录契约、由 query/task/单候选生成的稳定 ID，并独立缓存。存在无法定位的 foreign ID 或整条未决判断时，重新逐个审查该块的全部候选，不能丢弃未知引用后便默认其余分类可信。单候选任务不再递归拆分，仍使用有界校验预算。子判断整体未决时，仅将该候选保留为未决，绝不把漏项自动归为 unrelated。程序合并子判断后重新校验完整父记录，审计中保存父子关系和覆盖修复前的清单。unmatched 任务的候选清单为空，其分类数组必须为空，missing/extra 差异使用 candidate_id=null。

所有统一状态和转换 ID、差异 ID 都由程序生成。统一状态名称使用稳定 ID，原名称保存在 `metadata.state_sources` 和状态描述；两侧初始状态保存在 `metadata.input_initial_states`，图的单一初始状态采用规范侧映射。语义等价的转换采用规范侧字段作为展示值，所有原始字段写入 `metadata.transition_variants`，全部原始证据取并集。不同语义的转换分别保留。

每条已验证记录立即原子保存到 `checkpoints/merge_decisions/<fingerprint>.json`，先保存同批全部有效记录，再处理失败项；可独立验收的候选片段也保存为单候选判断。完整批次另有 checkpoint，fingerprint 包含完整请求、记录契约和模型身份；重跑时重新验证摘要、结构和语义，整批未完成时优先复用单记录缓存，只请求剩余记录。合成父记录的 checkpoint 还保存带独立摘要的子判断及父子关系，恢复时核对请求身份并重新验证子判断，保留实际说明。`--force` 跳过这些缓存。最终 `merge_decisions.json` 保存稳定输入索引及所有语义判断，纳入阶段工件摘要；原始响应和格式处理记录继续写入 `findings/fsm_merge.llm.jsonl`。仍符合当前契约的已验证缓存可继续使用；旧单体合并 checkpoint 不适用于该记录契约，已完成的规范和实现阶段可继续复用。

当前会产生：

1. `missing_transition`
2. `extra_transition`
3. `guard_mismatch`
4. `state_mismatch`
5. `action_mismatch`
6. `error_handling_mismatch`

### 5. `reason()` 执行流程

默认 `reason`/`fuzz` 在加载统一图前校验阶段依赖。对有源码分析工件和阶段 checkpoint 的 run，先核对 implementation 已完成工件的 SHA-256；缺失或损坏时要求恢复 `build-impl`，不把遗留统一图当作有效结果。实现工件完整时直接复用，不重新扫描源码或重做连通性恢复；按当前实现能力校验或更新 specification，再按当前两侧 FSM 与 EvidenceTable 摘要校验或更新 merge。阶段失效只撤销 checkpoint，磁盘上的旧文件可能仍存在，不能仅凭文件存在就读取。

reasoning 也记录独立阶段 checkpoint，输入指纹包含 UnifiedFSM 内容、divergences 和模型配置，输出校验覆盖 directions、conflicts 和 conflict_reference_report。实现、规范或合并重建会同时失效 reasoning。默认 `fuzz` 在图与冲突指纹不一致、冲突输出变化或缺少 reasoning checkpoint 时重新生成冲突；中断后不会将旧冲突误用于新图。显式 `--fsm`/`--divergences`/`--conflicts` 输入以及没有受管源码分析的独立图仍按用户指定工件处理。

```text
reason(fsm, divergences)
  -> 失效旧 reasoning checkpoint
  -> 清理本轮 findings/*.jsonl 和 findings/*.llm.jsonl
  -> DirectionGenerator.generate(fsm, divergences)
  -> 从 UnifiedFSM transition evidence 收集已验证的源码证据
  -> 对每个 direction 依次运行三个 agent
  -> 每个 agent 输出 ReasoningFinding
  -> 写 findings/<agent>.jsonl
  -> 写 findings/<agent>.llm.jsonl
  -> ConflictDetector.detect(divergences, findings, fsm=unified_fsm)
  -> 写 conflict_reference_report.json
  -> 写 directions.json
  -> 写 conflicts.json
  -> 保存 reasoning 输入指纹及输出摘要
```

Agent 调用顺序固定为：

```text
for direction in directions:
  AttackerAgent.analyze(context)
  DefenderAgent.analyze(context)
  CrossLayerAgent.analyze(context)
```

LLM 行为：

1. `llm.provider=offline/mock/rule-based` 时使用规则 fallback，不请求远端模型。
2. OpenAI-compatible LLM 返回空响应、坏 JSON 或 schema 不满足时，agent 会记录失败并使用规则 fallback。
3. 每个 agent 与 LLM 的 system prompt、user prompt、response、schema_name、最终状态会写入 `findings/<agent>.llm.jsonl`。
4. 单个 agent 失败不会终止整轮 pipeline；错误会写入日志，其他 agent 继续执行。

ConflictDetector 会把 FSM divergence 和 agent finding 转为 `Conflict`，并按 P0/P1/P2 与 `risk_score` 排序。

生成 conflict 前，`FSMReferenceResolver` 使用 unified FSM 的 `metadata.state_sources` 和 `metadata.transition_sources` 把原始状态名、transition ID 映射为统一标识。Divergence 按 `impl_element`/`spec_element` 的来源侧解析，同名的两侧 ID 不混用；transition 目标转换为该统一边的源状态和边 ID。Finding 先统一引用，再按状态聚合 Attacker/Defender 判断。引用缺失、有歧义、映射目标不存在或 state 与 transition 源状态不一致时，拒绝该输入，其他合法输入继续生成 conflict。原始 finding 保留，`conflict_reference_report.json` 记录输入来源、接受后的统一标识和拒绝原因。历史完整 transition 标签只在端点与 trigger 精确且唯一匹配时接受，不做模糊状态推断。

### 6. `synthesize_and_fuzz()` 执行流程

```text
synthesize_and_fuzz(fsm, conflicts)
  -> PathPlanner.plan(fsm, conflicts)
  -> 写 candidate_paths.json (图上候选，无执行证明)
  -> PathCalibrator.calibrate(config, candidates)
  -> 写 path_calibration.json、calibrated_paths.json
  -> PathCalibrator.select(candidates)，按响应结果选择每个 conflict 的路径
  -> CrossLayerFuzzer.synthesize_interleavings(conflicts)
  -> CrossLayerFuzzer.transport_harness_manifest(planned_paths)
  -> 立即写 planned_paths.json
  -> 立即写 transport_harness_manifest.json
  -> StateAwareTestSynthesizer 将每条选中的候选路径扩展为 seed family
  -> 立即写 seed_intents.json
  -> 写 directed_generation.json，区分定向生成状态与 AFLNet 运行状态
  -> PathAwareFuzzer.prepare(config, planned_paths)
  -> 写 prepared/dry-run/error 快照:
       fuzz_result.json
       dynamic_analysis.json
       state_mapping.json
       seed_feedback.json
       crash_replay.json
       replanning_plan.json
       transport_harness_result.json
  -> prepared 时调用 PathAwareFuzzer.execute(...)
  -> AFLNet running 回调中周期性刷新:
       fuzz_result.json
       dynamic_analysis.json
       state_mapping.json
       seed_feedback.json
       crash_replay.json(status=pending)
       replanning_plan.json(status=pending)
       transport_harness_result.json(status=pending)
  -> AFLNet executed/timed-out/interrupted/error 后写最终快照:
       AFLNetDynamicAnalyzer.analyze(fuzz_result)
       AFLNetStateMapper.map(dynamic_analysis, planned_paths)
       SeedFeedbackAnalyzer.analyze(dynamic_analysis, seed_manifest)
       CrashReplayVerifier.verify(config, fuzz_result)
       ClosedLoopReplanner.plan(dynamic_analysis, planned_paths, conflicts, seed_feedback)
       TransportAwareHarness.execute(config, transport_manifest)
```

该阶段不会等 AFLNet campaign 完全结束后才第一次写 JSON。`duration_seconds=0` 表示 AFLNet 按用户配置持续运行，但 `planned_paths.json`、`seed_intents.json`、`seed_manifest.json`、`dynamic_analysis.json`、`state_mapping.json`、`seed_feedback.json`、`crash_replay.json`、`replanning_plan.json`、`transport_harness_manifest.json`、`transport_harness_result.json` 会在启动前或 running 回调中持续存在。未完成 campaign 的 replay/replan/transport 工件必须显式标记 `status=pending`，不能伪装为最终确认结果。

#### 6.1 PathPlanner

`PathPlanner` 把 unified FSM 当作候选生成器，按争议转换或状态的来源选择 `metadata.input_initial_states.impl/spec` 中的入口，缺少来源入口元数据的旧图沿用 `initial_state`；不在两侧入口间补造连接。搜索先从目标反向计算最少客户端请求数及对应边数，再按该距离引导有界候选搜索，跳过不能到达目标的分支，避免环路或序列化顺序耗尽预算。默认每个 conflict 最多 3 条，前缀最多 16 次客户端请求，最多展开 2000 个搜索节点；初始化、线程交接、回调等内部步骤保留在图路径和 guard 中，不占客户端请求深度，也不编码为请求。同一候选中每条边最多访问一次，允许自环，避免无限循环。最后附加争议 transition；它不会求解自然语言 guard，也不会把图上可达当成执行成功。

无法编码的 `client_send` 转换不能作为可发送前缀被静默跳过；争议转换本身无法编码时记录其 ID 和 trigger。只有内部事件的空消息路径不占用可发送候选名额，搜索会继续寻找真实的客户端循环路径；仍找不到时保留空路径及明确原因。`directed_generation.json` 额外记录每条路径的 `entry_state` 和全局 `message_path_count`，便于区分入口、搜索预算与请求编码问题。

```text
Conflict
  -> states: START -> ... -> conflict.state
  -> messages: transition.trigger 序列
  -> required_guards: 路径 guard
  -> mutation_points: 靠近冲突 transition 的消息下标
```

找不到路径时，路径会被标记为 `reachable=false`，表示本次有界搜索未找到候选，不证明实现中绝对不可达；这类记录仍带稳定 `candidate_id`，并标记 `calibration.status=not_executable`，方便审计。`reachable=true` 只保留旧接口的图上候选含义。候选包含内容派生的 `candidate_id`、有序 `transition_ids` 和 `calibration`；`candidate_id` 同时由状态、消息、guard 和 conflict 派生。

所有路径不可执行或未产生任何定向 seed intent 时，`directed_generation.json` 明确记录 `status=failed`、路径原因与零产出计数，日志输出 `directed generation failed`。`fuzz`/`run` 的 JSON 返回值和 `report.md` 同时展示该状态；即使 AFLNet 使用现有 corpus 或最小 fallback 继续运行，也不视为定向生成成功。有 seed intent 时记录 `status=generated`，仅表示生成了候选，不证明实际执行成功或覆盖增长。

规划启动日志和 `directed_generation.json` 都记录 `planner_version`，报告同时保存 `search_limits`。当前版本为 `directed-paths-v2-source-entry`。规划器版本更新不代表输入图已更新：实现连通性修复后，如果 UnifiedFSM 和 conflicts 仍来自旧 merge，换入口或扩大预算也无法补上缺失转换。默认 `fuzz` 会先按上述依赖链更新过期阶段，只复用有有效 checkpoint 的工件。这个过程可能调用模型重新构建规范、合并和推理，但不会重做已完成且工件完整的实现分析；从仓库目录执行 `python3 -m protolens.main fuzz --config ...` 可明确使用当前仓库模块。

#### 6.1.0 执行校准与路径选择

开启 `path_calibration.enabled` 后，`synthesize_and_fuzz()` 在准备 AFLNet corpus 前进行校准。目标必须已能通过 `aflnet.cmd` 中 `--` 后的命令独立启动。校准器沿用 `source_root`、`host`、`port`，先运行现有 `build_command`，然后对每条候选启动独立目标进程，在同一 TCP 连接中依次发送 `CorpusEncoder` 生成的实际消息。每条候选结束后关闭连接、终止并回收所启动的目标进程组，再进行下一条候选。AFLNet 本身仍只由 JSON 中 `aflnet.cmd` 启动，没有新增命令入口。

该模式仅支持本机回环地址，且要求目标端口开始时无人监听；发现已有 listener 会记录 `inconclusive`，不会向其发送候选协议消息。每次进程重启不等于文件系统、数据库等外部状态重置，实验环境应为可重复的测试实例。校准探测可能改变目标的外部数据，不能将其描述为无副作用的静态检查。

响应 oracle 支持 RTSP/HTTP 状态行、header 和 Content-Length body，以及 FTP/SMTP greeting、多行响应。TCP 分片、截断、连接关闭、响应大小上限和超时都会被处理。FTP/SMTP 的 2xx/3xx、RTSP/HTTP 的 2xx 计为该请求的正向响应；例如 FTP 331 仅表示 USER 得到了继续输入口令的响应，不能证明已认证。1xx、需要额外协议协商、transfer-encoding 等本轮未支持的情况保持 `inconclusive`。空响应不能当作成功。

| calibration.status | 含义 |
| --- | --- |
| `candidate` | 未执行：禁用、dry-run、预算耗尽或不支持的执行配置 |
| `response_accepted` | 这一条具体编码序列的每个请求均得到正向响应 |
| `rejected` | 收到 4xx/5xx 等拒绝响应，停止该候选并保存拒绝位置 |
| `inconclusive` | 启动失败、端口占用、超时、断连、解析不完整或不支持的响应 |
| `not_executable` | 没有可发送的候选消息或图搜索没有得到候选 |

每条结果记录 `accepted_prefix_length`、逐消息 `response_code`、请求 SHA256、消息和 transition 下标；拒绝时记录 `failure_index`。不保存完整原始响应或请求内容到校准日志。所有结果都保留 `state_verified=false`：正向响应不证明到达 LLM 命名的内部状态，也不证明新增覆盖率。全局 IPSM 标签或 queue 文件名不参与这里的执行校准。

选择时先优先保留图上可达、具有消息且未标记 `not_executable` 的候选，再按完整正向响应、成功响应前缀长度、消息数更少排序，避免禁用校准或预算耗尽时空路径因“更短”而挤掉可发送路径。每个 conflict 选一条供现有 synthesis 消费，所有替代候选及失败证据保留。没有成功候选时继续保留探索路径，不把单次拒绝解释为 FSM transition 永远不可达，不删除原始 FSM。负向变体仍可能产生拒绝响应，基线的校准结果不自动继承为变体的成功证明。

工件链路：`candidate_paths.json` 保存探测前候选；`path_calibration.json` 保存结果和选中的 ID；`calibrated_paths.json` 保存所有附带结果的候选；`planned_paths.json` 保存实际交给 synthesis 的路径及跨层路径；`seed_intents.json` 和 `seed_manifest.json` 通过 `source_candidate_id` 关联来源；`state_mapping.json` 同时保留选中路径的校准结果。每轮重新执行，不复用旧环境下的正向响应证明。

在现有配置中增加以下字段，并设置现有 `aflnet.dry_run=false`：

```json
{
  "path_calibration": {
    "enabled": true,
    "max_candidates": 3,
    "max_depth": 16,
    "max_expansions": 2000,
    "max_probes": 30,
    "startup_seconds": 3.0,
    "timeout_seconds": 2.0
  }
}
```

```bash
python3 -m protolens.main fuzz --config /absolute/path/to/config.json
python3 -m unittest tests.test_path_calibration
```

默认 `enabled=false`，避免现有实验自动增加目标执行；此时仍生成多候选并显式保留未验证状态。`dry_run=true` 无论校准开关如何都不会启动探测。总探测数由 `max_probes` 限制，超出预算的候选保持未验证。本轮使用现有编码器，因此动态 Session、真实凭据、数据连接等仍可能导致拒绝或未决；校准会如实暴露这些输入实现限制，并不会自动修复这些前置条件。还未提供覆盖率插桩 oracle，因此论文应报告“响应校准的候选选择”，不能宣称“已证明内部 FSM 状态或覆盖率提升”。

#### 6.1.1 StateAwareTestSynthesizer

`PathPlanner` 负责生成候选，`PathCalibrator` 用执行结果选择路径；`StateAwareTestSynthesizer` 将选中路径扩展成可审计的 seed family。当前每条候选 path 会按协议和 guard 生成以下类型的 `SeedIntent`：

1. `baseline_valid_prefix`：为兼容保留的变体名称，保持选中路径作为对照 seed；是否收到正向响应以校准结果为准，不能从名称推断有效性。
2. `direct_divergent_trigger`：从 conflict transition 中解析争议触发命令，尽早探测实现是否接受。
3. `missing_guard_material`：移除或省略 session/auth/transport/data-connection 等 guard 材料。
4. `stale_session_value`：替换陈旧或错误的 session/auth 材料。
5. `malformed_guard_field`：在 guard 相关字段上生成畸形值。
6. `wrong_message_order`：把边界命令移到前置条件之前。
7. `duplicate_boundary_message`：重复 mutation point 附近的命令，测试幂等和状态复用。
8. `recovery_after_error`：先发送错误边界命令，再发送有效前缀，测试 parser/state recovery。

输出 `seed_intents.json`，每个条目包含 `seed_id`、`conflict_id`、`family_id`、`variant`、`objective`、`messages`、`mutation_points`、`required_guards`、`expected_feedback` 和 `priority`。这些字段会继续进入 corpus manifest、queue 权重和 feedback 归因，避免 FSM/agent 语义在最后被压缩成几条重复命令序列。

#### 6.2 CrossLayerFuzzer

`CrossLayerFuzzer` 针对 `cross_layer_contamination` 生成跨层意图路径，例如 reset、half-close、TLS renegotiation 等。普通 AFLNet seed 无法表达的路径会标记：

```text
reachable=false
reason="requires a transport-aware harness; plain AFLNet corpus cannot encode connection reset"
```

这些路径不会进入普通 AFLNet seed corpus，但会进入 `transport_harness_manifest.json`。

#### 6.3 PathAwareFuzzer 与 AFLNetAdapter

`PathAwareFuzzer.run()` 保留为兼容入口，内部仍调用 `AFLNetAdapter.prepare_and_run()`；pipeline 使用 `prepare()` 与 `execute()` 分阶段落盘：

```text
prepare(config, planned_paths)
  -> command = _build_command(config)
  -> 从 command 中解析 -i、-o、可选 -x
  -> 将 seed_intents 编码并按 payload SHA-256 去重后写入 -i 指向的真实目录
  -> 写 seed_manifest.json，记录 seed_id / variant / objective / byte_ranges / payload_sha256 / priority
  -> 将 dictionary 写入 -x 指向的真实文件；无 -x 时仅写 run_dir 下审计字典
  -> 按 seed 维度写 aflnet_queue_weights.json/tsv 到 run_dir
  -> dry_run=true: 返回 FuzzResult(mode="dry-run")
  -> live 且缺少 -i/-o: 返回 FuzzResult(mode="error")
  -> live 且 binary 可解析: 返回 FuzzResult(mode="prepared")

execute(config, prepared)
  -> 如存在 build_command，先执行 build_command
  -> subprocess.Popen(command, env={"AFLNET_PROTO_SCHEDULE": ...})
  -> 立即触发 running 进度回调，包含 process_id/started_at
  -> duration_seconds=0: 不设置等待截止时间，持续刷新 running 快照
  -> duration_seconds>0: 超时后清理进程组并返回 timed-out
  -> Ctrl-C/KeyboardInterrupt: 清理进程组并返回 interrupted
  -> 收集 replayable-crashes/replayable-hangs/crashes/hangs
```

旧版本曾把 seed 固定写入 `run_dir/corpus`，但 AFLNet 实际消费的是 `aflnet.cmd -i` 指定目录。当前实现以 `aflnet.cmd` 为唯一真实来源：

```text
aflnet.cmd = [
  "/path/to/afl-fuzz",
  "-i", "/real/input/corpus",
  "-o", "/real/output",
  "-x", "/real/protocol.dict",
  "-N", "tcp://127.0.0.1/2121",
  "-P", "FTP",
  "--",
  "/path/to/server"
]

ProtoLens corpus_dir      = /real/input/corpus
ProtoLens output_dir      = /real/output
ProtoLens dictionary_path = /real/protocol.dict
```

关键约束：

1. `_build_command()` 只读取 `config.aflnet.cmd`。
2. ProtoLens 不展开占位符、不合成 AFLNet 命令、不从 `binary`、`run_command`、`extra_args` 或其它字段补 AFLNet 参数。
3. JSON 中 `aflnet.cmd` 必须自己写好 `-i`、`-o`、`-N`、`-P`、`-D`、`-x`、目标程序和 `--` 分隔；live 模式缺少 `-i/-o` 会结构化报错。
4. 外部 `-i` 目录可能已有用户 seed，ProtoLens 只通过 `aflnet_corpus_manifest.json` 清理上一次自己生成的 seed，不删除用户文件。
5. 外部 `-x` 字典会保留已有 token，只追加或更新 `protolens_tok_*`。
6. ProtoLens 只额外设置环境变量 `AFLNET_PROTO_SCHEDULE` 和 `AFLNET_PROTOLENS_IMPORT_DIR`。前者用于仓库内 patch 过的 `afl-fuzz` 读取 queue weight TSV，后者用于运行时监控 agent 注入新 seed；二者都不改变 `aflnet.cmd`。

#### 6.4 动态反馈与闭环工件

`AFLNetDynamicAnalyzer` 读取 AFLNet 输出目录：

```text
fuzzer_stats
plot_data
ipsm.dot
queue/
replayable-crashes/ 或 crashes/
replayable-hangs/ 或 hangs/
```

输出 `dynamic_analysis.json`，包含 stats、plot 最新行、IPSM 节点/边、queue/crash/hang 计数和 health signals。

`AFLNetStateMapper` 使用 `ipsm.dot` 标签和 queue 文件名，把 planned path 映射为：

```text
observed | unobserved
matched_states
queue_files
```

没有证据时保持 `unobserved`，不编造覆盖。

`ClosedLoopReplanner` 根据 crash、无 stats、无 IPSM edge、execs/sec 等信号生成 `replanning_plan.json`。下一轮执行 `fuzz`/端到端任务时，`AFLNetAdapter.prepare()` 会读取同一 `run_dir/replanning_plan.json`，`CorpusEncoder.write_seed_queue_schedule()` 将 `next_round_seed_priorities` 合并进 `aflnet_queue_weights.json/tsv`。因此 replan 不再只是建议工件，而是下一轮 corpus schedule 的真实输入；运行中的 `afl-fuzz` 仍按启动时加载的 schedule 工作，新的权重会在下一轮 campaign 生效。

`SeedFeedbackAnalyzer` 读取 `seed_manifest.json` 和 AFLNet 动态输出，生成 `seed_feedback.json`。当前格式为 `protolens.seed_feedback.v2`，归因只使用 AFL/AFLNet 文件名中的精确关系：

```text
queue/id:000001,orig:<seed_file>        -> 物理 seed 的 direct queue ID
queue/id:000010,src:000001,...          -> 继承 src queue 的 root seed IDs
crashes/id:000020,src:000010,...        -> 通过 src queue ID 归因到 root seed IDs
hangs/id:000021,src:000001+000002,...   -> splice 父队列的多个 root seed IDs
```

`seed_feedback.json` 会输出每个 seed 的 `queue_ids`、`direct_queue_ids`、`derived_queue_ids`、`queue_matches`、`crash_matches`、`hang_matches` 和 `attribution_basis=exact_orig_or_queue_src_lineage`。共享 `conflict_id`、共享 family 或字符串前缀不会再导致串归因。

IPSM 状态标签是 campaign-global observation，不是 per-seed execution proof。`global_state_observation` 单独记录全局 `node_labels`/`edge_pairs`；每个 seed 只保留 `global_state_overlap` 作为审计辅助。未出现精确 queue/crash/hang lineage 的 seed 即使状态名出现在 IPSM 中，也保持 `status=unobserved`，不会被标记为 `state_observed`。

`ClosedLoopReplanner` 现在会把 `seed_feedback` 纳入下一轮调度，输出 `seed_actions` 与 `next_round_seed_priorities`。被 queue/crash/hang 精确归因的 variant 会建议扩展；多次未观察到的 variant 会建议降权或抑制。状态标签 overlap 只作为全局上下文，不参与 seed observed 计数。

#### 6.5 MonitorAgent 运行时覆盖率闭环

详细职责、逐步流程、状态与配置说明见 [MonitorAgent 功能与执行流程](MONITOR_AGENT.md)。

`MonitorAgent` 在 AFLNet running 回调中周期性工作：

```text
AFLNetDynamicAnalyzer.analyze(fuzz_result)
  -> MonitorAgent.observe(dynamic_analysis, planned_paths, conflicts)
  -> 比较 paths_total / last_path / bitmap_cvg / ipsm_nodes / ipsm_edges / queue_count / crash_count / hang_count
  -> 覆盖率签名在 stagnation_seconds 内无变化且满足执行数阈值时，调用 LLM 做瓶颈分析
  -> LLM 按 protolens_monitor_seed_candidates JSON Schema 返回 bottleneck_summary 和 seed_candidates
  -> ProtoLens 校验 conflict_id、client message 序列、AFLNet seed 可表达性
  -> 对 message 序列 canonical key 和 encoder 生成后的 payload SHA-256 做去重
  -> 由未重复的 LLM message 序列 + protocol encoder 生成 breakthrough seed
  -> 写入 run_dir/monitor_import_queue/
  -> 记录 monitor_seed_manifest.json、findings/monitor_agent.jsonl、findings/monitor_agent.llm.jsonl 与 monitor_agent_report.json
```

监控 agent 不伪造覆盖增长。它只根据真实 `fuzzer_stats`、`plot_data`、`ipsm.dot` 和 queue 目录判断瓶颈；停滞后必须由 LLM 输出结构化瓶颈分析和候选 seed。ProtoLens 不把候选 seed 直接标记为新覆盖，只把它编码为普通 AFLNet 原始协议请求流，并保留 guard、mutation point、conflict、LLM rationale、expected_new_coverage 等审计信息。若 LLM 离线或返回无效 JSON/Schema，状态会记录为 `llm_failed`，不会用规则 seed 冒充模型结果。

MonitorAgent 的 LLM 上下文现在包含压缩后的 `seed_feedback`：已观察/未观察 seed 样例、variant 汇总、conflict 汇总和历史 monitor seed hash。模型应基于这些反馈生成突破性 seed，避免重复输出已经被初始 corpus 或历史 monitor 尝试过的 payload。

为了避免同一瓶颈反复消耗模型费用并写入完全相同的 seed，`MonitorAgent` 会维护 `run_dir/monitor_seed_manifest.json`。该 manifest 保存历史 monitor seed 的 canonical key、payload SHA-256、每个 coverage signature 的成功 LLM 调用计数、失败计数和 retry-after 时间。启动或重启后，monitor 会加载 manifest，并扫描 `monitor_import_queue/` 中已有的 `src:protolens_monitor` seed，把历史 payload hash 纳入去重集合。

默认 `monitor_agent.max_llm_calls_per_stagnation_signature=1` 只限制成功分析次数。LLM 临时失败不会消耗成功预算，而是写入 `coverage_llm_failures` 并按 `monitor_agent.llm_failure_backoff_seconds` 指数退避；退避窗口内返回 `stagnant_llm_backoff`，失败超过 `monitor_agent.max_llm_failures_per_stagnation_signature` 后返回 `stagnant_llm_failure_suppressed`。如果模型返回与历史相同的 message 序列或最终 payload，则候选会进入 `skipped_candidates`，原因是 `duplicate_monitor_seed`。

Monitor 导入用例的执行路径按种子保存，包含未被 AFLNet 保留的用例。`afl-fuzz` 在首次 `run_target()` 后、`save_if_interesting()` 校准重放前，将完整状态 ID 序列及对应原始响应码（初始/无映射状态为 null）、每条已尝试发送请求的字节范围及累计响应状态序列、分类后的 AFL feedback bitmap 写入 `monitor_import_queue/.traces/<seed_name>`；`.processed/<seed_name>` 中的 `execution_trace_written` 标明是否成功记录。bitmap 保存非零 slot 与命中计数桶及哈希，它包含所选 feedback 模式的数据，不代表无碰撞的源码边或有序源码执行轨迹。

启用 `source_coverage` 后，采集器也会重放已有 `executed=true` 回执的 monitor 导入文件，不要求它进入 AFLNet queue。`source_coverage/monitor/<seed_name>.json` 仅保存种子名、payload SHA-256、重放状态、采集完成时的全局覆盖率摘要及本次新增覆盖，不保存单种子的逐文件计数。所有成功重放的行、分支和函数执行次数合并到全局累计覆盖，发布到 `html/latest.json`。失败重放会记录失败原因，不宣称获得了覆盖。这些源码结果来自独立 gcov 目标，不能当作 AFLNet 二进制首次执行的精确轨迹。

pipeline 在运行回调及结束时刷新 `monitor_seed_manifest.json` 中每个种子的 `execution_receipt.execution_path` 和 `execution_receipt.source_coverage`，不依赖停滞或 LLM 预算。下一次 LLM 分析包含状态路径、重放摘要及 `feedback.json` 提供的全局覆盖反馈；完整 bitmap 仍保存在执行路径工件中，逐文件源码计数仅保存全局累计值。历史回执没有路径时标记 `unavailable`，待导入用例标记 `pending_import`。

#### 6.6 Seed 参数与 Intent 审计关系

`CorpusEncoder` 不再把模型给出的具体参数压成固定模板。FTP、SMTP、HTTP/DAAP-HTTP、RTSP encoder 会保留 message 中的目标字段和参数，例如：

```text
CWD /one      -> CWD /one\r\n
CWD /two      -> CWD /two\r\n
MAIL FROM:<a@example.com> -> MAIL FROM:<a@example.com>\r\n
GET /server-info --host=127.0.0.1 -> GET /server-info HTTP/1.1
PLAY /media --session=ABC123 -> Session: ABC123
SETUP /media --transport=RTP/AVP/TCP;unicast;interleaved=2-3
```

对于内容去重，`seed_manifest.v2` 将一个物理 seed 关联到多个 logical intent：保留的 entry 含 `coalesced_intents`，重复 payload 的 intent 会在 `skipped` 中记录 `physical_seed_id` 与 `physical_seed_file`。这样 corpus 不重复写相同 payload，但 candidate、variant、objective、mutation point、expected feedback 的审计关系不会丢失。

响应绑定已接入 `PathCalibrator` 的真实执行器。校准时 `_ResponseReader` 会记录 RTSP/HTTP 响应头；RTSP `SETUP` 等响应中的 `Session` 会提取到 `response_bindings`，并在后续 `PLAY`、`PAUSE`、`TEARDOWN`、`GET_PARAMETER` 消息没有显式 `--session=`、`--omit-session`、`--stale-session` 或 malformed guard 指令时自动追加真实 `--session=<value>`。每个 probe event 会记录 `message`、`bound_message`、`response_headers` 和 `bindings_after_response`，后续 synthesis 使用校准后的 `path.messages` 保留成功前缀中的真实会话值。

为了让运行中的 AFLNet 立即消费这些 seed，仓库根目录 `afl-fuzz.c` 增加了 `AFLNET_PROTOLENS_IMPORT_DIR` 导入器。AFLNet 主循环会扫描该目录，执行每个未处理 seed，并且只有 `save_if_interesting()` 观察到真实新覆盖、crash 或 hang 时才加入 AFL 队列。成功导入的 queue entry 会设置更高 `handicap` 并跳到队尾优先 fuzz；未产生新覆盖的 seed 只会写 `.processed` 标记，不会被当成有效覆盖成果。

#### 独立 gcov 目标与全局源码覆盖率

`source_coverage.enabled=true` 时，pipeline 在 AFLNet 启动前初始化独立收集器，并在后台监听 AFLNet 输出目录的 `queue/`。新文件稳定后逐个重放，将计数合并到全局累计覆盖，仅保存每个用例的处理摘要，不再创建 `html/snapshots/` 或 `case_coverage.json`；相同内容的新文件也会单独收集。已有 queue 在首次启动时补采。收集器独立于 MonitorAgent 的模型请求运行，AFLNet 结束时处理剩余 queue，再发布最终覆盖率。收集速度低于 queue 增长速度时，页面显示待处理数量，仍按用例逐个执行。

fuzz 目标继续使用 `aflnet.cmd` 中的 AFLNet 插桩程序；覆盖率目标由 `source_coverage.target_cmd` 单独指定。两者使用不同的服务端口，例如 live555 使用 8554，live555-cov 使用 8555。独立目标每个用例重新启动，并使用该用例专属的 `GCOV_PREFIX`、`GCOV_PREFIX_STRIP=0` 收集 `.gcda`，不读取或清空构建目录中的历史 `.gcda`。收集器复制 `.gcno` 到专属目录，调用与编译器版本匹配的 `gcov --json-format --branch-probabilities --branch-counts`，基于原始计数计算累计覆盖及当前用例新增覆盖。不要求安装 gcovr、lcov 或前端依赖。

配置的旧版 gcov 不支持 `--json-format` 时自动改用 `--intermediate-format`。GCC 4–8 的仅声明编译单元可能只产生包含 magic、version、stamp 的 `.gcno` 文件头（可带零结束标记），不含函数记录，gcov 成功退出却不生成 `.gcov`。采集器仅在确认该格式且没有错误诊断时将其作为空覆盖单元处理；`<文件>:no functions found` 属于这类空单元的正常诊断，允许与缺失 `.gcda` 的“assuming not executed”提示一起出现。仍要求 gcov 成功退出、文件头确认没有函数记录，且 stderr 不含其他诊断。跳过原因及原始输出记录到 `source_coverage/gcov_empty_units.json`，不添加虚假的可执行行或覆盖计数。普通 `.gcno` 缺失报告仍报错，错误包含 gcov 程序名及 stdout/stderr，便于区分版本不匹配、文件损坏和输出失败；整个构建没有可采集源码时仍终止。

配置示例见 `benchmarks/rtsp_live555_coverage.example.json`。把其中的 `source_coverage` 段加入实际 fuzz 配置后，`fuzz`/`run` 自动收集；示例自身用于独立收集现有 queue，`aflnet.dry_run=true` 不影响独立 `coverage` 命令。`build_root` 要包含这份覆盖率二进制对应的全部 `.gcno`；`source_root` 是覆盖率版本源码根目录，文件路径相对此目录展示。编译时建议使用 `--coverage -O0 -g`，保持源码、二进制和 `.gcno` 同一版本。gcov JSON 与 GCOV_PREFIX 的语义以 [GCC gcov 文档](https://gcc.gnu.org/onlinedocs/gcc/Invoking-Gcov.html) 和 [覆盖数据重定位文档](https://gcc.gnu.org/onlinedocs/gcc/Cross-profiling.html) 为准。

覆盖率目标必须在配置的 `shutdown_signal` 后正常退出并刷出 gcov 计数。仓库 ProfuzzBench live555-cov 补丁为 SIGUSR1 注册了 `exit(0)` 处理；其他目标应提供等价机制并配置相应信号。未退出、重放失败、gcov 版本不匹配或没有产生专属 `.gcda` 时，该用例仅记录 `status=failed` 和错误摘要，不生成单独的 JSON 覆盖详情或 HTML；不把缺失数据当作零新增覆盖的成功执行。不要用 SIGKILL 作为正常收集信号。失败用例也保留处理记录，修复目标/编译配置后使用新的 run_dir 重采，避免混合不同构建的覆盖。进程锁阻止同一 run_dir 同时运行两个收集器；构建签名变化时拒绝复用旧计数。

独立收集命令支持已有实验或原生 AFLNet 结果：

```bash
# 一次性处理当前 queue，完成后退出
python3 -m protolens.main coverage --config benchmarks/rtsp_live555_coverage.example.json --once

# 持续监听 queue，并按配置提供 HTTP 页面；Ctrl+C 停止
python3 -m protolens.main coverage --config benchmarks/rtsp_live555_coverage.example.json

# 覆盖率采集结束后单独查看已有报告
python3 -m protolens.main coverage-serve --run-dir runs/rtsp-live555-coverage --port 8080
```

`coverage --output-dir /path/to/aflnet-output` 可以覆盖 queue 所在输出目录；未指定时从 `aflnet.cmd -o` 读取。报告位于 `run_dir/source_coverage/html/index.html`。HTTP 默认仅监听 `127.0.0.1`，`source_coverage.http_port=0` 关闭 HTTP；用户可显式设置 `http_host` 或 `coverage-serve --host` 以选择监听网卡。服务只提供生成的 HTML 目录，拒绝指向目录外的符号链接，不直接暴露配置、原始 queue 或内部 checkpoint。pipeline 结束后后台 HTTP 服务关闭，可用 `coverage-serve` 继续查看。

容器使用 Docker 桥接网络时，主机访问网页需要同时配置容器内监听地址和主机端口映射。以 `benchmarks/ftp_fftp_openai.json` 为例，`source_coverage.http_host` 设置为 `0.0.0.0`，`http_port` 为 `8881`；创建容器时在原有 `docker run` 参数中增加 `-p 127.0.0.1:8881:8881`，然后在 Docker 主机打开 `http://127.0.0.1:8881/`。Compose 对应 `ports: ["127.0.0.1:8881:8881"]`。主机端口和容器端口可以不同，浏览器使用主机端口。映射到主机 `127.0.0.1` 适用于主机本地访问。端口映射用法见 [Docker 文档](https://docs.docker.com/engine/network/port-publishing/)。

`source_coverage.host` 是覆盖率目标的协议服务地址，继续使用 `127.0.0.1`；它与网页的 `http_host` 是两个独立配置。修改 JSON 不会改变已启动 HTTP 服务的监听地址，需要重启对应服务。已有容器缺少端口映射时，需通过创建该容器的启动配置添加映射并重建容器，单纯 `docker restart` 不会添加映射。重建前应确认实验数据保存在挂载目录或卷中。

采集器完成初始化后才启动 HTTP；初始化失败、`aflnet.dry_run=true` 的 pipeline、尚未进入 fuzz 阶段或执行 `coverage --once` 时，不会启动持续的网页服务。已有报告可以在容器内单独提供，无需重新 fuzz；若同一端口已被占用，应选择另一个已映射的端口：

```bash
python3 -m protolens.main coverage-serve \
  --run-dir /home/ubuntu/experiments/runs/ftp-fftp-openai \
  --host 0.0.0.0 --port 8881
```

`coverage-serve` 使用命令行的 `--host`、`--port`，不会读取 benchmark JSON 中的 HTTP 配置。RTSP 配置若使用 `8080`，应相应设置 `http_host` 并映射 `8080` 端口。

可视化页面包含全局行/分支/函数覆盖率、累计覆盖率曲线、文件筛选、累计源码执行次数、未覆盖行与部分分支，以及每次用例重放的覆盖增量摘要。页面只展示最新全局覆盖详情，不提供逐用例历史 HTML 链接。源码按构建共享保存，全量覆盖数据覆盖更新，避免随种子数量重复保存；处理摘要仍随种子数量增长。这里的 gcov 分支覆盖率与 AFLNet bitmap 槽位或 IPSM 状态边不是同一个指标。

`source_coverage/feedback.json` 以 `scope=global` 标明全局覆盖，包含真实累计覆盖率、未覆盖行/分支/函数、带行号的有限源码片段及最近用例增量；`dynamic_analysis.json.source_coverage` 与 MonitorAgent prompt 接入此反馈，覆盖增长也纳入停滞签名。MonitorAgent 优先围绕实际 execution frontier 生成针对未覆盖区域的候选，并在 `expected_new_coverage` 中指出文件/行及所需输入或 guard。它仍遵守候选路径、消息合法性、去重和导入校验；源码未覆盖并不保证该区域能通过当前网络 harness 到达，gcov 版本上的新增覆盖也不自动证明 AFLNet 版本获得相同覆盖。

产物：`source_coverage/checkpoint.json` 保存构建签名、全局累计计数及处理记录；`html/latest.json` 保存最新全局覆盖详情，`html/history.json` 仅保存处理摘要，`html/status.json` 保存采集状态，共同驱动实时页面；`feedback.json` 向 MonitorAgent 提供全局覆盖率、未覆盖区域和最近用例增量。采集进程重启后跳过已处理文件，避免重复累计。旧 checkpoint 中的快照引用会在加载时移除，累计计数和处理记录继续复用；既有 `html/snapshots/` 文件不会自动删除，确认不再需要历史报告后可清理该目录，不影响全局覆盖恢复。

#### 6.6 Crash replay 与最小化

`CrashReplayVerifier`：

```text
查找 replayable-crashes/ 或 crashes/
  -> 解析 aflnet.cmd 中 -- 后面的 target command
  -> 查找 aflnet-replay
  -> 启动 target command
  -> 执行 aflnet-replay seed PROTOCOL port timeout
  -> 观察 target 是否非零退出
  -> confirmed=true 时做 bounded deletion minimization
```

确认标准是 replay 后目标进程出现可观察的非零退出。无法确认时不会把 crash 标记成已验证。

#### 6.7 TransportAwareHarness

`TransportAwareHarness` 默认关闭：

```json
"transport_harness": {
  "enabled": false,
  "timeout_seconds": 3.0,
  "use_tls": false,
  "verify_tls": false,
  "max_actions": 20
}
```

开启后，它会读取 `transport_harness_manifest.json` 中普通 AFLNet seed 无法表达的动作，并通过 socket 执行：

1. TCP connect。
2. 协议消息 send。
3. TCP half-close。
4. TCP reset。
5. reconnect。
6. TLS handshake。

TLS renegotiation 或 TLS socket 上无法强制 TCP RST 的场景会在 `transport_harness_result.json` 中标记 `supported=false` 和具体原因。

### 7. `write_report()` 执行流程

```text
write_report(fsm, divergences, conflicts, planned_paths, fuzz_result)
  -> 汇总协议、target、FSM、divergence、conflict、fuzz mode
  -> 输出 Top Conflicts
  -> 输出 Planned Paths，包括 candidate_id、calibration.status、accepted_prefix_length
  -> 输出 AFLNet Command
  -> 读取 path_calibration.json
  -> 读取 dynamic_analysis.json
  -> 读取 state_mapping.json
  -> 读取 seed_feedback.json
  -> 读取 crash_replay.json
  -> 读取 replanning_plan.json
  -> 读取 transport_harness_result.json
  -> 读取 monitor_agent_report.json
  -> 写 report.md
```

报告只汇总已有 artifact；如果某个动态工件不存在，不会生成假数据。

### 8. 子命令之间的文件依赖

分步执行时，命令依赖关系如下：

```text
init
  -> config.json

build-impl --config config.json
  -> implementation_transition_facts.json
  -> implementation_evidence_table.json
  -> implementation_source_manifest.json
  -> impl_fsm.json

build-spec --config config.json
  -> 读取 implementation_transition_facts.json
  -> spec_fsm.json

merge-fsm --config config.json
  -> 读取 spec_fsm.json / impl_fsm.json / implementation_evidence_table.json
  -> unified_fsm.json
  -> divergences.json
  -> merge_decisions.json

build-fsm --config config.json
  -> 按上述三个阶段执行或命中 checkpoint 后跳过

reason --config config.json
  -> 读取 unified_fsm.json
  -> 读取 divergences.json
  -> directions.json
  -> findings/*.jsonl
  -> findings/*.llm.jsonl
  -> conflicts.json

fuzz --config config.json
  -> 读取 unified_fsm.json
  -> 读取 conflicts.json
  -> 读取 divergences.json
  -> candidate_paths.json
  -> path_calibration.json
  -> calibrated_paths.json
  -> planned_paths.json
  -> seed_intents.json
  -> corpus/
  -> seed_manifest.json
  -> dictionaries/
  -> aflnet_queue_weights.json
  -> aflnet_queue_weights.tsv
  -> fuzz_result.json
  -> dynamic_analysis.json
  -> state_mapping.json
  -> seed_feedback.json
  -> crash_replay.json
  -> replanning_plan.json
  -> transport_harness_manifest.json
  -> transport_harness_result.json
  -> monitor_agent_report.json
  -> report.md
```

`build-impl`、`build-spec`、`merge-fsm` 都支持 `--force`；`build-fsm` 默认恢复全部依赖并可用 `--force` 重建。`reason` 和 `fuzz` 支持通过 `--fsm`、`--divergences`、`--conflicts` 指定替代 artifact 路径，便于复用或人工编辑中间结果。

## 三个核心创新点

### 1. Protocol State Machine as First-Class Object, PSMCO

传统 fuzzing 往往把协议状态当作隐含副产物。ProtoLens 将 FSM 显式建模为核心中间表示：

```text
ProtocolFSM
  states
  transitions
  messages
  guards
  actions
  error_states
  terminal_states
  evidence
```

FSM 的每个节点和边都保留证据来源，包括在线检索到的 RFC 章节、模型引用且经原文校验的源码位置、agent 推理片段和动态执行观察。

### 2. Adversarial State Reasoning, ASR

ProtoLens 使用角色分离的 agent 进行状态级安全推理：

| Agent | 关注点 | 典型问题 | 输出 |
|------|--------|----------|------|
| AttackerAgent | 可利用性 | 如何绕过 guard、污染状态、触发未定义路径？ | 攻击假设、前置条件、候选输入 |
| DefenderAgent | 防护与约束 | 代码中有哪些检查、状态约束、重置逻辑？ | 安全评估、防护证据、风险反驳 |
| CrossLayerAgent | 跨层交互 | TLS、HTTP、RTSP、认证层之间是否共享或污染状态？ | 跨层路径、污染点、同步异常 |

当 AttackerAgent 高置信度认为某状态可利用，而 DefenderAgent 高置信度认为该状态受保护时，这种“推理冲突”会被视为需要动态验证的高价值目标。

### 3. Cross-Layer State Contamination Testing, CLSCT

很多真实协议异常来自层间状态不同步。例如：

1. TLS renegotiation 改变底层连接安全属性，但上层 HTTP parser 沿用旧状态。
2. RTSP session 状态变化后，RTP/RTCP 资源仍然可被旧 token 访问。
3. 认证层失败后，业务层请求处理器仍保留部分权限上下文。

ProtoLens 将这些跨层状态污染建模为独立冲突类型，并优先交给 CrossLayerFuzzer 生成交错序列。

## 项目结构

目标 Python 包结构：

```text
protolens/
├── __init__.py
├── config.py
├── pipeline.py
├── main.py
│
├── fsm/
│   ├── fsm_model.py
│   ├── llm_support.py
│   ├── spec_fsm_builder.py
│   ├── impl_fsm_builder.py
│   ├── merge_records.py
│   └── fsm_merger.py
│
├── agents/
│   ├── base_agent.py
│   ├── direction_agent.py
│   ├── attacker_agent.py
│   ├── defender_agent.py
│   ├── cross_layer_agent.py
│   └── conflict_detector.py
│
├── fuzzer/
│   ├── path_planner.py
│   ├── path_aware_fuzzer.py
│   ├── cross_layer_fuzzer.py
│   ├── aflnet_adapter.py
│   ├── aflnet_feedback.py
│   └── transport_harness.py
│
├── tools/
│   ├── rfc_parser.py        # 兼容保留，FSM pipeline 不调用
│   ├── static_analysis.py   # 兼容保留，FSM pipeline 不调用
│   └── corpus_encoder.py
│
├── utils/
│   ├── llm_client.py
│   ├── logger.py
│   └── artifact_store.py
│
└── benchmarks/
    ├── rtsp_live555.json
    ├── ftp_lightftp.json
    └── tls_http.json
```

现有 AFLNet 代码保留在仓库根目录。ProtoLens 通过 `fuzzer/aflnet_adapter.py` 调用 AFLNet，而不是把 Python 逻辑混入 C fuzzing 主循环。

## 核心数据模型

### ProtocolFSM

```python
@dataclass
class ProtocolFSM:
    protocol: str
    version: str | None
    states: dict[str, State]
    transitions: list[StateTransition]
    initial_state: str
    terminal_states: set[str]
    error_states: set[str]
    metadata: dict[str, Any]
```

### StateTransition

```python
@dataclass
class StateTransition:
    source: str
    target: str
    trigger: str
    message_type: str | None
    guard: str | None
    action: str | None
    error_handling: str | None
    evidence: list[Evidence]
    confidence: float
```

### Divergence

```python
@dataclass
class Divergence:
    kind: Literal[
        "missing_transition",
        "extra_transition",
        "guard_mismatch",
        "state_mismatch",
        "action_mismatch",
        "error_handling_mismatch",
    ]
    spec_element: str | None
    impl_element: str | None
    severity: Literal["P0", "P1", "P2"]
    rationale: str
    evidence: list[Evidence]
```

### ReasoningFinding

```python
@dataclass
class ReasoningFinding:
    agent: Literal["attacker", "defender", "cross_layer"]
    state: str
    transition: str | None
    claim: str
    confidence: float
    preconditions: list[str]
    suggested_tests: list[str]
    evidence: list[Evidence]
```

### Conflict

```python
@dataclass
class Conflict:
    kind: Literal[
        "asr_conflict",
        "fsm_divergence",
        "cross_layer_contamination",
        "unvalidated_hypothesis",
    ]
    priority: Literal["P0", "P1", "P2"]
    state: str
    transition: str | None
    description: str
    expected_path: list[str]
    fuzzing_strategy: str
    source_findings: list[str]
```

## Phase 1: FSM 构建

### SpecificationFSMBuilder

输入：

1. 协议名和 `fsm_build.rfc_queries`。
2. 当前 UTC 日期和 RFC/IETF 权威域名白名单。
3. 共同 `analysis_scope`（缺省继承 `rfc_analysis_scope`）、抽象策略，以及从保留的实现 TransitionFact 提取的紧凑能力列表。

处理流程：

1. 通过 Responses API 强制调用 Web Search，检索最新适用 RFC 及 update/obsolete 关系。
2. LLM 只在配置范围内阅读检索结果；可选扩展还必须由目标实现能力列表证明支持。
3. 按共同状态粒度生成图，Structured Outputs 强制结果满足 SpecificationFSM JSON Schema。
4. Builder 校验 Web Search 调用、权威 URL、RFC 边证据和 FSM 引用完整性，再保守归并等价状态及重复转换。
5. 输出 `spec_fsm.json` 和 `findings/fsm_specification.llm.jsonl`。

输出：

1. 理论 FSM。
2. 每条边对应的 RFC 章节证据。
3. 低置信度状态和待确认 guard 列表。

### ImplementationFSMBuilder

输入：

1. 目标服务源码。
2. 可选 entrypoint 相对路径和源码读取/分块配置。

处理流程：

1. 本地遍历、读取、分块源码，不执行正则、AST 或启发式协议语义抽取。
2. LLM 对每个源码 chunk 分析网络入口、parser、state variable、dispatch、guard、side effect、error return，只返回 TransitionFact。
3. Builder 验证证据原文后建立去重 EvidenceTable，facts 和后续 assembler 只传递 evidence ID。
4. 先按共同范围筛选并保留审计，再对保留的 compact facts 组装；小规模一次完成，大规模先让 LLM 基于全部保留 facts 统一状态名称、别名及角色，再按最多 64 条及序列化字节预算分批组装转移。完整组装因输出预算截断时也切换为此流程，转移批次截断则递归二分；其他错误仍明确报告。每批共享已有状态定义，并对遗漏端点执行基于事实的定向修复；新增声明须通过整批校验后才能供后续批次使用，不修改既有状态角色，不凭名称推断 EOF 等状态的含义。校验 fact 覆盖、端点和源码证据后，本地为边 ID 添加批次前缀并同步修复审计中的 ID，再合并完整图；单次模型响应的数量上限不限制本地合并后的图、修复候选和证据总数。状态角色由声明内的布尔属性转换为公共 FSM 引用。该变更不影响已验证的源码分块缓存。
5. Builder 验证每个范围内或不确定的保留 fact 都被覆盖，按共同规则缩图，并验证每条最终实现边至少有一段可在项目源码中精确找到的证据原文。
6. 输出 `impl_fsm.json`、`implementation_transition_facts.json`、`implementation_evidence_table.json`、`implementation_scope.json`、source manifest 和对话审计文件。

输出：

1. 实现 FSM。
2. 状态变量和源码位置映射。
3. 解析失败、状态重置、资源释放相关路径。

### FSMMerger

模型语义判断和程序硬校验：

1. 模型从语义上判断状态别名、触发消息、guard、action 和错误处理是否匹配。
2. 规范存在但实现缺失的 transition 标记为 `missing_transition`。
3. 实现存在但规范缺失的 transition 标记为 `extra_transition`。
4. guard 条件不同标记为 `guard_mismatch`。
5. 错误处理差异标记为 `error_handling_mismatch`。
6. 程序组装图和 `transition_sources`，每个输入 transition 恰好保留一次；未匹配或不确定的路径同样保留。
7. 完整 prompt、Schema、响应和错误写入 `findings/fsm_merge.llm.jsonl`。
8. 主请求和定向修复共用稳定 record_id 和记录结构，按记录数、候选数及请求字节预算分批执行。

优先级初始规则：

| Divergence | Priority | 原因 |
|------------|----------|------|
| extra_transition | P0 | 实现接受了规范未声明路径 |
| guard_mismatch | P0/P1 | 可能绕过认证、顺序或资源约束 |
| error_handling_mismatch | P1 | 常导致状态残留和资源生命周期问题 |
| missing_transition | P2 | 更可能是兼容性或实现不完整问题 |

## Phase 2: 对抗性状态推理

### DirectionGenerator

`DirectionGenerator` 先把分析空间切成业务逻辑方向，避免 agent 只做泛泛安全评论。

示例方向：

1. Authentication and authorization state.
2. Session lifecycle and teardown.
3. Parser recovery after malformed input.
4. Resource allocation across repeated requests.
5. Cross-layer state synchronization.
6. Error response and partial state commit.

### Agent 输入上下文

每个 agent 都收到统一的 `AgentContext`：

```python
@dataclass
class AgentContext:
    protocol: str
    direction: str
    fsm: ProtocolFSM
    divergences: list[Divergence]
    code_snippets: list[Evidence]
    prior_traces: list[str]
    target_state: str | None
```

### ConflictDetector

冲突检测分为三类：

| Conflict Type | Priority | 判定条件 |
|---------------|----------|----------|
| Cross-layer state contamination | P0 | CrossLayerAgent 给出高置信污染路径 |
| FSM extra transition / guard mismatch | P0 | 实现路径比规范更宽松 |
| ASR conflict | P1 | Attacker 高可利用性，Defender 高保护性，二者证据不一致 |
| Unvalidated attacker hypothesis | P2 | 攻击假设合理但缺少实现证据 |

评分公式：

```text
risk_score =
  divergence_weight
  + attacker_confidence
  + cross_layer_weight
  + reachability_score
  + sanitizer_signal
  - defender_evidence_strength
```

其中 `defender_evidence_strength` 只降低优先级，不消除测试任务。强防护和强攻击假设并存时，系统应优先验证而不是提前判定安全。

## Phase 3: 状态感知测试合成

### PathPlanner

`PathPlanner` 在 `UnifiedFSM` 上按来源入口和反向距离执行有界候选搜索，优先较少的客户端请求，再优先较少的图转换。`PathCalibrator` 对具体编码输入进行响应校准，再选择交给 synthesis 的路径。配置、状态和限制详见 6.1 节。

输入：

1. `Conflict`。
2. `UnifiedFSM`。
3. 初始状态和候选数量、搜索深度、搜索节点预算。当前不从已有 corpus 反推路径。

输出：

```text
PlannedStatePath
  candidate_id
  conflict_id
  states: S0 -> S1 -> ... -> Sn
  messages: M0, M1, ... Mn
  required_guards
  mutation_points
  transition_ids
  calibration: status / accepted_prefix_length / events / state_verified
```

### PathAwareFuzzer

职责：

1. 将 `PlannedStatePath` 编码为 AFLNet 可消费的请求序列。
2. 固定前缀路径，优先变异冲突 transition 附近的消息字段。
3. 根据 AFLNet 的状态反馈和覆盖率反馈调整路径权重。
4. 记录 crash、hang、new state、new edge、unexpected response。

### CrossLayerFuzzer

职责：

1. 生成多层消息交错序列。
2. 在层间边界处插入 renegotiation、reset、auth failure、half-close、timeout 等扰动。
3. 检查上层 parser 是否错误继承旧状态。

示例：

```text
TLS_HANDSHAKE
HTTP_AUTH_SUCCESS
TLS_RENEGOTIATION_WITH_WEAKER_CONTEXT
HTTP_PRIVILEGED_REQUEST
CONNECTION_HALF_CLOSE
HTTP_PIPELINED_REQUEST
```

## 与 AFLNet 的集成

ProtoLens 与 AFLNet 的交互保持在进程边界：

```text
ProtoLens Python Pipeline
  |
  | writes seed corpus, dictionaries, state paths, campaign config
  v
AFLNet Runner
  |
  | produces queue, crashes, hangs, state feedback, coverage
  v
ProtoLens Result Analyzer
```

### 集成点

1. Seed corpus：由 `corpus_encoder.py` 把路径消息序列写入 AFLNet 输入格式。
2. Dictionary：从 RFC message names、headers、method、status code 中生成。
3. Queue schedule：根据 `mutation_points` 和 guard 生成 `aflnet_queue_weights.tsv`，通过 `AFLNET_PROTO_SCHEDULE` 传给 patch 后的 `afl-fuzz`。
4. Target state：`AFLNetStateMapper` 使用 `ipsm.dot` 的节点标签和 queue 文件名把 conflict state 与 AFLNet 动态观察做证据映射。
5. Campaign config：`aflnet.cmd` 必须在 JSON 中完整配置 `-i`、`-o`、`-N`、`-P`、`-D`、`-x`、目标程序和 `--` 分隔；ProtoLens 不自动拼接或替换这些参数。
6. Candidate calibration：`PathPlanner` 从 FSM 生成多条候选路径，`PathCalibrator` 在 AFLNet corpus 准备前用真实 target socket 响应校准候选，先保留可发送候选，再按完整正向响应、最长成功前缀、最短候选的顺序为每个 conflict 选择一条路径。
7. Result analyzer：读取 AFLNet 输出目录，归档 crash、hang、coverage、state progression。
8. Runtime monitor：`MonitorAgent` 读取同一动态输出，覆盖停滞时调用 LLM 进行瓶颈分析并输出强 guard breakthrough seed 候选，ProtoLens 校验并写入 `AFLNET_PROTOLENS_IMPORT_DIR`，由 patch 后的 `afl-fuzz` 立即执行并只保留真实有趣输入。

当前仓库根目录的 `afl-fuzz.c` 已加入基于 `AFLNET_PROTO_SCHEDULE` 的 advisory power score 权重调整，以及基于 `AFLNET_PROTOLENS_IMPORT_DIR` 的运行时 seed 导入；未设置这些环境变量时行为保持 AFLNet 原有调度。

`aflnet.env` 可配置启动前注入的环境变量，键和值必须是字符串。子进程继承 ProtoLens 的环境，再用此对象覆盖同名变量；值按字面传递，不执行 `export`、`source` 或 `$VAR` 展开。`aflnet.cwd` 指定实际工作目录，省略或为 null 时仍使用 source_root；相对路径以 benchmark JSON 所在目录为基准。默认 PWD 与实际工作目录一致，显式 env.PWD 可覆盖它，但单独设置 PWD 不会切换目录。例如 Live555：

```json
"aflnet": {
  "cwd": "/home/ubuntu/experiments/live555/testProgs",
  "env": {"PWD": "/home/ubuntu/experiments/live555/testProgs"},
  "cmd": ["/home/ubuntu/protolens/afl-fuzz", "其余原有参数"]
}
```

cmd 仍以参数数组直接启动。AFLNet、其派生的目标进程，以及路径校准和崩溃回放使用上述环境和工作目录；build_command 仍在 source_root 下构建。相对 corpus、output、dictionary 路径按实际工作目录解释，AFLNet 可执行文件查找使用配置覆盖后的 PATH。程序生成的 AFLNET_PROTO_SCHEDULE 和启用监控时的 AFLNET_PROTOLENS_IMPORT_DIR 在用户环境之后设置，以指向本轮实际工件。

## CLI 设计

### Python 安装与 LLM SDK

ProtoLens 需要 Python 3.10 或更新版本。`requirement.txt` 列出 OpenAI SDK 及其传递依赖的锁定版本，安装命令为：

```bash
python3 -m pip install -r requirement.txt
```

所有在线 LLM 调用都通过 `protolens/utils/llm_client.py` 使用官方 OpenAI Python SDK：Agent 使用 Chat Completions，FSM 构建和网页检索使用 Responses。两条路径均使用 SDK 的 `with_raw_response.create()`，保留兼容服务扩展字段和完整原始 JSON，以供证据归档。参考 [OpenAI Docs](https://developers.openai.com/api/docs/libraries)。

`openai-compatible` 的结构化请求同时在系统文本中附带完整输出 Schema 和纯 JSON 要求，避免网关转换时遗漏原生格式选项；原生 Schema 参数与本地严格校验仍然保留。响应提取优先使用显式 final_answer，其次使用未标注阶段的 assistant message，支持字符串及文本块内容；不把 commentary 当成最终答案，也不优先采用可能混入说明文字的 output_text 聚合。最终消息缺少正文时，流式恢复按消息 ID 或输出索引匹配对应文本，避免串入其他消息。多个最终回答仍全部保留并检查一致性。无法解码的内容不通过截取任意花括号片段来强行接受；错误反馈及对话日志记录输出类别和字符数，区分 HTML、推理标签、普通非 JSON 文本和损坏 JSON，原始响应继续用于审计。这些措施不能替代上游返回完整有效的最终答案；重试耗尽仍中止，保留已验证块缓存。

现有 `llm.provider`、`model`、`base_url`、`api_key_env`、`extra_headers`、`timeout_seconds`、`max_tokens` 和 `response_format` 配置继续有效。`base_url` 可使用 API 根路径（例如 `https://example.com/v1`），也兼容以 `/chat/completions` 或 `/responses` 结尾的旧配置。远程接口仍需设置 `api_key_env` 指定的环境变量；本地无密钥接口使用 SDK 所需的占位 token，不包含真实凭证。

SDK 内部 `max_retries` 固定为 0，重试由 ProtoLens 的 `llm.retries` 控制，保留空响应格式降级、输出预算增长与网页检索后续写。每次请求通过上下文管理器关闭 SDK HTTP 客户端。离线模式不创建 SDK 客户端、不发起网络请求。

SDK 保持 HTTPS 证书校验，支持通过容器环境变量 `SSL_CERT_FILE` 指定可信 CA 证书包。迁移 SDK 不会自动信任自签名 CA；连接异常会保留底层证书或超时错误原因。AFLNet、编译器、目标程序等系统依赖仍由 Dockerfile 或系统包管理器安装，不属于 pip 依赖。

### 初始化 benchmark

```bash
python -m protolens.main init \
  --protocol rtsp \
  --target live555 \
  --source ./targets/live555 \
  --rfc-query "latest authoritative RTSP RFCs including updates and obsolete relationships" \
  --llm-provider openai \
  --llm-model gpt-5.4 \
  --out ./runs/rtsp-live555
```

### 分阶段构建 FSM

```bash
python -m protolens.main build-impl \
  --config ./runs/rtsp-live555/config.json

python -m protolens.main build-spec \
  --config ./runs/rtsp-live555/config.json

python -m protolens.main merge-fsm \
  --config ./runs/rtsp-live555/config.json
```

也可以使用一条可恢复命令按依赖顺序执行。重复执行时，有效阶段不会再次调用模型：

```bash
python -m protolens.main build-fsm \
  --config ./runs/rtsp-live555/config.json
```

仅在明确需要丢弃缓存时使用 `build-fsm --force`。各阶段返回 JSON 中的 `reused`，整链命令返回 `stage_reuse`，可直接确认实际是否调用了模型。

### 运行 agent 推理

```bash
python -m protolens.main reason \
  --config ./runs/rtsp-live555/config.json \
  --fsm ./runs/rtsp-live555/unified_fsm.json
```

### 生成并执行 fuzzing campaign

```bash
python -m protolens.main fuzz \
  --config ./runs/rtsp-live555/config.json \
  --fsm ./runs/rtsp-live555/unified_fsm.json \
  --conflicts ./runs/rtsp-live555/conflicts.json \
  --divergences ./runs/rtsp-live555/divergences.json
```

当前 `--jobs` 只接受 `1`。如果需要 AFLNet 并行 master/slave，应由开发者在 JSON 的 `aflnet.cmd` 中显式配置并行命令；ProtoLens 不合成额外 AFLNet 命令。

若需要开启候选路径执行校准，需要在同一个 `config.json` 中设置：

```json
{
  "aflnet": {
    "dry_run": false,
    "cmd": [
      "/abs/path/to/afl-fuzz",
      "-i", "/abs/path/to/run/corpus",
      "-o", "/abs/path/to/run/aflnet",
      "-N", "tcp://127.0.0.1/8554",
      "-P", "RTSP",
      "-D", "1000",
      "--",
      "/abs/path/to/target_server",
      "8554"
    ]
  },
  "path_calibration": {
    "enabled": true,
    "max_candidates": 3,
    "max_depth": 16,
    "max_expansions": 2000,
    "max_probes": 30,
    "startup_seconds": 3.0,
    "timeout_seconds": 2.0
  }
}
```

`PathCalibrator` 只从 `aflnet.cmd` 的 `--` 后半段读取 target 命令，不读取 `run_command`，也不合成任何 AFLNet 参数。

### 端到端执行

```bash
python -m protolens.main run \
  --config ./benchmarks/rtsp_live555_openai.json
```

## Artifact 目录

每次实验使用独立 run directory：

```text
runs/<protocol>-<target>-<timestamp>/
├── config.json
├── spec_fsm.json
├── impl_fsm.json                         # transition 只保存 evidence_ids
├── implementation_transition_facts.json # compact TransitionFact + evidence_ids
├── implementation_evidence_table.json   # 源码 excerpt 唯一结构化存储
├── implementation_source_manifest.json  # 文件路径、大小和 SHA-256
├── unified_fsm.json
├── divergences.json
├── checkpoints/
│   └── fsm_stages.json
├── directions.json
├── findings/
│   ├── attacker.jsonl
│   ├── attacker.llm.jsonl
│   ├── defender.jsonl
│   ├── defender.llm.jsonl
│   ├── cross_layer.jsonl
│   ├── cross_layer.llm.jsonl
│   ├── monitor_agent.jsonl
│   ├── monitor_agent.llm.jsonl
│   ├── fsm_specification.llm.jsonl
│   ├── fsm_implementation.llm.jsonl
│   └── fsm_merge.llm.jsonl
├── conflicts.json
├── conflict_reference_report.json
├── candidate_paths.json
├── path_calibration.json
├── calibrated_paths.json
├── planned_paths.json
├── seed_intents.json
├── directed_generation.json
├── seed_manifest.json
├── corpus/
├── dictionaries/
├── aflnet_queue_weights.json
├── aflnet_queue_weights.tsv
├── monitor_import_queue/
│   └── .processed/
├── aflnet/
│   ├── queue/
│   ├── replayable-crashes/
│   ├── replayable-hangs/
│   ├── fuzzer_stats
│   ├── plot_data
│   └── ipsm.dot
├── fuzz_result.json
├── dynamic_analysis.json
├── state_mapping.json
├── seed_feedback.json
├── crash_replay.json
├── replanning_plan.json
├── transport_harness_manifest.json
├── transport_harness_result.json
├── monitor_seed_manifest.json
├── monitor_agent_report.json
└── report.md
```

## 配置文件

示例 benchmark 配置：

```json
{
  "protocol": "rtsp",
  "target_name": "live555",
  "spec_paths": [],
  "source_root": "./targets/live555",
  "entrypoints": ["RTSPServer.cpp", "RTSPClientConnection.cpp"],
  "build_command": "make",
  "run_command": "./testOnDemandRTSPServer 8554",
  "host": "127.0.0.1",
  "port": 8554,
  "aflnet": {
    "binary": "./afl-fuzz",
    "timeout_ms": 1000,
    "duration_seconds": 3600,
    "dry_run": false,
    "cmd": [
      "./afl-fuzz",
      "-d",
      "-i",
      "./runs/rtsp-live555/corpus",
      "-o",
      "./runs/rtsp-live555/aflnet",
      "-N",
      "tcp://127.0.0.1/8554",
      "-x",
      "./runs/rtsp-live555/dictionaries/rtsp.dict",
      "-P",
      "RTSP",
      "-D",
      "1000000",
      "-q",
      "3",
      "-s",
      "3",
      "-E",
      "-K",
      "-R",
      "--",
      "./testOnDemandRTSPServer",
      "8554"
    ]
  },
  "monitor_agent": {
    "enabled": true,
    "interval_seconds": 30.0,
    "stagnation_seconds": 300.0,
    "min_exec_delta": 1000,
    "max_seed_batch": 8,
    "max_llm_calls_per_stagnation_signature": 1
  },
  "transport_harness": {
    "enabled": false,
    "timeout_seconds": 3.0,
    "use_tls": false,
    "verify_tls": false,
    "max_actions": 20
  },
  "path_calibration": {
    "enabled": true,
    "max_candidates": 3,
    "max_depth": 16,
    "max_expansions": 2000,
    "max_probes": 30,
    "startup_seconds": 3.0,
    "timeout_seconds": 2.0
  },
  "fsm_build": {
    "rfc_queries": [
      "latest authoritative RTSP RFCs including updates and obsolete relationships"
    ],
    "rfc_analysis_scope": [
      "control connection lifecycle and states",
      "authentication and command sequencing",
      "data connection establishment",
      "TLS and protocol security extensions",
      "optional extensions evidenced as supported by the target implementation"
    ],
    "analysis_scope": [],
    "compact_fsm": true,
    "target_supported_extensions_only": true,
    "allowed_rfc_domains": [
      "rfc-editor.org",
      "datatracker.ietf.org",
      "ietf.org"
    ],
    "source_extensions": [".c", ".cc", ".cpp", ".h", ".hpp"],
    "ignore_directories": [".git", "build", "dist", "vendor"],
    "chunk_chars": 80000,
    "max_file_bytes": 2000000,
    "max_web_search_calls": 8
  },
  "llm": {
    "provider": "openai",
    "model": "gpt-5.4",
    "temperature": 0.0,
    "max_tokens": 24000,
    "retries": 2
  }
}
```

注意：`aflnet.cmd` 会直接传给 `subprocess.Popen()`。除第一个 AFLNet 二进制路径会在加载配置时做有限解析外，`-i`、`-o`、`-x`、目标程序参数都不会被 ProtoLens 替换或补全；建议在 JSON 中使用绝对路径，或确保相对路径在 `source_root` 作为工作目录时有效。

FSM 构建注意事项：`spec_paths` 可以为空，旧配置中的值只作为检索提示，不会读取。在线模型端必须支持 `/responses`、`web_search` 和 strict JSON Schema；仅支持 `/chat/completions` 的本地兼容服务无法完成 SpecificationFSM 的最新 RFC 检索，程序会明确失败。

## 报告输出

最终报告应包含：

1. 协议状态图摘要。
2. spec FSM 与 impl FSM 的主要分歧。
3. P0/P1/P2 conflict 列表。
4. 每个 conflict 的候选路径、选中路径、`candidate_id`、响应校准状态和成功前缀长度。
5. 动态验证结果：crash、hang、队列、状态映射、seed 反馈、monitor 生成 seed 和不可复现原因。
6. 关键证据：RFC 片段、源码位置、agent reasoning 摘要、触发输入及其 seed family 溯源。

## 当前新增组件实现说明

本轮完善后的 `fuzz` 阶段不是简单把一条 FSM 最短路径写成 seed，而是按 seed 维度保留语义来源和动态反馈：

1. `PathPlanner` 生成每个 conflict 的有界候选集合，输出 `candidate_paths.json`。可发送候选含 `candidate_id`、`transition_ids`、`required_guards`、`mutation_points` 和初始 `calibration.status=candidate`；搜索失败候选也有稳定 `candidate_id`，状态为 `not_executable`。
2. `PathCalibrator` 可选启动真实 target，对候选消息序列做 socket 响应校准，输出 `path_calibration.json` 和 `calibrated_paths.json`。校准只证明具体请求序列的响应接受情况，不证明内部状态或覆盖率。
3. `PathCalibrator.select()` 为每个 conflict 选择一条候选进入 `planned_paths.json`。所有未选候选仍作为审计证据保留，便于论文实验解释“为什么这条路径被放弃或降级”。
4. `StateAwareTestSynthesizer` 把选中路径扩展为 seed family：成功前缀保留为 baseline，目标字段变化集中在 mutation point；乱序和缺前置条件保留为单独负向测试，不混入正向路径。
5. `CorpusEncoder` 写入 AFLNet 原始请求流和 `seed_manifest.json`。manifest 记录 `source_candidate_id`、`family_id`、`variant`、payload SHA-256 和 queue 权重来源。
6. `AFLNetStateMapper`、`SeedFeedbackAnalyzer`、`ClosedLoopReplanner` 把 AFLNet 输出重新映射回 path/seed/variant，生成 `state_mapping.json`、`seed_feedback.json` 和 `replanning_plan.json`。
7. `MonitorAgent` 在运行时根据覆盖停滞调用 LLM，生成突破强 guard 的候选 seed，写入 `monitor_import_queue/`，由修改后的 `afl-fuzz.c` 主循环导入并用真实覆盖结果决定是否入队。

论文实验建议至少报告三组消融：原始 AFLNet、FSM 候选但关闭 `path_calibration`、FSM 候选加响应校准与 seed family feedback。指标应包含最终覆盖率、到达同等覆盖的时间、queue 中 seed family/variant 的保留比例、crash/hang replay 确认数，以及 `path_calibration.status` 分布。`response_accepted` 只能作为候选输入质量指标，不能直接写成内部状态覆盖。

## 历史 MVP 路线

### Milestone 1: 离线 FSM 与冲突生成

1. 建立 `protolens/` Python 包骨架。
2. 实现 `ProtocolFSM`、`StateTransition`、`Divergence`、`Conflict` 数据模型。
3. 实现基于 JSON 的 artifact store。
4. 实现手写或半自动的 `spec_fsm.json`、`impl_fsm.json` 合并。
5. 产出 `divergences.json` 和 `conflicts.json`。

### Milestone 2: LLM Agent 推理

1. 实现统一 `LLMClient`。
2. 实现 `BaseAgent` 和三个具体 agent。
3. 实现结构化 JSON 输出校验和失败重试。
4. 实现 `ConflictDetector`。
5. 在 RTSP/Live555 benchmark 上产出第一批 P0/P1 conflict。

### Milestone 3: AFLNet 驱动测试

1. 实现 `PathPlanner`。
2. 实现 `CorpusEncoder`，生成 AFLNet seed corpus。
3. 实现 `AFLNetAdapter`，启动 campaign 并收集输出。
4. 将 conflict 和 AFLNet 结果关联到 `report.md`。

### Milestone 4: Cross-Layer Testing

1. 增加 TLS+HTTP 或 RTSP+RTP benchmark。
2. 实现 `CrossLayerFuzzer` 的序列交错策略。
3. 增加跨层状态污染报告模板。

## 关键风险与缓解

| 风险 | 影响 | 缓解 |
|------|------|------|
| LLM 构建 FSM 不稳定 | 分歧误报或漏边 | strict Schema、权威域名、源码原文校验、transition 覆盖映射、完整对话审计 |
| 源码分块导致跨文件语义丢失 | impl FSM 缺边 | entrypoint 优先、TransitionFact 证据化、全局状态定义与分批转移组装、fact 覆盖校验、AFLNet 动态反馈 |
| agent 输出泛泛而谈 | fuzzing 目标不可执行 | 强制输出 state、transition、precondition、test strategy |
| 路径不可达 | fuzzer 浪费时间 | PathPlanner 只生成候选，PathCalibrator 用真实 socket 响应校准，失败候选保留证据并降级选择 |
| AFLNet 状态编号和 FSM 状态难对应 | 结果难解释 | 使用响应签名、状态名、路径消息共同映射 |

## 设计原则

1. 所有 LLM 输出必须结构化、可校验、可追溯。
2. 所有高危结论都必须有动态验证路径。
3. FSM、divergence、conflict、planned path 都是可持久化 artifact。
4. MVP 先做进程外增强，避免过早修改 AFLNet 核心。
5. 优先支持一个端到端 benchmark，再扩展到多协议和跨层场景。
