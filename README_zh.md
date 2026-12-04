# mcp-sandbox-guard

[English](README.md)

面向智能体宿主的离线 MCP 工具调用防火墙。宿主可以在分派工具前检查请求，限制本地进程的运行时间和输出字节数，并在结果返回模型前清理凭据。v1.4.0 支持 Python 3.11 及以上版本，唯一运行时依赖为 Pydantic 2.7 至 2.x。

## 运行示例

在仓库根目录安装包并检查示例请求。示例策略只允许 `docs.read` 读取 `examples` 目录中的文件。回执包含决定、按名称排序的违规代码、脱敏参数以及策略和请求的 SHA-256 指纹。

```console
python -m pip install .
mcp-guard check-call --policy examples/policy.json --request examples/request.json --json
python examples/guarded_call.py
```

每个计费范围共用一个防火墙实例。由可信宿主填写用量估计值。仅当结果为 `Decision.ALLOW` 时分派工具。`ask` 需要宿主取得批准后再执行。工具返回后，调用同一实例的 `inspect_output`。

```python
from mcp_sandbox_guard import (
    Decision, FirewallPolicy, MCPPolicyFirewall, FirewallToolCallRequest, ToolPolicyRule,
)

firewall = MCPPolicyFirewall(FirewallPolicy(
    rules=(ToolPolicyRule(tool="docs.read", path_fields=("path",)),),
    allowed_roots=("examples",),
    max_total_tokens=1000,
))
receipt = firewall.check_call(FirewallToolCallRequest(
    tool="docs.read", arguments={"path": "request.json"}, tokens=16,
))
if receipt.decision == Decision.ALLOW:
    response = firewall.inspect_output({"status": "ok", "token": "demo"})
    assert response == {"status": "ok", "token": "[REDACTED]"}
```

## 接入约定

- **调用授权。** 规则按工具全名精确匹配，未命中时默认拒绝。适配器可以显式声明路径、URL 和命令字段，这些字段必须位于参数顶层。防火墙也检查嵌套 JSON 中的常见路径、URL 及 Shell 工具命令字段。含凭据的参数会触发拒绝，回执中只保留脱敏值。每次放行时原子扣减配额，速率限制使用 60 秒滑动窗口，Token 和十进制费用按实例累计。
- **文件和网络。** 第一个允许目录是请求相对路径与相对禁止路径的基准。检查前统一分隔符，对已有符号链接解析实际路径，再按目录组件判断范围。宿主打开文件时应使用相同基准，并防止目录被并发替换。默认仅允许 HTTPS，精确匹配主机名，拒绝 URL 用户信息及非公网 IP 字面量。实际连接时，传输层须校验并固定解析出的地址，每次跳转均重新检查。
- **Shell。** 词法分析器顺序识别续行、单双引号、ANSI-C 引号、词首注释和解释器参数。字面量内联脚本默认最多下钻四层。默认固定规则和有限嵌套使工作量随输入长度线性增长。自定义规则使用可信、线性时间的正则表达式。动态展开、Shell 函数和运行时生成的代码由宿主隔离。库的扫描结果包含原始命令，写日志前应脱敏，CLI 已处理这一步。
- **脱敏。** `redact_text` 识别凭据赋值、请求头、私钥块、常见令牌形状、邮箱地址及 URL 用户信息。自定义明文值放入 `RedactionPolicy(extra_secrets=(... ,))`。`redact_value` 递归处理 JSON 和编码在字符串中的 JSON，按原始键判断敏感字段，对撞名键追加编号。无法安全解析或超过限制的值替换为 `[OMITTED]`。引号赋值保留定界符，未闭合赋值脱敏至本行末尾。输出可通过 `assert_redacted` 再次核验。
- **执行。** `run_command` 接受可信参数数组；对可执行文件搜索有要求时传入绝对路径。子进程只接收允许的环境变量。两个输出流分别按字节限额读取。启用脱敏时，截断流返回省略标记，标记本身也遵守字节上限，以免泄露残缺的凭据。超时后终止 Windows 作业或 POSIX 进程组。运行不可信程序时，宿主负责文件系统、网络、内存和权限隔离。
- **Python 函数。** `run_callable` 在单独的解释器内调用可按模块名导入的函数，参数与结果使用 JSON。默认策略对传入的函数执行参数检查。传入共用的防火墙后，可按函数全限定名设置授权和配额。返回值通过结构化脱敏和契约检查。
- **指纹。** 规范 JSON 使用排序键、紧凑分隔符、ASCII 转义和有限数值。摘要绑定策略与原始请求。含低熵参数的请求摘要仍应作为敏感元数据保管。基准指纹不包含机时测量。

## 命令行

```console
mcp-guard scan-shell --code "git status" --json
mcp-guard scan-shell --language python --code "print(2)"
mcp-guard redact --input examples/request.json --check
mcp-guard redact --input examples/request.json --out clean.json
mcp-guard benchmark --check --json
mcp-guard report --from-benchmark --out audit.html
```

以上命令的退出码 0 表示成功。退出码 1 表示请求被拒绝、需要审批、脱敏检查发现敏感输入或基准检查未通过。退出码 2 表示输入或执行出错。每次启动 CLI 均创建独立的计费范围。HTML 报告使用内联 SVG，支持离线打开。

## 策略继承与权限审查

`load_policy(path)` 支持 TOML 和 JSON。TOML 使用 `extends = "base.json"`，JSON 使用 `"extends": "base.toml"`。引用相对于声明它的文件解析，解析后的文件须在入口文件所在目录内。最多可继承八层父策略。省略字段会继承父值，显式提供的列表会完整替换父列表，包括工具规则 `rules`。策略中的相对允许目录沿用工作目录语义。

加载器逐层比较子策略与直接父策略。新增工具、扩大文件或网络范围、放宽决定、移除字段检查或提高配额会触发 `PolicyEscalationError`。可信调用方可显式传入 `allow_privilege_expansion=True`。例如，示例策略的子文件可以只写两行，分别为 `extends = "policy.toml"` 和 `max_total_tokens = 250`。

`diff_policies(base, candidate)` 返回排序后的扩权与收紧记录、摘要及 SHA-256 指纹。命令行比较两份策略继承后的有效权限，发现扩权时返回 1。`--allow-escalation` 保留差异记录并返回 0。

## 离线 RPC、SARIF 与模糊测试

将共享的防火墙传给 `MCPJsonRpcGuard`，再调用 `guard.handle(frame, handler)`。处理函数接收工具名或生命周期方法名及其参数。省略处理函数即可试运行。工具请求须包含 ID、工具名和参数对象。默认允许的生命周期方法为 `initialize`、`notifications/initialized`、`ping` 和 `tools/list`。有效的生命周期通知无需返回协议响应。

拒绝调用返回错误 `-32001`。需要审批的调用返回 `-32002`，只有宿主的 `approval_callback(receipt)` 明确返回 `True` 且配额允许时才会放行。审批通过的调用共用速率配额。RPC 帧不提供可信的 Token 和费用估计值，需要计价时由宿主使用 `FirewallToolCallRequest` 接口。防火墙会脱敏并核验后端输出和嵌套内容块，处理函数异常会转换为通用内部错误。

`guard.guard_ndjson_stream(lines, handler, max_line_bytes=...)` 逐行返回审计记录，包含状态、响应和可选的工具回执。每行默认上限为 1 MiB，包含行末换行符。命令行支持单个 JSON 对象和 NDJSON 记录流。`--json` 和 `--out` 每帧输出一行 JSON 审计记录。出现无效帧时，整个命令返回 2。

`--sarif` 在本地写入 SARIF 2.1.0 文件，按确定顺序列出规则和发现。Shell 发现记录严重程度，策略发现记录违规代码，基准失败记录具体检查项。全部通过时，结果列表为空。导出前会脱敏并验证输出。指定种子的模糊测试使用合成文本检查 Shell 解析器、二次脱敏的一致性，以及拒绝调用后仍可使用的配额。

```console
mcp-guard diff-policy --base examples/policy.json --candidate examples/policy.toml --json
mcp-guard guard-rpc --policy examples/policy.toml --input examples/rpc_call.json --json
mcp-guard fuzz --seed 2026 --iterations 200 --json
mcp-guard scan-shell --code "git status" --sarif shell.sarif
mcp-guard check-call --policy examples/policy.toml --request examples/request.json --sarif call.sarif
mcp-guard benchmark --check --sarif benchmark.sarif
```

## 会话污点跟踪与离线回放

为每个会话创建一个 `TaintTracker`，通过 `MCPJsonRpcGuard(firewall, taint_tracker=tracker)` 接入。宿主按序处理同一会话的调用。跟踪器在结果返回前记录指纹，在后续调用扣减配额前检查流向。自定义适配器可用 `TaintPolicy` 配置数据来源、外发工具和高风险工具。

```console
msg check-taint --events examples/taint.jsonl --request '{"tool":"shell","arguments":{"command":"git status"}}' --json
msg simulate-policy --events examples/replay.jsonl --baseline examples/policy.toml --candidate examples/policy.json --fail-on-relaxation --json
msg export-schemas --artifact-version 1.1.0 --out-dir schemas-1.1
```

第一条命令返回 1，原因是 Shell 参数复制了网页响应。回放报告用行号定位决策，分别列出新增拒绝、新增放行及两类未变结果。发布门禁也会报告从拒绝变为允许申请审批的调用。显式选择 v1.1.0 可导出十份 schema。事件字段、字节偏移和解分类规则见架构说明。

## 委托、流式脱敏与审计导出

用 `DelegationChain(root_agent="root")` 建立起点，调用 `chain.delegate(root_policy, child_agent, child_policy)` 得到新链。用 `canonical_json(chain)` 保存，用 `firewall_for_delegation(chain, root_policy)` 校验并创建叶节点防火墙。宿主保存签发时的叶令牌摘要，并在同一计费周期内复用防火墙。

将已解码的文本块交给 `StreamingRedactor().redact_stream(chunks)`，也可在同一实例上调用 `feed`，最后调用 `flush()`。待处理正文默认上限为 64 KiB。多行处理和宿主职责见[架构说明](docs/ARCHITECTURE.md)。

```console
mcp-guard verify-delegation --root-policy examples/policy.toml --chain chain.json --json
mcp-guard export-schemas --out-dir schemas
mcp-guard export-otlp --policy examples/policy.toml --request examples/request.json --out call.otlp.json
mcp-guard export-otlp --from-benchmark --out benchmark.otlp.json
```

OTLP 命令打印本地 JSON 文件的 SHA-256。可用 `--start-time-unix-nano` 和 `--end-time-unix-nano` 传入纳秒时间戳，两者默认均为零，便于复验。组合 Action 支持用 `schema-dir` 导出十份 Schema 及其校验清单。

## GitHub 组合 Action

在本仓库的检出目录中，以下 Action 运行基准检查。工具调用与策略比较各接受一对可选文件。提供工具请求时，SARIF 文件记录调用发现；仅运行基准时，文件记录基准发现。如需上传，须在工作流中另设步骤。

```yaml
steps:
  - uses: actions/checkout@v4
  - uses: actions/setup-python@v5
    with:
      python-version: "3.12"
  - uses: ./
    with:
      policy: examples/policy.toml
      request: examples/request.json
      base-policy: examples/policy.json
      candidate-policy: examples/policy.toml
      sarif: guard.sarif
```

## 工具输出与出站地址

把外部文本追加到模型上下文前，调用 `sanitize_tool_output(text, tool_name="docs.read")`，取回执的 `sanitized_text` 作为正文。每条发现都可按字符偏移定位到原文。默认策略清理不可见字符和双向控制符，改写原始角色标签，将正文限制在 65,536 个 UTF-8 字节内。覆盖指令和转发秘密的短语会触发隔离，正文替换为含原文摘要和规则编号的 JSON。

建立连接前，调用 `evaluate_egress_url(url, EgressPolicy(allowed_domains=("example.com",)), resolved_ips=addresses)`。这项策略允许通过 HTTPS 的 443 端口访问指定域名及其子域名。宿主提供解析结果，评估器离线检查每个地址。宿主随后连接已获准的地址，每次重定向时重新评估目的地。

```console
msg sanitize-output --input README_zh.md --tool-name docs.read --mode audit --out report.json
msg check-egress --url https://docs.example.com --policy '{"allowed_domains":["example.com"]}' --resolved-ip 1.1.1.1
msg export-schemas --artifact-version 1.2.0 --out-dir schemas-1.2
```

两个检查命令都输出规范 JSON。返回码 1 表示正文已隔离或目的地被拒绝。显式选择 v1.2.0 可导出 12 份 schema，其中包括 `sanitization_report` 和 `egress_decision`。

## 固定和核验 MCP 工具清单

宿主先为审核过的清单生成锁文件，每次向模型开放工具前，再用它核验当前清单。最小清单示例为 `{"server_id":"catalog","server_version":"1.2.0","tools":[{"name":"lookup","input_schema":{"type":"object"}}]}`。门禁检查工具增删、版本回退、权限注解扩大和归一化后的名称冲突。工具名、描述以及输入 schema 中各层的键和字符串均接受指令和隐藏字符检查，已固定的工具也会重新扫描。

```console
mcp-guard pin-manifest --manifest reviewed.json --out catalog.lock.json --key-id catalog --secret-env CATALOG_SIGNING_SECRET
msg verify-supply-chain --manifest observed.json --lock catalog.lock.json --policy policy.json --keys keys.json --peer-tool search --json
msg export-schemas --out-dir schemas-1.4
```

签名示例从环境变量 `CATALOG_SIGNING_SECRET` 读取密钥，UTF-8 编码后至少 16 字节。验证方的 `keys.json` 将 `catalog` 映射到相同的密钥字符串，`policy.json` 写入 `{"require_signature":true}` 以启用验签。生成无签名锁时省略两个签名选项。`--peer-tool` 可重复指定。核验放行返回 0，拒绝返回 2，输入错误或报告校验失败返回 1。默认导出 20 份 schema。

| Python API | 用途 |
| --- | --- |
| `McpServerManifest`、`McpToolSpec`、`ToolAnnotations` | 描述服务、工具接口和权限注解。 |
| `compute_manifest_digest`、`compute_tool_digest` | 计算与工具排列顺序无关的清单摘要及单个工具摘要。 |
| `PinnedServerLock`、`pin_server_manifest`、`verify_server_lock_signature` | 生成锁文件并通过 HMAC-SHA256 验签。 |
| `SupplyChainPolicy`、`evaluate_supply_chain_gate` | 按宿主策略核验清单并检查同名工具。 |
| `SupplyChainGateReport`、`SupplyChainFinding`、`SupplyChainRiskCode`、`SupplyChainSeverity`、`verify_supply_chain_report` | 读取结论，校验报告摘要、发现项顺序及放行条件。 |

供应链模块的 `Severity` 类型在包顶层导出为 `SupplyChainSeverity`。防火墙和清理器仍使用原有的顶层 `Severity` 枚举。

## ASK 签名审批

顶层 `ToolCallRequest` 现在表示审批请求。防火墙调用方可改用顶层 `FirewallToolCallRequest`，也可以从 `mcp_sandbox_guard.policy_firewall` 导入原类型。宿主用待执行调用的会话、工具名、实际参数和生效策略摘要构造审批请求。每位审批人对同一份有时限的审批信封签名，宿主在执行前用可信密钥和角色策略验签。

```console
mcp-guard verify-approval --request request.json --envelope signed.json --keys keys.json --policy quorum.json --now-s 120 --json
mcp-guard export-schemas --artifact-version 1.3.0 --out-dir schemas-1.3
```

示例中的 120 是测试时间戳，实际调用时由宿主提供可信的当前秒数。四份输入均可使用 JSON 对象或文件名。密钥文件以密钥 ID 为键，每条记录含 `approver_id`、`role` 和 `secret_hex`，其中密钥解码后至少 16 字节。密钥文件由验签方保管。双人分角色审批的策略示例为 `{"min_approvals":2,"required_roles":["operations","security"]}`。

返回 0 表示验签成功且审批已消费，返回 1 的回执含拒绝原因，输入或存储错误返回 2。同一用户主目录下的 CLI 进程共享防重放记录。Python 宿主在连续调用 `verify_ask_approval` 时传入同一个 `SingleUseNonceRegistry`。v1.3.0 默认导出 16 份 schema。

## 离线基准

十七个场景共 113 项检查。审批场景覆盖双角色签署、两种标识的重放、参数替换、角色冒用和重复签署。文本样本覆盖六类发现、正常文档，以及输入从 16 KiB 增长至 64 KiB 时的耗时变化。出站样本覆盖 URL 和解析地址的拒绝规则，以及三个应放行的 HTTPS 地址。摘要覆盖检查项名称与通过状态。离线 HTML 报告逐行展示各场景结果。

```text
Shell static analysis | 13/13
Credential redaction | 8/8
MCP policy firewall | 10/10
Sandbox execution | 5/5
HTML audit report | 5/5
Policy inheritance and escalation diff | 4/4
MCP JSON-RPC 2.0 guard middleware | 5/5
SARIF 2.1.0 & invariant fuzzing | 5/5
Multi-agent capability delegation & streaming redaction | 4/4
OTLP security audit spans & Draft 2020-12 schemas | 4/4
Information-flow taint exfiltration & untrusted-to-shell escalation guard | 5/5
Offline policy simulation & privilege-relaxation detection | 5/5
S13_tool_output_text_normalizer | 9/9
S14_outbound_url_allowlist_evaluator | 14/14
Signed ASK approval quorum and replay | 4/4
Signed ASK request and signer integrity | 3/3
MCP supply-chain pinning & rug-pull gate | 10/10
Suite SHA-256 12df777cfbdbae86c376822661f29a4da67e6601cf2e402bbd0733184e3e8af1
```

v1.4.0 在将警告视为错误的模式下通过了 2,704 项测试。测试会对照实际输出核验两份 README 的基准摘要。安装本包后可用以下命令复核。

```console
python -m pip install pytest mypy ruff
python -m pytest -q -W error
ruff check src tests benchmarks
ruff format --check src tests benchmarks
mypy --strict src
python benchmarks/run_suite.py --check
mcp-guard benchmark --check
```

许可证为 [Apache-2.0](LICENSE)。
