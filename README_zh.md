# mcp-sandbox-guard

[English](README.md)

面向智能体宿主的离线 MCP 工具调用防火墙。宿主可以在分派工具前检查请求，限制本地进程的运行时间和输出字节数，并在结果返回模型前清理凭据。v0.1.0 支持 Python 3.11 及以上版本，唯一运行时依赖为 Pydantic 2.7 至 2.x。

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
    Decision, FirewallPolicy, MCPPolicyFirewall, ToolCallRequest, ToolPolicyRule,
)

firewall = MCPPolicyFirewall(FirewallPolicy(
    rules=(ToolPolicyRule(tool="docs.read", path_fields=("path",)),),
    allowed_roots=("examples",),
    max_total_tokens=1000,
))
receipt = firewall.check_call(ToolCallRequest(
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

退出码 0 表示成功。退出码 1 表示请求被拒绝、需要审批、脱敏检查发现敏感输入或基准检查未通过。退出码 2 表示输入或执行出错。每次启动 CLI 均创建独立的计费范围。HTML 报告使用内联 SVG，支持离线打开。

## 离线基准

五个场景共 41 项检查。Shell 放行了全部四条开发命令，防火墙放行了两条合规请求，七个脱敏样本二次处理均保持稳定。压力样本包含一万个选项或续行符，以及连续五万个反斜杠。摘要覆盖检查项名称与通过状态，机器速度不会改变通过时的摘要。

```text
Shell static analysis | 13/13
Credential redaction | 8/8
MCP policy firewall | 10/10
Sandbox execution | 5/5
HTML audit report | 5/5
Suite SHA-256 d145549b375b54c73c57048bc847d56cabdf00ec529f9e26ecfbda991b91eb18
```

安装开发工具后，可运行与 CI 相同的检查。测试会对照实际输出核验两份 README 的基准摘要。

```console
python -m pip install pytest mypy ruff
python -m pytest -q
ruff check src tests benchmarks
mypy --strict src
python benchmarks/run_bench.py --check
mcp-guard benchmark --check
```

许可证为 [Apache-2.0](LICENSE)。
