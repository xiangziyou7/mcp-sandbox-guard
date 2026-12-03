# mcp-sandbox-guard

[简体中文](README_zh.md)

An offline policy firewall for agents that call Model Context Protocol (MCP) tools. A host can authorize a call, bound a local process, and scrub the result before returning it to the model. Version 0.1.0 runs on Python 3.11 or later with Pydantic 2.7 through 2.x as its only runtime dependency.

## Try a guarded call

From a checkout, install the package and evaluate the sample request. The example policy permits `docs.read` under the `examples` directory. The receipt contains the decision, sorted violation codes, redacted arguments and two SHA-256 fingerprints.

```console
python -m pip install .
mcp-guard check-call --policy examples/policy.json --request examples/request.json --json
python examples/guarded_call.py
```

Keep one firewall instance per accounting scope. Pass usage estimates from the trusted host. Dispatch only on `Decision.ALLOW`. An `ask` decision requires host approval before execution. Scrub the tool response with the same firewall instance.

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

## Policy and execution semantics

- **Admission.** Rules match exact tool names. Unmatched tools default to deny. Declare adapter-specific path, URL and shell fields on the rule. Declared fields must be present at the top level. Common names such as `path`, `url` and shell-tool `command` are inspected throughout JSON objects and arrays. Secret-bearing arguments produce a denial and a scrubbed receipt. Successful admissions reserve rate, token and decimal cost budgets atomically. The rate window is 60 seconds, and cumulative budgets last for the lifetime of the instance.
- **Files and network.** Relative request paths use the first allowed root. Relative denied paths use the same base. The guard normalizes separators and resolves existing symlinks before checking path components. Open the checked path relative to that same root and protect directories from concurrent changes. HTTPS destinations require an exact allowed host. The guard rejects userinfo and non-public IP literals. At connection time the transport must validate and pin the resolved IP and check every redirect.
- **Shell.** The lexer handles quote state, escape parity, word-start comments and inline interpreter options in a forward pass. The analyzer scans literal scripts up to four levels by default. Fixed default rules and bounded nesting keep work linear in command length. Use trusted, linear-time expressions for custom rules. Runtime expansions, shell functions, filesystem state and dynamically generated code require host isolation. The library scan report includes raw source for inspection. Use the CLI or redact it before logging.
- **Credentials.** `FailClosedRedactor.redact_text` scrubs recognized assignments, headers, key blocks, token shapes, email addresses and URL credentials. Configure opaque values with `RedactionPolicy(extra_secrets=(... ,))`. `redact_value` preserves JSON structure, masks sensitive values using original keys, disambiguates scrubbed keys with numbered suffixes and descends into encoded JSON strings. Ambiguous envelopes and values beyond parsing limits become `[OMITTED]`. Quoted assignments retain their delimiters. An unterminated assignment masks through the line ending. Use `assert_redacted` before releasing the result.
- **Execution.** Pass trusted argument vectors to `SandboxRunner.run_command`; select an absolute executable when executable lookup matters. The runner forwards only allowlisted environment entries and drains both pipes with bounded memory. With scrubbing enabled, a truncated stream becomes an omission marker clipped to its byte cap, protecting incomplete credentials. A timeout terminates the Windows job or POSIX process group. The host supplies OS-level filesystem, network, memory and privilege isolation for untrusted workloads.
- **Callables.** `run_callable(fn, *args, **kwargs)` runs an importable module-level callable in a separate interpreter. Arguments and results use JSON. The default precheck authorizes the explicitly supplied callable subject to argument guards. Supply a shared firewall to enforce tool-specific policy and budgets using the callable's qualified name. Returned values always pass structured redaction and contract verification.
- **Receipts.** Canonical JSON uses sorted keys, compact separators, ASCII escapes and finite numbers. Digests identify the policy and original request. Treat request digests as sensitive metadata for low-entropy inputs. Time measurements are excluded from benchmark fingerprints.

## CLI

```console
mcp-guard scan-shell --code "git status" --json
mcp-guard scan-shell --language python --code "print(2)"
mcp-guard redact --input examples/request.json --check
mcp-guard redact --input examples/request.json --out clean.json
mcp-guard benchmark --check --json
mcp-guard report --from-benchmark --out audit.html
```

Status 0 indicates success. Status 1 signals a denied or review-required call, sensitive input in redaction check mode, or a failed benchmark check. Status 2 signals invalid input or execution failure. Each CLI invocation starts a fresh accounting scope. HTML reports contain inline SVG and work offline.

## Offline benchmark

The five scenarios run 41 checks on synthetic inputs. The shell corpus allowed all four development commands. The firewall allowed both compliant calls. All seven redaction fixtures remained stable on a second pass. The stress checks exercise 10,000 options or continuations and runs of 50,000 backslashes. The suite hashes case names and pass states so machine speed does not change a passing digest.

```text
Shell static analysis | 13/13
Credential redaction | 8/8
MCP policy firewall | 10/10
Sandbox execution | 5/5
HTML audit report | 5/5
Suite SHA-256 d145549b375b54c73c57048bc847d56cabdf00ec529f9e26ecfbda991b91eb18
```

Run the same checks as CI after installing the development tools. The test suite verifies this summary in both languages.

```console
python -m pip install pytest mypy ruff
python -m pytest -q
ruff check src tests benchmarks
mypy --strict src
python benchmarks/run_bench.py --check
mcp-guard benchmark --check
```

Licensed under [Apache-2.0](LICENSE).
