# mcp-sandbox-guard

[简体中文](README_zh.md)

An offline policy firewall for agents that call Model Context Protocol (MCP) tools. A host can authorize a call, bound a local process, and scrub the result before returning it to the model. Version 1.4.0 runs on Python 3.11 or later with Pydantic 2.7 through 2.x as its only runtime dependency.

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

## Pin and verify an MCP tool inventory

Before exposing a server's tools, pin a reviewed manifest and compare each new observation with that lock. A minimal manifest is `{"server_id":"catalog","server_version":"1.2.0","tools":[{"name":"lookup","input_schema":{"type":"object"}}]}`. The gate checks inventory changes, version rollback, broader annotations and normalized name collisions. It also scans the tool names, descriptions and every string and key in the input schemas, including tools that already match their pins.

```console
mcp-guard pin-manifest --manifest reviewed.json --out catalog.lock.json --key-id catalog --secret-env CATALOG_SIGNING_SECRET
msg verify-supply-chain --manifest observed.json --lock catalog.lock.json --policy policy.json --keys keys.json --peer-tool search --json
msg export-schemas --out-dir schemas-1.4
```

For this signed workflow, set `CATALOG_SIGNING_SECRET` to a secret of at least 16 UTF-8 bytes. On the verifier, `keys.json` maps `catalog` to the same secret string and `policy.json` contains `{"require_signature":true}`. Signature verification is opt-in. For an unsigned pin, omit both signing options. Repeat `--peer-tool` for other exposed tools. Verification returns 0 for an allowed, verified report, 2 for a denied report and 1 for invalid input or verification errors. The default schema export contains 20 artifacts.

| Python API | Purpose |
| --- | --- |
| `McpServerManifest`, `McpToolSpec`, `ToolAnnotations` | Describe the observed server, tool contracts and capability hints. |
| `compute_manifest_digest`, `compute_tool_digest` | Compute order-independent inventory and individual tool fingerprints. |
| `PinnedServerLock`, `pin_server_manifest`, `verify_server_lock_signature` | Create the baseline and authenticate it with HMAC-SHA256. |
| `SupplyChainPolicy`, `evaluate_supply_chain_gate` | Apply host policy and compare peer names. |
| `SupplyChainGateReport`, `SupplyChainFinding`, `SupplyChainRiskCode`, `SupplyChainSeverity`, `verify_supply_chain_report` | Inspect the decision and validate its checksum, finding order and decision consistency. |

The package exports the gate's `Severity` type as `SupplyChainSeverity`. The existing package-level `Severity` enum remains available to firewall and sanitizer callers.

## Signed ASK approvals

`ToolCallRequest` now names the approval request. Existing firewall callers can import `FirewallToolCallRequest` from the package or `ToolCallRequest` from `mcp_sandbox_guard.policy_firewall`.

The host builds the approval request from the pending call's session, tool, arguments and policy digest. Each reviewer signs the same time-limited envelope. The host supplies the trusted keys, quorum policy and verification time. Run the verifier before dispatching the reviewed arguments.

```console
mcp-guard verify-approval --request request.json --envelope signed.json --keys keys.json --policy quorum.json --now-s 120 --json
mcp-guard export-schemas --artifact-version 1.3.0 --out-dir schemas-1.3
```

Here `120` is a fixture timestamp in seconds. Supply the current trusted time for live approvals. Each input accepts a JSON object or a filename. The keys file maps each key ID to an object with `approver_id`, `role` and `secret_hex` (at least 16 decoded bytes). Keep this file with the verifier. For a two-person review, use `{"min_approvals":2,"required_roles":["operations","security"]}` as the quorum policy.

Exit 0 means the approval was verified and consumed. Exit 1 carries denial findings, and exit 2 signals an input or storage error. CLI invocations under the same user home share replay state. Python hosts pass one shared `SingleUseNonceRegistry` to successive `verify_ask_approval` calls. The v1.3.0 schema export contains 16 artifacts.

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

For the commands above, status 0 indicates success. Status 1 signals a denied or review-required call, sensitive input in redaction check mode, or a failed benchmark check. Status 2 signals invalid input or execution failure. Each CLI invocation starts a fresh accounting scope. HTML reports contain inline SVG and work offline.

## Tool output and outbound destinations

Call `sanitize_tool_output(text, tool_name="docs.read")` before appending external text to a prompt. Use the returned `sanitized_text` as the body. Findings identify the original character spans. The default policy strips invisible and bidirectional controls, neutralizes raw role tags and caps the body at 65,536 UTF-8 bytes. Instruction overrides and secret-forwarding phrases reach the default quarantine threshold. Quarantined bodies contain the original digest and rule IDs.

Call `evaluate_egress_url(url, EgressPolicy(allowed_domains=("example.com",)), resolved_ips=addresses)` before connecting. This policy allows HTTPS on port 443 for the named domain and its subdomains. The evaluator checks every supplied IP offline. The host supplies resolution results, connects to an approved address and evaluates each redirect destination.

```console
msg sanitize-output --input README.md --tool-name docs.read --mode audit --out report.json
msg check-egress --url https://docs.example.com --policy '{"allowed_domains":["example.com"]}' --resolved-ip 1.1.1.1
msg export-schemas --artifact-version 1.2.0 --out-dir schemas-1.2
```

Both checks emit canonical JSON. Status 1 signals quarantine or destination denial. The v1.2.0 export contains 12 schemas, including `sanitization_report` and `egress_decision`.

## Policy inheritance and review

`load_policy(path)` reads TOML and JSON. Set `extends = "base.json"` in TOML, or `"extends": "base.toml"` in JSON. Each reference is relative to its declaring file and must resolve within the entry file's directory. Chains support up to eight parent links. An omitted field inherits its value. A supplied list replaces the entire parent list, including `rules`. Policy roots retain their working-directory semantics.

The loader compares each child against its immediate parent. A new tool, wider filesystem or network scope, relaxed decision, removed field check or higher cap raises `PolicyEscalationError`. Trusted callers can set `allow_privilege_expansion=True`. For example, a child of the example policy can set only `extends = "policy.toml"` and `max_total_tokens = 250` on separate lines.

`diff_policies(base, candidate)` returns ordered escalations and restrictions, a summary and a SHA-256 fingerprint. The CLI compares the two effective policies, including inherited values. Status 1 flags an expansion. `--allow-escalation` preserves the findings and returns status 0.

## Offline RPC, SARIF and fuzzing

Pass a shared firewall to `MCPJsonRpcGuard`. Call `guard.handle(frame, handler)` to dispatch a tool or lifecycle method. The handler receives the tool or method name and its arguments. Omit the handler for a dry run. A tool request requires an ID, a name and an arguments object. The default lifecycle allowlist contains `initialize`, `notifications/initialized`, `ping` and `tools/list`. A valid lifecycle notification has no wire response.

DENY returns error `-32001`. ASK returns `-32002` unless the host's `approval_callback(receipt)` returns exactly `True` and admission succeeds. Approved calls share the rate limit. RPC frames carry no trusted token or cost estimates. Use the host-side `FirewallToolCallRequest` API for priced admission. The guard verifies redaction of backend payloads, including nested content blocks. Handler errors produce a generic internal error.

`guard.guard_ndjson_stream(lines, handler, max_line_bytes=...)` yields one audit record per line with a status, response and optional tool receipt. The default limit is 1 MiB, including the line ending. The CLI accepts one JSON object or an NDJSON transcript. `--json` and `--out` emit one JSON audit record per frame. An invalid frame gives the transcript exit status 2, even if other frames were denied.

`--sarif` writes a local SARIF 2.1.0 file with sorted rules and findings. Shell findings carry severity, policy findings carry violation codes, and benchmark failures identify the affected check. A clean run has an empty results list. The exporters scrub findings and verify the redaction contract. The seeded fuzzer exercises the shell parser on synthetic text, checks redaction twice and verifies that rejected calls leave quota available.

```console
mcp-guard diff-policy --base examples/policy.json --candidate examples/policy.toml --json
mcp-guard guard-rpc --policy examples/policy.toml --input examples/rpc_call.json --json
mcp-guard fuzz --seed 2026 --iterations 200 --json
mcp-guard scan-shell --code "git status" --sarif shell.sarif
mcp-guard check-call --policy examples/policy.toml --request examples/request.json --sarif call.sarif
mcp-guard benchmark --check --sarif benchmark.sarif
```

## Session information flow and offline replay

Give each ordered host session its own `TaintTracker`. Pass it to `MCPJsonRpcGuard(firewall, taint_tracker=tracker)` to observe admitted tool responses before returning them and check subsequent calls before reserving quota. For direct adapters, use `firewall.check_call(request, taint_tracker=tracker)` and `firewall.record_output(tracker, request, call_id, output)`. Use trusted call identifiers and configure source and sink names for custom adapters.

`check-taint` evaluates one sink against JSONL observations. This example returns 1 because a shell argument copies text from a web response. The supplied shell command is only inspected.

```console
msg check-taint --events examples/taint.jsonl --request '{"tool":"shell","arguments":{"command":"git status"}}' --json
msg simulate-policy --events examples/replay.jsonl --baseline examples/policy.toml --candidate examples/policy.json --fail-on-relaxation --json
msg export-schemas --artifact-version 1.1.0 --out-dir schemas-1.1
```

Simulation rows identify the event by its one-based position. Inspect `newly_allowed` to find calls that gained admission. The CI gate also flags a denial that became eligible for approval. The architecture guide describes event fields, policy configuration, byte spans, fingerprint matching and declassification.

## Delegation and audit export

Start with `DelegationChain(root_agent="root")`. Each call to `chain.delegate(root_policy, child_agent, child_policy)` returns the extended immutable chain. Persist it with `canonical_json(chain)`. The host pins the issued leaf digest and uses `firewall_for_delegation(chain, root_policy)` for admission. Reuse that firewall for the lifetime of its budget.

Pass decoded text chunks to `StreamingRedactor().redact_stream(chunks)`, or use one instance for successive `feed` calls and finish with `flush()`. The default pending payload limit is 64 KiB. See [architecture](docs/ARCHITECTURE.md) for multiline handling and trust boundaries.

```console
mcp-guard verify-delegation --root-policy examples/policy.toml --chain chain.json --json
mcp-guard export-schemas --out-dir schemas
mcp-guard export-otlp --policy examples/policy.toml --request examples/request.json --out call.otlp.json
mcp-guard export-otlp --from-benchmark --out benchmark.otlp.json
```

OTLP export prints the SHA-256 of the local JSON file. Supply integer timestamps with `--start-time-unix-nano` and `--end-time-unix-nano`. Both default to zero for replay. The composite action accepts `schema-dir` to write the ten schemas and their checksum index.

## Composite GitHub Action

In a checkout of this repository, the action runs the benchmark and accepts either or both optional file pairs. The SARIF file contains call findings when a request is supplied and benchmark findings otherwise. Uploading the file is a separate workflow step.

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

## Offline benchmark

The seventeen scenarios run 113 checks on synthetic inputs. The approval checks cover two-role quorum, reuse of either identifier, argument substitution, role spoofing and repeated signers. The text corpus covers six finding classes, benign documents and scaling from 16 to 64 KiB. The destination corpus covers deny rules for URLs and supplied addresses plus three allowed HTTPS URLs. The suite hashes check names and pass states. The offline HTML scorecard displays one row per scenario.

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

The v1.4.0 test run passed 2,704 tests with warnings treated as errors. The tests verify this benchmark summary in both languages. To repeat the release checks, run the following commands after installing the package.

```console
python -m pip install pytest mypy ruff
python -m pytest -q -W error
ruff check src tests benchmarks
ruff format --check src tests benchmarks
mypy --strict src
python benchmarks/run_suite.py --check
mcp-guard benchmark --check
```

Licensed under [Apache-2.0](LICENSE).
