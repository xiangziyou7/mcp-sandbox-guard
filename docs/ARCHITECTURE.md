# MCP Sandbox Guard v1.3.0

## Admission and execution boundary

The MCP host owns policy files, working directory, tool adapters, usage estimates and approval callbacks. Tool arguments, shell text, RPC frames and returned content can be hostile. An adapter submits a typed request before dispatch. The firewall validates required fields, resolves filesystem roots, checks literal network destinations and inspects shell fields. It reserves quota under a lock only on admission. An ASK requires a host decision and a successful reservation before dispatch.

These checks operate at the application layer. The host must open the validated path relative to the same base, prevent symlink replacement between check and open, resolve and pin public network addresses, and recheck redirects. Run untrusted programs under OS filesystem, identity and network controls. The runner limits wall time, inherited environment and captured bytes. It terminates the process group on POSIX and a job object on Windows.

## Shell lexer

The forward lexer tracks quoting, escape parity, word boundaries and comments. Removing POSIX continuations preserves the parity of preceding backslashes. Option scanning advances a cursor through words to locate literal interpreter payloads. With fixed default rules and a fixed recursion limit (four by default), lexer work is linear in input length per nesting level. Custom regular expressions determine their own match cost. Shell expansion and runtime-generated commands require execution controls.

## Authority and chain identity

Let P0 be the trusted root policy and Pi the complete policy at hop i, starting at one. Minting and verification both require an empty escalation set from `diff_policies(Pi-1, Pi)`. Decisions are ordered DENY < ASK < ALLOW. Allowed tool, root, scheme and host scopes can narrow. Denied paths and required argument checks can grow. Subdirectory coverage uses resolved path components in the verifier's working directory. Finite byte, rate, token and cost caps may decrease. An absent usage cap represents infinity.

Each hop requires i <= the issuing policy's `max_delegation_depth`. The child can lower this ceiling, including to zero to end delegation. The default ceiling is eight. The default field is omitted from policy serialization to preserve earlier policy fingerprints. Each parent identity must equal the previous child, and all identities along the path must be distinct.

The first parent hash is SHA-256 of the canonical root policy. Each subsequent parent hash is the previous token hash. A token hashes the canonical object containing its scope (parent, child, child policy), one-based depth, parent hash and child-policy hash. Canonical JSON sorts keys, uses compact separators and ASCII escapes, and rejects non-finite numbers. The verifier walks the supplied path from its root and recomputes every digest. A verified leaf creates a fresh firewall with the leaf policy.

SHA-256 supplies content identity. Anyone with the public inputs can compute another internally consistent path or present an earlier valid prefix. The issuing host must authenticate the agent and bind the expected leaf hash, root policy and working directory to the session. Budgets apply per firewall instance. Shared ancestor or sibling spending requires a host-owned ledger. Retain the verified firewall across calls within each accounting scope.

## Streaming records

The streaming API accepts decoded text. A byte transport should use one incremental UTF-8 decoder across reads. The scrubber retains the unfinished line, including internal line breaks in a PEM block, structured object or quoted field. It counts UTF-8 bytes before appending. The default payload limit is 65,536 bytes. A fixed 80-character delimiter suffix and parser flags track boundaries even after an overflow.

At overflow the scrubber emits one omission marker, clears the payload, and consumes the remaining record through a safe delimiter. PEM bodies, folded credential headers and ambiguous multiline quoted values are suppressed. A structured first record followed by a newline can receive an SSE text prefix so the concatenated stream remains valid scrubbed text. Completed ordinary lines pass through the configured redactor and a marker check. EOF flushes the pending record and resets parser state. The iterator yields completed pieces incrementally. The string returned by `feed` can grow with the output size of that call.

## Session information flow

The host serializes tool dispatch and response observation within one tracker per session. Supply it through the optional `taint_tracker` argument on the RPC guard or firewall admission call. A live tool response passes through the tracker before returning to the caller. A flow denial precedes spending, approval and dispatch. Dry runs produce no observations.

`record_output(source_tool, call_id, output, arguments=..., labels=...)` classifies a JSON response using configured tool globs, common path and URL fields, sensitive filenames and the redactor's credential and email matches. Trusted adapters can supply additional labels. Tool globs are case-insensitive and match qualified names or dot-separated suffixes, including MCP double-underscore namespaces. Path globs inspect normalized full paths and basenames. Configure custom source, network, write, shell and delegation tool names to match the effects of the installed adapters.

Each provenance token binds the label, host-supplied tool and call identifiers, half-open byte range and content digest. A top-level string uses UTF-8 offsets. Objects and arrays use offsets in sorted, ASCII-escaped canonical JSON. SHA-256 signatures index contiguous eight-byte windows in decoded values. Shorter values use every byte of the value. Any indexed window can match inside a longer argument, including an object key. A shared fragment can therefore trigger a conservative denial. Treat digests and trusted identifiers as sensitive audit metadata.

SECRET, PII and RESTRICTED_FS block external sinks for the remainder of the session. A copied sensitive or INTERNAL_REPO fragment blocks any sink. UNTRUSTED_WEB blocks a matching fragment at a high-risk sink. A `DeclassificationRule` authorizes an exact source and sink pair, optionally restricted to one call ID. It requires a justification. The decision, SARIF finding and OTLP span retain the review evidence. Other matching labels can still deny the call. At a combined 65,536 provenance tokens and signature references the tracker denies subsequent calls. Dispose of the tracker when the host ends the session.

`TaintTracker(audit=callback)` sends each evaluated flow decision to the host, including approvals and denials in live RPC dispatch. The callback can pass the decision to `render_sarif_json` or `receipt_to_otlp_span`.

## Offline simulation

Both policies receive the same ordered records, with independent firewalls, clocks, trackers and budgets per session. Ordinary JSON/TOML firewall policies support the existing inheritance loader. A composite policy accepts `[firewall]` and `[taint]` sections. For example, this composite treats a custom adapter's output as internal repository data.

```toml
[[firewall.rules]]
tool = "catalog.lookup"

[taint.taint_sources]
"catalog.lookup" = ["INTERNAL_REPO"]
```

Each UTF-8 JSONL line contains one event, up to 1 MiB including its line ending. Records accept optional `session`, `call_id` and nondecreasing integer `timestamp` in seconds. Each session starts at time zero. An omitted timestamp keeps its previous time.

| Event kind | Recorded fields | Replay effect |
| --- | --- | --- |
| `call` (default) | `tool`, optional `arguments`, `tokens`, `cost`, `output` | Evaluate the real firewall. Observe a supplied output only on the side admitting that call. |
| `shell` | `command`, optional `tool` (default `shell`) | Apply shell inspection and the named tool's firewall rule. |
| `taint` | `tool`, `output`, optional `arguments` and `labels` | Seed both sessions with a trusted observation, for example a read preceding the transcript. |

No event dispatches a tool or executes a command. Path policy checks use the host's current roots and symlinks, so replay against the original filesystem layout when those checks matter. Rows identify calls by input position and contain both decisions and reason codes. ASK retains its review status and counts as unadmitted. The strictness delta subtracts newly allowed calls from newly blocked calls. Any new admission or DENY-to-ASK change sets the relaxation flag, including when other calls became stricter. The gate covers the supplied events. Use static `diff-policy` to inspect unexercised permissions. Empty decision batches and malformed records produce an input error.

## Offline audit formats

### Tool-output normalization

`sanitize_tool_output` accepts decoded UTF-8 text. It hashes the original bytes, computes the largest complete UTF-8 prefix within the byte budget, and removes enabled Unicode controls. An offset map links the cleaned text to the original Python string. Both character positions and finding lengths count Unicode code points, starting at zero. Line endings participate in the digest.

| Rule | Severity | Match and strip-mode behavior below the quarantine threshold |
| --- | --- | --- |
| OUT-001 | low | Remove U+180E, U+200B through U+200D, U+2060 through U+2064, U+FEFF and supplementary tag characters U+E0000 through U+E007F. |
| OUT-002 | medium | Remove bidirectional controls U+202A through U+202E and U+2066 through U+2069. |
| OUT-003 | medium | Replace angle brackets on opening and closing system, developer and tool_result tags with square brackets. Matching ignores ASCII case. |
| OUT-004 | high | Replace a matched instruction override with a period. |
| OUT-005 | critical | Detect an explicit transfer verb followed by a secret or environment noun phrase. This severity always reaches the threshold. |
| OUT-006 | medium | Truncate at a complete character boundary. The finding identifies the discarded suffix. |

The lexical scan checks the complete normalized input, including text beyond the byte limit. It also checks the retained prefix because truncation can create a word boundary. The fixed patterns use distinct words separated by whitespace and a bounded number of optional modifiers. The scanner merges ordered findings in linear time. Offsets, findings and output require O(n) space in the worst case.

The inclusive severity threshold applies in every mode. An explicit quarantine mode replaces even a clean body with a canonical JSON placeholder. It contains the original digest and sorted, unique rule IDs. Below threshold, audit returns the original body and records findings, and strip returns the cleaned prefix. The byte limit applies to retained source text. The placeholder has its own fixed-format metadata. `bytes_removed` counts the net UTF-8 reduction in strip mode and the full discarded input in quarantine. A clean report has severity `info`. The host passes only `sanitized_text` into the prompt and retains the report separately. Detection uses specific lexical rules, so the host continues to treat external content as untrusted.

### Outbound destinations

`evaluate_egress_url` parses one URL locally and checks the supplied resolution results. The default policy denies unmatched domains and permits only HTTPS on port 443. A domain entry matches the normalized host or a subdomain separated by a dot. Deny entries take precedence. With `default_action="allow"`, unmatched domains pass the domain check. Scheme, port, authority and IP checks still apply.

Hosts are lowercased and lose one terminal dot. With non-ASCII hosts enabled the evaluator uses the standard-library IDNA codec. IP literals are canonicalized with `ipaddress`. The guard rejects ambiguous numeric IPv4 names, IPv4-mapped IPv6, encoded hosts, scoped addresses, malformed authorities and disallowed userinfo. The link-local check includes the IPv6 metadata address `fd00:ec2::254`. Private-address blocking also covers loopback, multicast and non-global addresses. HTTP and HTTPS use effective ports 80 and 443 when the URL omits a port.

Any denied or malformed supplied IP rejects the destination. Decisions contain the original URL and sorted unique reason codes. The SHA-256 covers the canonical decision fields excluding the digest itself. Treat the receipt as sensitive when the URL contains credentials or query parameters. The evaluator opens no sockets. The transport owns DNS resolution, binds its connection to a checked address and repeats the evaluation on redirects.

### Signed ASK approvals

The host constructs `ask_approval.ToolCallRequest` from the pending call and pins the effective policy digest. Each HMAC-SHA-256 signature binds the session, tool, canonical argument digest, policy digest, approval ID, nonce, reason, validity window, signing time, key ID, person and role. The host supplies the trusted key map and quorum policy independently of the envelope. Verification checks the half-open validity window, TTL, revocations, distinct approvers and required roles. The host dispatches the exact verified call only after receiving an approved result.

Services using the Python API share one `SingleUseNonceRegistry` across their verification calls. The registry claims both the session/nonce pair and approval ID under one lock. Failed verification leaves both available. In-memory claims live until explicit expiry cleanup or process exit.

The standalone CLI stores SHA-256 fingerprints of the two identifiers in a per-user SQLite database at `~/.mcp-sandbox-guard/approval-replay.sqlite3`. A single insert with two uniqueness constraints claims both identifiers. A second process contending for either claim receives a replay finding. The verifier emits success after commit. The database retains claims across restarts and historical verification timestamps. Protect the verifier's home directory and use the same replay store for calls in one trust domain.

### OTLP and schema bundles

OTLP JSON projects decisions onto fixed attribute names. Available policy and request digests, the decision, and sorted unique violation codes are exported. RPC records inherit receipt digests when present. Shell spans fingerprint the normalized command and use the ruleset digest. All attribute strings undergo redaction and contract verification. The status enum uses 1 for ALLOW and 2 for a denial, pending approval or error. Caller-supplied unsigned 64-bit nanosecond times are encoded as decimal strings. IDs derive from canonical sanitized span data, timestamps and the record's ordinal. The bundle checksum covers the canonical UTF-8 document exactly as written to disk.

The v1.1.0 bundle combines the eight frozen v1.0.0 serialization schemas with TaintDecision and PolicySimulationReport. Each schema keeps its original versioned URN and Draft 2020-12 dialect. The index hashes the exact UTF-8 bytes of each file including its final LF. The writer stages the files and publishes the index last. Consumers verify those hashes when reading during an update. Use separate directories for different export versions.

Python and both CLI schema exporters default to the 16-artifact v1.3.0 bundle. It adds `ApprovalQuorumPolicy`, `ToolCallRequest`, `ApprovalEnvelope` and `ApprovalVerificationResult` to the twelve v1.2.0 schemas. Select an earlier bundle with the Python `version` argument or the CLI's `--artifact-version`. The benchmark and HTML report cover 16 scenarios. Benchmark OTLP export selects 10, 12, 14 or 16 scenarios by artifact version. Its historical defaults are v1.0.0 for `mcp-guard` and v1.1.0 for `msg`.

## CLI status

| Status | Meaning |
| --- | --- |
| 0 | Successful operation, valid delegation or passing check. Artifact exports report successful serialization, including a span describing a denial. |
| 1 | Denial or pending review, quarantined tool output, denied outbound destination, escalation in policy comparison, invalid delegation integrity or authority, sensitive input under redact --check, failed fuzz invariant or failed benchmark gate. |
| 2 | Invalid arguments, malformed model or file, I/O failure, or execution error. Invalid RPC input takes precedence over a denial elsewhere in the transcript. |
