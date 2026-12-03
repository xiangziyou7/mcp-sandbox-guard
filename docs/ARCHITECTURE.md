# MCP Sandbox Guard v1.0.0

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

## Offline audit formats

OTLP JSON projects decisions onto fixed attribute names. Available policy and request digests, the decision, and sorted unique violation codes are exported. RPC records inherit receipt digests when present. Shell spans fingerprint the normalized command and use the ruleset digest. All attribute strings undergo redaction and contract verification. The status enum uses 1 for ALLOW and 2 for a denial, pending approval or error. Caller-supplied unsigned 64-bit nanosecond times are encoded as decimal strings. IDs derive from canonical sanitized span data, timestamps and the record's ordinal. The bundle checksum covers the canonical UTF-8 document exactly as written to disk.

The Draft 2020-12 bundle contains one schema per artifact. The package ships the eight serialization schemas generated with Pydantic 2.14.4, with versioned URNs and the Draft 2020-12 dialect. Freezing these at release keeps the bytes stable across supported Pydantic versions. The separate index identifies version 1.0.0 and hashes the exact UTF-8 bytes of each file, including its final LF. The writer stages all files before replacing schemas and publishes the index last. Readers consuming a directory during a rewrite should verify the index hashes and retry on a mismatch.

## CLI status

| Status | Meaning |
| --- | --- |
| 0 | Successful operation, valid delegation or passing check. Artifact exports report successful serialization, including a span describing a denial. |
| 1 | Denial or pending review, escalation in policy comparison, invalid delegation integrity or authority, sensitive input under redact --check, failed fuzz invariant or failed benchmark gate. |
| 2 | Invalid arguments, malformed model or file, I/O failure, or execution error. Invalid RPC input takes precedence over a denial elsewhere in the transcript. |
