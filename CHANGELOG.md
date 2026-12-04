# Changelog

## v1.4.0

- Added offline MCP tool inventory pinning and verification through the Python API and the `pin-manifest` and `verify-supply-chain` commands in both CLIs. Hosts can require HMAC-SHA256 signatures on their locks.
- The gate checks version rollback, inventory and schema changes, annotation escalation and name collisions. Tool text and nested schema keys and values are scanned for directives, hidden controls and compatibility characters that disguise directives.
- Added four supply-chain schemas to the default 20-artifact export. Explicit version selectors reproduce the four earlier releases.
- Added 10 supply-chain checks to the offline benchmark, bringing the total to 113 checks across 17 scenarios. CI checks the frozen Candidate A test file by SHA-256 on Windows and Linux.

## v1.3.0

- Added signed ASK approvals with request and policy binding, role-based quorum, time limits and single-use approval IDs and session nonces.
- Added `verify-approval` to both CLI entry points, with a per-user replay database shared by verifier processes.
- Exported the approval request as `ToolCallRequest`. Existing firewall callers can use `FirewallToolCallRequest` or import the original class from `mcp_sandbox_guard.policy_firewall`.
- Added four approval schemas. The default export contains 16 artifacts. Explicit version selectors reproduce the three earlier inventories.
- Extended the deterministic benchmark and HTML report to 16 scenarios and 103 checks. The release digest is checked by `benchmark --check`.

## v1.2.0

- Added `sanitize_tool_output` and `msg sanitize-output` for Unicode control removal, role delimiter handling, directive detection, UTF-8 byte limits and deterministic quarantine receipts.
- Added `evaluate_egress_url` and `msg check-egress` for offline destination policy checks, domain boundaries and caller-supplied IP addresses.
- Added the `sanitization_report` and `egress_decision` Draft 2020-12 schemas. Select `--artifact-version 1.2.0` for the twelve-artifact bundle. Existing version selectors and export defaults retain their previous inventories.
- Extended the benchmark and offline HTML scorecard to fourteen scenarios and 96 checks. Run `python benchmarks/run_suite.py --check` from the checkout.
