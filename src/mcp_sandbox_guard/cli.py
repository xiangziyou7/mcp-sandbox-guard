"""Offline command-line entry points for MCP guards and artifact verification."""

import argparse
import json
import os
import sqlite3
import sys
from collections.abc import Sequence
from contextlib import ExitStack
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import BinaryIO

from pydantic import TypeAdapter

from . import ask_approval, supply_chain_gate
from ._approval_cli import CliNonceRegistry, decode_trusted_keys
from ._benchmark import EXPECTED_BENCHMARK_SHA256, BenchmarkSuite, run_benchmark
from ._core import Decision, canonical_json
from .delegation import DelegationChain, verify_delegation_chain
from .egress import EgressPolicy, evaluate_egress_url
from .fuzzer import run_security_fuzz
from .html_report import render_report
from .mcp_middleware import _DEFAULT_LIMIT, MCPJsonRpcGuard, _bounded_lines, _decode
from .otlp_audit import export_otlp_audit_bundle
from .policy_firewall import (
    FirewallPolicy,
    MCPPolicyFirewall,
    PolicyDecisionReceipt,
    ToolCallRequest,
)
from .policy_loader import diff_policies, load_policy
from .redactor import FailClosedRedactor
from .sanitizer import SanitizerPolicy, sanitize_tool_output
from .sarif import render_sarif_json
from .schemas import LATEST_SCHEMA_VERSION, SCHEMA_VERSION, SCHEMA_VERSIONS, write_schema_bundle
from .shell_analyzer import ShellAnalyzer
from .simulator import TaintEvent, load_simulation_policy, read_events, simulate_policy_change
from .taint import TaintPolicy, TaintTracker


def _json_input(source: str) -> bytes:
    if source.lstrip().startswith("{"):
        return source.encode("utf-8")
    return Path(source).read_bytes()


def _supply_chain_command(args: argparse.Namespace) -> int:
    def wire(source: str) -> str:
        return canonical_json(_decode(_json_input(source)))

    manifest = supply_chain_gate.McpServerManifest.model_validate_json(
        wire(args.manifest), strict=True
    )
    if args.command == "pin-manifest":
        secret = None
        if args.secret_env is not None:
            value = os.getenv(args.secret_env)
            if value is None:
                raise ValueError("Signing environment variable is missing")
            secret = value.encode("utf-8")
        lock = supply_chain_gate.pin_server_manifest(manifest, key_id=args.key_id, secret=secret)
        out = args.out
        if (
            not args.manifest.lstrip().startswith("{")
            and out.exists()
            and out.samefile(args.manifest)
        ):
            raise ValueError("Manifest and lock must be distinct files")
        with TemporaryDirectory(dir=out.parent) as tmp:
            stage = Path(tmp) / "lock.json"
            stage.write_bytes((canonical_json(lock) + "\n").encode("ascii"))
            stage.replace(out)
        return 0

    lock = supply_chain_gate.PinnedServerLock.model_validate_json(wire(args.lock), strict=True)
    policy = (
        supply_chain_gate.SupplyChainPolicy.model_validate_json(wire(args.policy), strict=True)
        if args.policy is not None
        else None
    )
    keys: dict[str, bytes] = {}
    if args.keys is not None:
        key_map = TypeAdapter(dict[str, str]).validate_python(
            _decode(_json_input(args.keys)), strict=True
        )
        keys = {name: value.encode("utf-8") for name, value in key_map.items()}
        if any(not name.strip() or len(secret_bytes) < 16 for name, secret_bytes in keys.items()):
            raise ValueError("Invalid verification key material")
    report = supply_chain_gate.evaluate_supply_chain_gate(
        manifest, lock, policy=policy, trusted_keys=keys, peer_tool_names=args.peer_tool
    )
    if not supply_chain_gate.verify_supply_chain_report(report):
        raise ValueError("Report integrity check failed")
    print(
        canonical_json(report)
        if args.json
        else "allowed"
        if report.allowed
        else ", ".join(f.code for f in report.findings)
    )
    return 0 if report.allowed else 2


def _policy(source: str) -> FirewallPolicy:
    if source.lstrip().startswith("{"):
        return FirewallPolicy.model_validate_json(source)
    if Path(source).suffix.lower() in (".json", ".toml"):
        return load_policy(source)
    # v0.1 accepted flat JSON policies with any filename.
    return FirewallPolicy.model_validate_json(Path(source).read_bytes())


def _guard_rpc(source: str, policy: FirewallPolicy, out: Path | None, as_json: bool) -> int:
    guard = MCPJsonRpcGuard(MCPPolicyFirewall(policy))
    with ExitStack() as stack:
        stream: BinaryIO
        if source.lstrip().startswith(("{", "[")):
            stream = stack.enter_context(BytesIO(source.encode("utf-8")))
        else:
            path = Path(source)
            if out and out.exists() and path.samefile(out):
                raise ValueError("Input and output must be distinct")
            stream = stack.enter_context(path.open("rb"))
        # A single pretty-printed JSON document and a one-line transcript are equivalent.
        prefix = stream.read(_DEFAULT_LIMIT + 1)
        if not prefix:
            raise ValueError("Empty JSON-RPC input")
        try:
            if len(prefix) > _DEFAULT_LIMIT:
                raise ValueError("Read as bounded NDJSON")
            _decode(prefix)
        except (ValueError, RecursionError):
            stream.seek(0)
            lines = _bounded_lines(stream, _DEFAULT_LIMIT)
        else:
            lines = iter((prefix,))
        target = (
            stack.enter_context(out.open("w", encoding="utf-8", newline="\n"))
            if out
            else sys.stdout
        )
        code = 0
        for audit in guard.guard_ndjson_stream(lines):
            code = max(
                code, 2 if audit.status in ("invalid", "error") else int(audit.status != "allow")
            )
            print(
                canonical_json(audit) if as_json or out else f"{audit.line} {audit.status}",
                file=target,
            )
        return code


def main(argv: Sequence[str] | None = None) -> int:
    return _main(argv, "mcp-guard", SCHEMA_VERSION)


def msg_main(argv: Sequence[str] | None = None) -> int:
    return _main(argv, "msg", "1.1.0")


def _main(argv: Sequence[str] | None, prog: str, artifact_version: str) -> int:
    parser = argparse.ArgumentParser(prog=prog)
    commands = parser.add_subparsers(dest="command", required=True)
    sanitize = commands.add_parser("sanitize-output")
    sanitize.add_argument("--input", type=Path, required=True)
    sanitize.add_argument("--tool-name", default="unknown")
    sanitize.add_argument("--mode", choices=("audit", "strip", "quarantine"), default="strip")
    sanitize.add_argument("--out", type=Path)
    egress = commands.add_parser("check-egress")
    egress.add_argument("--url", required=True)
    egress.add_argument("--policy", help="egress policy JSON object or file")
    egress.add_argument("--resolved-ip", action="append", default=[])
    egress.add_argument("--out", type=Path)
    scan = commands.add_parser("scan-shell")
    scan.add_argument("--code", required=True)
    scan.add_argument("--language", choices=("bash", "python"), default="bash")
    scan.add_argument("--json", action="store_true")
    redact = commands.add_parser("redact")
    redact.add_argument("--input", type=Path, required=True)
    redact.add_argument("--out", type=Path)
    redact.add_argument("--check", action="store_true")
    call = commands.add_parser("check-call")
    call.add_argument("--policy", required=True, help="inline JSON or a JSON/TOML policy file")
    call.add_argument("--request", required=True, help="request JSON object or file")
    call.add_argument("--json", action="store_true")
    bench = commands.add_parser("benchmark")
    bench.add_argument("--check", action="store_true")
    bench.add_argument("--json", action="store_true")
    for subcommand in (scan, call, bench):
        subcommand.add_argument("--sarif", type=Path)
    diff = commands.add_parser("diff-policy")
    diff.add_argument("--base", type=Path, required=True)
    diff.add_argument("--candidate", type=Path, required=True)
    diff.add_argument("--allow-escalation", action="store_true")
    diff.add_argument("--json", action="store_true")
    rpc = commands.add_parser("guard-rpc")
    rpc.add_argument("--policy", required=True)
    rpc.add_argument("--input", required=True)
    rpc.add_argument("--out", type=Path)
    rpc.add_argument("--json", action="store_true")
    fuzz = commands.add_parser("fuzz")
    fuzz.add_argument("--seed", type=int, default=2026)
    fuzz.add_argument("--iterations", type=int, default=150)
    fuzz.add_argument("--json", action="store_true")
    report = commands.add_parser("report")
    report.add_argument("--from-benchmark", action="store_true", required=True)
    report.add_argument("--out", type=Path, required=True)
    delegation = commands.add_parser("verify-delegation")
    delegation.add_argument("--root-policy", required=True)
    delegation.add_argument("--chain", required=True)
    delegation.add_argument("--json", action="store_true")
    approval = commands.add_parser("verify-approval", help="verify and consume a signed approval")
    approval.add_argument("--request", required=True, help="approval request JSON object or file")
    approval.add_argument("--envelope", required=True, help="signed envelope JSON object or file")
    approval.add_argument("--keys", required=True, help="trusted key map JSON object or file")
    approval.add_argument(
        "--policy", required=True, help="approval quorum policy JSON object or file"
    )
    approval.add_argument(
        "--now-s", type=int, required=True, help="trusted verification time in seconds"
    )
    approval.add_argument("--json", action="store_true")
    pin = commands.add_parser("pin-manifest", help="pin an offline MCP server manifest")
    pin.add_argument("--manifest", required=True)
    pin.add_argument("--out", type=Path, required=True)
    pin.add_argument("--key-id")
    pin.add_argument(
        "--secret-env", help="environment variable containing the UTF-8 signing secret"
    )
    verify = commands.add_parser(
        "verify-supply-chain", help="check an observed manifest against a lock"
    )
    verify.add_argument("--manifest", required=True)
    verify.add_argument("--lock", required=True)
    verify.add_argument("--policy")
    verify.add_argument("--keys", help="JSON object or file mapping key IDs to UTF-8 secrets")
    verify.add_argument("--peer-tool", action="append", default=[])
    verify.add_argument("--json", action="store_true")
    schemas = commands.add_parser("export-schemas")
    schemas.add_argument("--out-dir", type=Path, required=True)
    simulation = commands.add_parser("simulate-policy")
    simulation.add_argument("--events", type=Path, required=True)
    simulation.add_argument("--baseline", type=Path, required=True)
    simulation.add_argument("--candidate", type=Path, required=True)
    simulation.add_argument("--fail-on-relaxation", action="store_true")
    simulation.add_argument("--json", action="store_true")
    taint = commands.add_parser("check-taint")
    taint.add_argument(
        "--events", type=Path, required=True, help="one session of taint observations"
    )
    taint.add_argument("--request", required=True, help="sink request JSON object or file")
    taint.add_argument("--policy", help="trusted taint policy JSON object or file")
    taint.add_argument("--json", action="store_true")
    taint.add_argument("--sarif", type=Path)
    otlp = commands.add_parser("export-otlp")
    source = otlp.add_mutually_exclusive_group(required=True)
    source.add_argument("--policy")
    source.add_argument("--from-benchmark", action="store_true")
    otlp.add_argument("--request")
    otlp.add_argument("--out", type=Path, required=True)
    otlp.add_argument("--start-time-unix-nano", type=int, default=0)
    otlp.add_argument("--end-time-unix-nano", type=int, default=0)
    for exporter in (schemas, otlp):
        exporter.add_argument(
            "--artifact-version",
            choices=SCHEMA_VERSIONS,
            default=LATEST_SCHEMA_VERSION if exporter is schemas else artifact_version,
        )
    arguments = sys.argv[1:] if argv is None else argv
    try:
        args = parser.parse_args(arguments)
    except SystemExit as exc:
        if exc.code == 2 and arguments and arguments[0] in ("pin-manifest", "verify-supply-chain"):
            return 1
        raise
    redactor = FailClosedRedactor()
    try:
        if args.command in ("pin-manifest", "verify-supply-chain"):
            return _supply_chain_command(args)
        if args.command in ("sanitize-output", "check-egress"):
            if args.command == "sanitize-output":
                text = args.input.read_bytes().decode("utf-8")
                result = sanitize_tool_output(
                    text, tool_name=args.tool_name, policy=SanitizerPolicy(mode=args.mode)
                )
                output = canonical_json(result)
                blocked = result.action == "quarantined"
            else:
                destination_policy = (
                    TypeAdapter(EgressPolicy).validate_json(_json_input(args.policy), strict=True)
                    if args.policy is not None
                    else EgressPolicy()
                )
                destination = evaluate_egress_url(
                    args.url, destination_policy, resolved_ips=args.resolved_ip
                )
                output = canonical_json(destination)
                blocked = not destination.allowed
            if args.out:
                args.out.write_bytes((output + "\n").encode("ascii"))
            else:
                print(output)
            return int(blocked)
        if args.command == "simulate-policy":
            report_data = simulate_policy_change(
                read_events(args.events),
                load_simulation_policy(args.baseline),
                load_simulation_policy(args.candidate),
            )
            print(
                canonical_json(report_data)
                if args.json
                else f"{len(report_data.newly_blocked)} newly blocked, "
                f"{len(report_data.newly_allowed)} newly allowed, "
                f"strictness delta {report_data.strictness_delta}, "
                f"privilege relaxation {report_data.has_privilege_relaxation}"
            )
            return int(args.fail_on_relaxation and report_data.has_privilege_relaxation)
        if args.command == "check-taint":
            tracker = TaintTracker(
                TaintPolicy.model_validate(_decode(_json_input(args.policy)))
                if args.policy
                else None
            )
            session = None
            for number, event in enumerate(read_events(args.events), 1):
                if not isinstance(event, TaintEvent) or session not in (None, event.session):
                    raise ValueError("Expected observations from one session")
                session = event.session
                tracker.record_output(
                    event.tool,
                    event.call_id or str(number),
                    event.output,
                    arguments=event.arguments,
                    labels=event.labels,
                )
            sink = ToolCallRequest.model_validate(_decode(_json_input(args.request)))
            flow = tracker.check_sink(sink.tool, sink.arguments)
            if args.sarif:
                args.sarif.write_bytes(render_sarif_json(flow).encode("utf-8"))
            print(
                canonical_json(redactor.redact_value(flow.model_dump(mode="json")))
                if args.json
                else flow.action.value
            )
            return int(not flow.allowed)
        if args.command == "verify-approval":
            envelope = _decode(_json_input(args.envelope))
            if not isinstance(envelope, dict):
                raise ValueError("Expected an approval envelope object")
            approval_result = ask_approval.verify_ask_approval(
                ask_approval.ToolCallRequest.model_validate(_decode(_json_input(args.request))),
                envelope,
                decode_trusted_keys(_decode(_json_input(args.keys))),
                policy=ask_approval.ApprovalQuorumPolicy.model_validate(
                    _decode(_json_input(args.policy))
                ),
                now_s=args.now_s,
                nonce_registry=CliNonceRegistry(),
            )
            print(
                canonical_json(approval_result)
                if args.json
                else "approved"
                if approval_result.approved
                else ", ".join(f.code for f in approval_result.findings)
            )
            return int(not approval_result.approved)
        if args.command == "verify-delegation":
            chain = DelegationChain.model_validate_json(_json_input(args.chain))
            verification = verify_delegation_chain(chain, _policy(args.root_policy))
            print(
                canonical_json(verification)
                if args.json
                else "valid"
                if verification.valid
                else ", ".join(verification.violations)
            )
            return int(not verification.valid)
        if args.command == "export-schemas":
            write_schema_bundle(args.out_dir, args.artifact_version)
            return 0
        if args.command == "export-otlp":
            records: BenchmarkSuite | list[PolicyDecisionReceipt]
            if args.from_benchmark:
                if args.request:
                    raise ValueError("Request requires a policy")
                records = run_benchmark(version=args.artifact_version)
            else:
                if not args.request:
                    raise ValueError("Policy requires a request")
                request = ToolCallRequest.model_validate_json(_json_input(args.request))
                records = [MCPPolicyFirewall(_policy(args.policy)).check_call(request)]
            bundle = export_otlp_audit_bundle(
                records,
                start_time_unix_nano=args.start_time_unix_nano,
                end_time_unix_nano=args.end_time_unix_nano,
            )
            args.out.write_bytes(canonical_json(bundle).encode("utf-8"))
            print(bundle.sha256)
            return 0
        if args.command == "diff-policy":
            changes = diff_policies(
                load_policy(args.base, allow_privilege_expansion=True),
                load_policy(args.candidate, allow_privilege_expansion=True),
            )
            print(
                canonical_json(redactor.redact_value(changes.model_dump(mode="json")))
                if args.json
                else changes.summary()
            )
            return int(changes.is_escalation and not args.allow_escalation)
        if args.command == "guard-rpc":
            return _guard_rpc(args.input, _policy(args.policy), args.out, args.json)
        if args.command == "fuzz":
            findings = run_security_fuzz(args.seed, args.iterations)
            print(
                canonical_json(findings)
                if args.json
                else f"{findings.checks_run} checks, {len(findings.failures)} failures\nFuzz SHA-256 {findings.sha256}"
            )
            return int(not findings.passed)
        if args.command == "scan-shell":
            scan_result = ShellAnalyzer().scan(args.code, language=args.language)
            if args.sarif:
                args.sarif.write_bytes(render_sarif_json(scan_result).encode("utf-8"))
            print(
                canonical_json(redactor.redact_value(scan_result.model_dump(mode="json")))
                if args.json
                else scan_result.decision.value
            )
            return int(scan_result.decision != Decision.ALLOW)
        if args.command == "redact":
            raw = args.input.read_text(encoding="utf-8")
            try:
                data = json.loads(raw)
            except ValueError:
                clean = redactor.redact_value(raw)
                output = str(clean)
                changed = raw != clean
            else:
                clean = redactor.redact_value(data)
                output = canonical_json(clean) + "\n"
                changed = data != clean
            redactor.assert_redacted(clean)
            if args.out:
                args.out.write_text(output, encoding="utf-8")
            elif not args.check:
                sys.stdout.write(output)
            return int(args.check and changed)
        if args.command == "check-call":
            policy = _policy(args.policy)
            request = ToolCallRequest.model_validate_json(_json_input(args.request))
            receipt = MCPPolicyFirewall(policy).check_call(request)
            if args.sarif:
                args.sarif.write_bytes(render_sarif_json(receipt).encode("utf-8"))
            print(canonical_json(receipt) if args.json else receipt.decision.value)
            return int(receipt.decision != Decision.ALLOW)
        suite = run_benchmark()
        if args.command == "benchmark" and args.sarif:
            args.sarif.write_bytes(render_sarif_json(suite).encode("utf-8"))
        if args.command == "report":
            args.out.write_bytes(render_report(suite).encode("utf-8"))
        elif args.json:
            print(
                canonical_json(
                    {
                        "scenarios": suite.model_dump(mode="json")["scenarios"],
                        "sha256": suite.sha256,
                        "passed": suite.passed,
                    }
                )
            )
        else:
            print(suite.summary())
        if args.command == "benchmark" and args.check and suite.sha256 != EXPECTED_BENCHMARK_SHA256:
            print("benchmark digest differs from the release digest", file=sys.stderr)
            return 1
        return int(not suite.passed and (args.command == "report" or args.check))
    except (OSError, ValueError, RecursionError, RuntimeError, sqlite3.Error):
        print("guard input or execution error", file=sys.stderr)
        return 1 if args.command in ("pin-manifest", "verify-supply-chain") else 2


if __name__ == "__main__":
    raise SystemExit(main())
