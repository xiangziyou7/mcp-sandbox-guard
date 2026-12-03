"""Command-line entry point. Policy failures use status 1, input errors use status 2."""

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from ._benchmark import run_benchmark
from ._core import Decision, canonical_json
from .html_report import render_report
from .policy_firewall import FirewallPolicy, MCPPolicyFirewall, ToolCallRequest
from .redactor import FailClosedRedactor
from .shell_analyzer import ShellAnalyzer


def _json_input(source: str) -> bytes:
    if source.lstrip().startswith("{"):
        return source.encode("utf-8")
    return Path(source).read_bytes()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-guard")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan-shell")
    scan.add_argument("--code", required=True)
    scan.add_argument("--language", choices=("bash", "python"), default="bash")
    scan.add_argument("--json", action="store_true")
    redact = commands.add_parser("redact")
    redact.add_argument("--input", type=Path, required=True)
    redact.add_argument("--out", type=Path)
    redact.add_argument("--check", action="store_true")
    call = commands.add_parser("check-call")
    call.add_argument("--policy", required=True, help="policy JSON object or file")
    call.add_argument("--request", required=True, help="request JSON object or file")
    call.add_argument("--json", action="store_true")
    bench = commands.add_parser("benchmark")
    bench.add_argument("--check", action="store_true")
    bench.add_argument("--json", action="store_true")
    report = commands.add_parser("report")
    report.add_argument("--from-benchmark", action="store_true", required=True)
    report.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    redactor = FailClosedRedactor()
    try:
        if args.command == "scan-shell":
            scan_result = ShellAnalyzer().scan(args.code, language=args.language)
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
            policy = FirewallPolicy.model_validate_json(_json_input(args.policy))
            request = ToolCallRequest.model_validate_json(_json_input(args.request))
            receipt = MCPPolicyFirewall(policy).check_call(request)
            print(canonical_json(receipt) if args.json else receipt.decision.value)
            return int(receipt.decision != Decision.ALLOW)
        suite = run_benchmark()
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
        return int(not suite.passed and (args.command == "report" or args.check))
    except (OSError, ValueError, RecursionError, RuntimeError):
        print("guard input or execution error", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
