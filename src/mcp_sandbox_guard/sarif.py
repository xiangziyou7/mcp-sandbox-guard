"""Deterministic SARIF 2.1.0 documents for offline security review."""

from collections.abc import Iterable
from typing import TYPE_CHECKING

from pydantic import JsonValue

from ._core import Decision, canonical_json
from .policy_firewall import PolicyDecisionReceipt
from .redactor import FailClosedRedactor, RedactionContractError
from .shell_analyzer import ShellScanReport
from .taint import TaintDecision

if TYPE_CHECKING:
    from ._benchmark import BenchmarkSuite

_Level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
Sarif = dict[str, JsonValue]
_Finding = tuple[str, str, str, dict[str, JsonValue]]


def _document(findings: Iterable[_Finding], redactor: FailClosedRedactor | None) -> Sarif:
    from . import __version__

    scrub = redactor or FailClosedRedactor()
    rules: set[str] = set()
    results: list[JsonValue] = []
    for rule, level, message, properties in findings:
        clean_rule = scrub.redact_value(rule)
        if not isinstance(clean_rule, str) or not clean_rule:
            clean_rule = "guard-finding"
        rules.add(clean_rule)
        results.append(
            {
                "ruleId": clean_rule,
                "level": level,
                "message": {"text": scrub.redact_value(message)},
                "properties": scrub.redact_value(properties),
            }
        )
    doc: Sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-sandbox-guard",
                        "version": __version__,
                        "rules": [{"id": key} for key in sorted(rules)],
                    }
                },
                "results": sorted(results, key=canonical_json),
            }
        ],
    }
    scrub.assert_redacted(doc)
    return doc


def to_sarif_from_shell(
    report: ShellScanReport, *, redactor: FailClosedRedactor | None = None
) -> Sarif:
    return _document(
        (
            (
                f.rule_id,
                _Level[f.severity],
                "Shell rule matched",
                {"depth": f.depth, "decision": f.decision.value},
            )
            for f in report.findings
        ),
        redactor,
    )


def to_sarif_from_receipt(
    receipt: PolicyDecisionReceipt, *, redactor: FailClosedRedactor | None = None
) -> Sarif:
    issues = receipt.violations
    if not issues and receipt.decision != Decision.ALLOW:
        issues = ("policy-" + receipt.decision.value,)
    return _document(
        (
            (
                issue,
                "error" if receipt.decision == Decision.DENY else "warning",
                "Tool call decision: " + receipt.decision.value,
                {"policy_sha256": receipt.policy_sha256, "request_sha256": receipt.request_sha256},
            )
            for issue in issues
        ),
        redactor,
    )


def to_sarif_from_taint(
    decision: TaintDecision, *, redactor: FailClosedRedactor | None = None
) -> Sarif:
    findings: list[_Finding] = []
    if not decision.allowed or decision.declassifications:
        findings.append(
            (
                decision.reason,
                "note" if decision.allowed else "error",
                "Information flow decision",
                decision.model_dump(mode="json"),
            )
        )
    return _document(findings, redactor)


def to_sarif_from_benchmark(
    suite: "BenchmarkSuite", *, redactor: FailClosedRedactor | None = None
) -> Sarif:
    return _document(
        (
            (
                "benchmark-failure",
                "error",
                check.name or "Benchmark check failed",
                {"scenario": scenario.name},
            )
            for scenario in suite.scenarios
            for check in scenario.checks
            if not check.passed
        ),
        redactor,
    )


def render_sarif_json(
    source: "Sarif | ShellScanReport | PolicyDecisionReceipt | TaintDecision | BenchmarkSuite",
    *,
    redactor: FailClosedRedactor | None = None,
) -> str:
    scrub = redactor or FailClosedRedactor()
    if isinstance(source, ShellScanReport):
        doc = to_sarif_from_shell(source, redactor=scrub)
    elif isinstance(source, PolicyDecisionReceipt):
        doc = to_sarif_from_receipt(source, redactor=scrub)
    elif isinstance(source, TaintDecision):
        doc = to_sarif_from_taint(source, redactor=scrub)
    elif isinstance(source, dict):
        clean = scrub.redact_value(source)
        if not isinstance(clean, dict):
            raise RedactionContractError("Invalid SARIF document")
        doc = clean
    else:
        doc = to_sarif_from_benchmark(source, redactor=scrub)
    scrub.assert_redacted(doc)
    return canonical_json(doc)
