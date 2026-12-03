"""Deterministic offline OTLP/JSON trace export (ExportTraceServiceRequest)."""

from collections.abc import Iterable
from typing import TypeAlias

from pydantic import JsonValue

from ._benchmark import BenchmarkSuite, Scenario
from ._core import canonical_json, sha256_canonical
from .delegation import DelegationVerificationReport
from .mcp_middleware import RpcAuditRecord
from .policy_firewall import PolicyDecisionReceipt
from .redactor import FailClosedRedactor
from .shell_analyzer import ShellScanReport
from .taint import TaintDecision

AuditRecord: TypeAlias = (
    PolicyDecisionReceipt
    | ShellScanReport
    | RpcAuditRecord
    | DelegationVerificationReport
    | TaintDecision
)


class OtlpAuditBundle(dict[str, JsonValue]):
    @property
    def sha256(self) -> str:
        return sha256_canonical(self)


def _clean(value: str, scrub: FailClosedRedactor) -> str:
    clean = scrub.redact_value(value)
    scrub.assert_redacted(clean)
    if not isinstance(clean, str):
        raise TypeError("Expected a scrubbed attribute string")
    return clean


def _check_times(start: int, end: int) -> None:
    if type(start) is not int or type(end) is not int or not 0 <= start <= end < 2**64:
        raise ValueError("Expected ordered unsigned 64-bit nanosecond timestamps")


def _span(
    record: AuditRecord | Scenario, start: int, end: int, ordinal: int, scrub: FailClosedRedactor
) -> dict[str, JsonValue]:
    fields: dict[str, str] = {}
    violations: tuple[str, ...] = ()
    decision: str
    receipt = record.receipt if isinstance(record, RpcAuditRecord) else record
    if isinstance(receipt, PolicyDecisionReceipt):
        fields.update(policy_sha256=receipt.policy_sha256, request_sha256=receipt.request_sha256)
        violations = receipt.violations
    if isinstance(record, RpcAuditRecord):
        kind, decision = "rpc", record.status
    elif isinstance(record, PolicyDecisionReceipt):
        kind, decision = "policy", record.decision.value
    elif isinstance(record, ShellScanReport):
        kind, decision = "shell", record.decision.value
        fields["policy_sha256"] = record.ruleset_sha256
        fields["request_sha256"] = sha256_canonical(record.normalized_command)
        violations = tuple(f.rule_id for f in record.findings)
    elif isinstance(record, TaintDecision):
        kind, decision = "taint", record.action.value
        fields["labels"] = ",".join(record.matched_labels)
        fields["provenance"] = ",".join(t.token_digest for t in record.matched_provenance)
        fields["declassifications"] = canonical_json(
            [rule.model_dump(mode="json") for rule in record.declassifications]
        )
        violations = () if record.allowed else (record.reason,)
    elif isinstance(record, DelegationVerificationReport):
        kind, decision = "delegation", "allow" if record.valid else "deny"
        fields.update(
            policy_sha256=record.policy_sha256,
            chain_sha256=record.chain_sha256,
            root_policy_sha256=record.root_policy_sha256,
        )
        violations = record.violations
    else:
        kind = "benchmark"
        fields["scenario"] = record.name
        violations = tuple(check.name for check in record.checks if not check.passed)
        decision = "deny" if violations else "allow"
    fields["decision"] = decision
    attributes: list[JsonValue] = [
        {"key": "mcp.guard." + key, "value": {"stringValue": _clean(value, scrub)}}
        for key, value in sorted(fields.items())
    ]
    codes: list[JsonValue] = [
        {"stringValue": code} for code in sorted({_clean(v, scrub) for v in violations})
    ]
    attributes.append({"key": "mcp.guard.violations", "value": {"arrayValue": {"values": codes}}})
    fingerprint = sha256_canonical([kind, attributes, start, end, ordinal])
    return {
        "traceId": fingerprint[:32],
        "spanId": fingerprint[32:48],
        "name": "mcp.guard." + kind,
        "kind": 1,
        "startTimeUnixNano": str(start),
        "endTimeUnixNano": str(end),
        "attributes": attributes,
        "status": {"code": 1 if decision == "allow" else 2},
    }


def receipt_to_otlp_span(
    record: AuditRecord,
    *,
    start_time_unix_nano: int,
    end_time_unix_nano: int,
    redactor: FailClosedRedactor | None = None,
) -> dict[str, JsonValue]:
    _check_times(start_time_unix_nano, end_time_unix_nano)
    return _span(
        record, start_time_unix_nano, end_time_unix_nano, 0, redactor or FailClosedRedactor()
    )


def export_otlp_audit_bundle(
    records: Iterable[AuditRecord] | BenchmarkSuite,
    *,
    start_time_unix_nano: int,
    end_time_unix_nano: int,
    redactor: FailClosedRedactor | None = None,
) -> OtlpAuditBundle:
    _check_times(start_time_unix_nano, end_time_unix_nano)
    scrub = redactor or FailClosedRedactor()
    entries = records.scenarios if isinstance(records, BenchmarkSuite) else records
    spans: list[JsonValue] = [
        _span(record, start_time_unix_nano, end_time_unix_nano, i, scrub)
        for i, record in enumerate(entries)
    ]
    service: dict[str, JsonValue] = {"stringValue": _clean("mcp-sandbox-guard", scrub)}
    return OtlpAuditBundle(
        resourceSpans=[
            {
                "resource": {"attributes": [{"key": "service.name", "value": service}]},
                "scopeSpans": [{"scope": {"name": "mcp-sandbox-guard"}, "spans": spans}],
            }
        ]
    )
