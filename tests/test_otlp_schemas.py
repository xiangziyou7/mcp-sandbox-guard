import hashlib
import json
import re

import pytest

from mcp_sandbox_guard import (
    DelegationChain,
    FailClosedRedactor,
    FirewallPolicy,
    MCPPolicyFirewall,
    RedactionPolicy,
    ShellAnalyzer,
    assert_redacted,
    canonical_json,
    export_artifact_schemas,
    export_otlp_audit_bundle,
    receipt_to_otlp_span,
    verify_delegation_chain,
    write_schema_bundle,
)
from mcp_sandbox_guard.cli import main
from mcp_sandbox_guard.mcp_middleware import RpcAuditRecord
from mcp_sandbox_guard.policy_firewall import ToolCallRequest

TIMES = {"start_time_unix_nano": 10**18, "end_time_unix_nano": 10**18 + 11}


def records():
    root = FirewallPolicy()
    receipt = MCPPolicyFirewall(root).check_call(ToolCallRequest(tool="unknown"))
    chain = DelegationChain(root_agent="root").delegate(root, "child", root)
    return [
        receipt,
        ShellAnalyzer().scan("git status"),
        RpcAuditRecord(line=4, status="ask", response=None, receipt=receipt),
        verify_delegation_chain(chain, root),
    ]


def test_otlp_wire_types_and_hash():
    items = records()
    bundle = export_otlp_audit_bundle(items, **TIMES)
    (resource,) = bundle["resourceSpans"]
    assert resource["resource"]["attributes"] == [
        {"key": "service.name", "value": {"stringValue": "mcp-sandbox-guard"}}
    ]
    spans = resource["scopeSpans"][0]["spans"]
    assert [s["status"]["code"] for s in spans] == [2, 1, 2, 1]
    assert [s["name"] for s in spans] == [
        "mcp.guard." + k for k in ("policy", "shell", "rpc", "delegation")
    ]
    assert spans[0] == receipt_to_otlp_span(items[0], **TIMES)
    for span in spans:
        assert re.fullmatch("[0-9a-f]{32}", span["traceId"])
        assert re.fullmatch("[0-9a-f]{16}", span["spanId"])
        assert span["startTimeUnixNano"] == str(10**18) and span["endTimeUnixNano"] == str(
            10**18 + 11
        )
    assert bundle.sha256 == hashlib.sha256(canonical_json(bundle).encode()).hexdigest()
    assert bundle == export_otlp_audit_bundle(records(), **TIMES)
    assert items[0].request_sha256 in canonical_json(spans[2])
    assert_redacted(bundle)


def test_redact_all_dynamic_attributes():
    raw = records()[0].model_copy(
        update={
            "policy_sha256": "Bearer credential",
            "request_sha256": "opaque-fixture",
            "violations": ("zzz", "Bearer secret", "aaa", "aaa"),
        }
    )
    red = FailClosedRedactor(RedactionPolicy(extra_secrets=("opaque-fixture",)))
    span = receipt_to_otlp_span(raw, redactor=red, **TIMES)
    attrs = {a["key"]: a["value"] for a in span["attributes"]}
    assert attrs["mcp.guard.policy_sha256"]["stringValue"] == "Bearer [REDACTED]"
    assert attrs["mcp.guard.request_sha256"]["stringValue"] == "[REDACTED]"
    codes = attrs["mcp.guard.violations"]["arrayValue"]["values"]
    assert [v["stringValue"] for v in codes] == ["Bearer [REDACTED]", "aaa", "zzz"]
    red.assert_redacted(span)


@pytest.mark.parametrize("start,end", [(1, 0), (False, 1), (0, 1.5), (-1, 1), (0, 2**64)])
def test_invalid_nanoseconds(start, end):
    with pytest.raises(ValueError):
        receipt_to_otlp_span(records()[0], start_time_unix_nano=start, end_time_unix_nano=end)


def test_policy_wire_schema_describes_each_field():
    schema = FirewallPolicy.model_json_schema(mode="serialization")
    assert schema["additionalProperties"] is False
    assert set(schema["properties"]) == set(FirewallPolicy.model_fields)
    assert schema["properties"]["max_argument_bytes"]["minimum"] == 1
    assert set(export_artifact_schemas()["FirewallPolicy"]["properties"]) == set(
        schema["properties"]
    )


def test_schema_manifest(tmp_path):
    schemas = export_artifact_schemas("1.0.0")
    assert hashlib.sha256(canonical_json(schemas).encode()).hexdigest() == (
        "aefb86f4f91ed0ca864f65c6f5173b0af141c20434d09c4b53b6efd3539dbeb0"
    )
    expected = {
        "FirewallPolicy",
        "PolicyDecisionReceipt",
        "PolicyDiff",
        "ShellScanReport",
        "SandboxExecutionResult",
        "FuzzReport",
        "DelegationVerificationReport",
        "BenchmarkSuite",
    }
    assert set(schemas) == expected
    assert "sha256" in schemas["PolicyDiff"]["required"]
    assert "passed" in schemas["FuzzReport"]["required"]
    assert schemas["FirewallPolicy"]["properties"]["max_delegation_depth"]["minimum"] == 0
    index = write_schema_bundle(tmp_path, "1.0.0")
    assert main(["export-schemas", "--out-dir", str(tmp_path), "--artifact-version", "1.0.0"]) == 0
    assert json.loads((tmp_path / "index.json").read_bytes()) == index
    assert index["schema_version"] == "1.0.0"
    assert {p.name for p in tmp_path.iterdir()} == set(index["schemas"]) | {"index.json"}
    for name, schema in schemas.items():
        fname = name + ".schema.json"
        data = (tmp_path / fname).read_bytes()
        assert data.endswith(b"\n") and b"\r" not in data
        assert hashlib.sha256(data).hexdigest() == index["schemas"][fname]
        assert json.loads(data) == schema
        assert schema["$id"].endswith(":1.0.0:" + name)
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"


@pytest.mark.parametrize("benchmark", [False, True])
def test_export_cli(tmp_path, capsys, benchmark):
    path = tmp_path / "audit.json"
    args = ["export-otlp", "--out", str(path)]
    args += (
        ["--from-benchmark"]
        if benchmark
        else ["--policy", "examples/policy.toml", "--request", "examples/request.json"]
    )
    assert main(args) == 0
    data = path.read_bytes()
    assert capsys.readouterr().out.strip() == hashlib.sha256(data).hexdigest()
    spans = json.loads(data)["resourceSpans"][0]["scopeSpans"][0]["spans"]
    assert len(spans) == (10 if benchmark else 1)
    assert main(args) == 0 and path.read_bytes() == data


def test_bad_cli_source(tmp_path):
    path = tmp_path / "unused.json"
    for args in (["--policy", "{}"], ["--from-benchmark", "--request", "{}"]):
        assert main(["export-otlp", *args, "--out", str(path)]) == 2
        assert not path.exists()
