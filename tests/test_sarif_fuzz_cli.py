import json

import pytest

from mcp_sandbox_guard import (
    FailClosedRedactor,
    FirewallPolicy,
    MCPPolicyFirewall,
    RedactionPolicy,
    Severity,
    ShellAnalyzer,
    ShellRule,
    __version__,
    assert_redacted,
    canonical_json,
    render_sarif_json,
    run_security_fuzz,
    to_sarif_from_benchmark,
    to_sarif_from_receipt,
    to_sarif_from_shell,
)
from mcp_sandbox_guard._benchmark import BenchmarkSuite, Check, Scenario
from mcp_sandbox_guard.cli import main
from mcp_sandbox_guard.policy_firewall import ToolCallRequest


@pytest.mark.parametrize(
    "severity,level",
    [
        (Severity.CRITICAL, "error"),
        (Severity.HIGH, "error"),
        (Severity.MEDIUM, "warning"),
        (Severity.LOW, "note"),
        (Severity.INFO, "note"),
    ],
)
def test_shell_sarif(severity, level):
    analyzer = ShellAnalyzer(
        (
            ShellRule(id="second", pattern="check", severity=severity),
            ShellRule(id="first", pattern="check", severity=severity),
        )
    )
    scan = analyzer.scan("check; check # Bearer fixture")
    doc = to_sarif_from_shell(scan)
    assert doc["version"] == "2.1.0" and doc["$schema"].endswith("sarif-2.1.0.json")
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert (driver["name"], driver["version"]) == ("mcp-sandbox-guard", __version__)
    assert [r["id"] for r in driver["rules"]] == ["first", "second"]
    assert [r["ruleId"] for r in run["results"]] == ["first", "first", "second", "second"]
    assert {r["level"] for r in run["results"]} == {level}
    assert render_sarif_json(doc) == render_sarif_json(scan)
    assert "fixture" not in canonical_json(doc)
    assert_redacted(doc)


def test_receipt_sarif_scrubs_result_properties():
    receipt = MCPPolicyFirewall().check_call(
        ToolCallRequest(tool="other", arguments={"token": "opaque"})
    )
    receipt = receipt.model_copy(update={"policy_sha256": "Bearer sample"})
    doc = to_sarif_from_receipt(receipt)
    findings = doc["runs"][0]["results"]
    assert {f["ruleId"] for f in findings} == {"tool-denied", "sensitive-arguments"}
    assert all(f["properties"]["policy_sha256"] == "Bearer [REDACTED]" for f in findings)
    assert "opaque" not in render_sarif_json(receipt) and "sample" not in render_sarif_json(doc)


def test_benchmark_sarif_only_emits_failures():
    red = FailClosedRedactor(RedactionPolicy(extra_secrets=("sensitive-fixture",)))
    suite = BenchmarkSuite(
        scenarios=(
            Scenario(
                name="sensitive-fixture",
                checks=(Check(name="Bearer sample", passed=False), Check(name="good", passed=True)),
            ),
        )
    )
    doc = to_sarif_from_benchmark(suite, redactor=red)
    (finding,) = doc["runs"][0]["results"]
    assert finding["message"]["text"] == "Bearer [REDACTED]"
    assert finding["properties"] == {"scenario": "[REDACTED]"}
    assert canonical_json(doc) == render_sarif_json(suite, redactor=red)
    red.assert_redacted(doc)


@pytest.mark.parametrize("seed", [0, -1, 2026, 2**48])
def test_fuzz_replay(seed):
    report = run_security_fuzz(seed, 16)
    assert report == run_security_fuzz(seed, 16)
    assert report.passed and report.checks_run == 48 and report.failures == ()
    data = json.loads(canonical_json(report))
    assert data["sha256"] == report.sha256 and data["seed"] == seed


def test_fuzz_records_exceptions(monkeypatch, capsys):
    def broken(*_):
        raise RuntimeError("opaque fixture")

    monkeypatch.setattr(ShellAnalyzer, "scan", broken)
    assert main(["fuzz", "--iterations", "2", "--json"]) == 1
    output = capsys.readouterr().out
    report = json.loads(output)
    assert not report["passed"] and report["checks_run"] == 6
    assert report["failures"] == [{"invariant": "shell", "iteration": i} for i in range(2)]
    assert "opaque fixture" not in output


@pytest.mark.parametrize("allow,expected", [(False, 1), (True, 0)])
def test_cli_diff_inherited_expansion(tmp_path, allow, expected, capsys):
    (tmp_path / "base.toml").write_text("max_total_tokens=0")
    candidate = tmp_path / "candidate.json"
    candidate.write_text('{"extends":"base.toml","max_total_tokens":20}')
    args = [
        "diff-policy",
        "--base",
        str(tmp_path / "base.toml"),
        "--candidate",
        str(candidate),
        "--json",
    ]
    assert main(args + (["--allow-escalation"] if allow else [])) == expected
    assert json.loads(capsys.readouterr().out)["is_escalation"]
    assert main(["check-call", "--policy", str(candidate), "--request", '{"tool":"read"}']) == 2


def test_cli_sarif_paths(tmp_path):
    path = tmp_path / "result.sarif"
    for command, code, results in [
        (["scan-shell", "--code", "sudo"], 1, 1),
        (
            [
                "check-call",
                "--policy",
                "examples/policy.toml",
                "--request",
                "examples/request.json",
            ],
            0,
            0,
        ),
        (["benchmark", "--check"], 0, 0),
    ]:
        assert main([*command, "--sarif", str(path)]) == code
        assert len(json.loads(path.read_bytes())["runs"][0]["results"]) == results


@pytest.mark.parametrize(
    "trailer,expected",
    [
        ("", 0),
        ('{"id":1,"jsonrpc":"2.0","method":"other"}', 1),
        ("invalid", 2),
    ],
)
def test_transcript_cli(tmp_path, capsys, trailer, expected):
    src, out = tmp_path / "input", tmp_path / "out"
    call = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    src.write_text(json.dumps(call) + "\n" + trailer)
    assert (
        main(
            [
                "guard-rpc",
                "--input",
                str(src),
                "--policy",
                "examples/policy.toml",
                "--out",
                str(out),
            ]
        )
        == expected
    )
    records = [json.loads(line) for line in out.read_bytes().splitlines()]
    assert records[0]["status"] == "allow" and not capsys.readouterr().out
    assert len(records) == (2 if trailer else 1)


def test_pretty_example_cli(capsys):
    assert (
        main(
            [
                "guard-rpc",
                "--input",
                "examples/rpc_call.json",
                "--policy",
                "examples/policy.toml",
                "--json",
            ]
        )
        == 0
    )
    record = json.loads(capsys.readouterr().out)
    assert record["response"]["result"]["name"] == "docs.read"
    assert record["receipt"]["decision"] == "allow"


def test_flat_policy_without_extension(tmp_path):
    path = tmp_path / "policy"
    path.write_text(FirewallPolicy().model_dump_json())
    assert main(["check-call", "--policy", str(path), "--request", '{"tool":"read"}']) == 1
