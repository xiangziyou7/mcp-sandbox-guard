import hashlib
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from html import escape
from importlib.resources import files
from pathlib import Path

import pytest

import mcp_sandbox_guard as guard
from mcp_sandbox_guard import ask_approval
from mcp_sandbox_guard._benchmark import EXPECTED_BENCHMARK_SHA256, BenchmarkSuite, run_benchmark
from mcp_sandbox_guard.cli import main
from mcp_sandbox_guard.html_report import render_report
from mcp_sandbox_guard.policy_firewall import ToolCallRequest as FirewallRequest


def test_public_approval_exports():
    assert guard.__version__ == "1.4.0"
    for name in (
        "ApprovalErrorCode",
        "ApproverKey",
        "ApprovalQuorumPolicy",
        "ToolCallRequest",
        "ApprovalSignature",
        "ApprovalEnvelope",
        "ApprovalFinding",
        "ApprovalVerificationResult",
        "SingleUseNonceRegistry",
        "arguments_sha256",
        "create_approval_envelope",
        "sign_approval_envelope",
        "verify_ask_approval",
    ):
        assert name in guard.__all__
        assert getattr(guard, name) is getattr(ask_approval, name)
    assert guard.FirewallToolCallRequest is FirewallRequest


@pytest.fixture
def approval_cli(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("PYTHONPATH", str(Path(guard.__file__).resolve().parents[1]))
    key = guard.ApproverKey("review-1", "ada", "reviewer", b"reviewer test fixture")
    policy = guard.ApprovalQuorumPolicy(required_roles=("reviewer",))
    request = guard.ToolCallRequest(
        session_id="session-1",
        tool_name="read",
        arguments={"item": 1},
        policy_sha256=guard.sha256_canonical(policy),
    )
    keys_path = tmp_path / "keys.json"
    keys_path.write_text(
        json.dumps(
            {
                key.key_id: {
                    "approver_id": key.approver_id,
                    "role": key.role,
                    "secret_hex": key.secret.hex(),
                }
            }
        ),
        encoding="utf-8",
    )

    def command(approval_id="approval-1", nonce="nonce-001", session_id="session-1"):
        call = request.model_copy(update={"session_id": session_id})
        envelope = guard.create_approval_envelope(
            call,
            approval_id=approval_id,
            nonce=nonce,
            issued_at_s=100,
            expires_at_s=130,
            reason="Fixture review",
        )
        signed = guard.sign_approval_envelope(envelope, key, signed_at_s=101)
        return [
            "verify-approval",
            "--request",
            call.model_dump_json(),
            "--envelope",
            signed.model_dump_json(),
            "--keys",
            str(keys_path),
            "--policy",
            policy.model_dump_json(),
            "--now-s",
            "110",
            "--json",
        ]

    return command


def test_cli_tampered_arguments_do_not_consume_approval(approval_cli, capsys):
    valid = approval_cli()
    tampered = valid.copy()
    i = tampered.index("--request") + 1
    tampered[i] = json.dumps(json.loads(tampered[i]) | {"arguments": {"item": 2}})
    assert main(tampered) == 1
    denial = json.loads(capsys.readouterr().out)
    assert not denial["approved"] and [f["code"] for f in denial["findings"]] == [
        "ARGUMENTS_MISMATCH"
    ]
    assert main(valid) == 0
    accepted = json.loads(capsys.readouterr().out)
    assert accepted["approved"] and accepted["verified_approvers"] == ["ada"]
    assert main(valid) == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["code"] == "NONCE_REPLAYED"


def test_cli_atomically_consumes_both_identifiers_across_processes(approval_cli, capsys):
    command = [sys.executable, "-m", "mcp_sandbox_guard.cli", *approval_cli()]
    with ThreadPoolExecutor(max_workers=2) as pool:
        runs = [
            pool.submit(subprocess.run, command, capture_output=True, timeout=30, check=False)
            for _ in range(2)
        ]
        results = [run.result() for run in runs]
    accepted, refused = sorted(results, key=lambda result: result.returncode)
    assert accepted.returncode == 0 and json.loads(accepted.stdout)["approved"]
    assert (
        refused.returncode == 1
        and json.loads(refused.stdout)["findings"][0]["code"] == "NONCE_REPLAYED"
    )
    for reused in (approval_cli(approval_id="approval-2"), approval_cli(nonce="nonce-002")):
        assert main(reused) == 1
        assert json.loads(capsys.readouterr().out)["findings"][0]["code"] == "NONCE_REPLAYED"
    assert main(approval_cli(approval_id="approval-2", session_id="session-2")) == 0


@pytest.mark.parametrize("option", ["--request", "--envelope", "--keys", "--policy"])
def test_cli_malformed_json(approval_cli, capsys, option):
    args = approval_cli()
    args[args.index(option) + 1] = '{"private-input":'
    assert main(args) == 2
    output = capsys.readouterr()
    assert not output.out and "private-input" not in output.err


def test_cli_malformed_envelope_and_unavailable_registry(approval_cli, tmp_path, capsys):
    args = approval_cli()
    bad = args.copy()
    bad[bad.index("--envelope") + 1] = "{}"
    assert main(bad) == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["code"] == "MALFORMED_ENVELOPE"
    (tmp_path / ".mcp-sandbox-guard").write_text("unavailable")
    assert main(args) == 2
    assert not capsys.readouterr().out


def test_schema_bundle_and_frozen_releases(tmp_path):
    frozen = {
        "1.0.0": "5c9b35297d5944e3aeca2766261c3326a4e0afdfc8bbf68e4b1691a3a64fb79d",
        "1.1.0": "c0b4989a305e1c008c9d44c9b45b408257cddf081ae8331ec43c4fd9c072e6ed",
        "1.2.0": "72ee52b18ff9a1fb11c05e9c650a202dbf128e20cfe64f7aed0efaecfe0f0523",
        "1.3.0": "56d724938de30389c190461b1bc9152ff1ef90d737c3064a143b880acd393d79",
    }
    for version, digest in frozen.items():
        resource = files(guard).joinpath(f"artifact-schemas-{version}.json")
        assert hashlib.sha256(resource.read_bytes()).hexdigest() == digest
    old = guard.export_artifact_schemas("1.2.0")
    latest = guard.export_artifact_schemas("1.3.0")
    assert len(latest) == 16 and all(latest[k] == v for k, v in old.items())
    assert latest.keys() - old.keys() == {
        "ApprovalQuorumPolicy",
        "ToolCallRequest",
        "ApprovalEnvelope",
        "ApprovalVerificationResult",
    }
    for name in latest.keys() - old.keys():
        schema = latest[name]
        assert schema["$id"] == f"urn:mcp-sandbox-guard:1.3.0:{name}"
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        assert set(schema["properties"]) == set(getattr(guard, name).model_fields)
    assert main(["export-schemas", "--artifact-version", "1.3.0", "--out-dir", str(tmp_path)]) == 0
    index = json.loads((tmp_path / "index.json").read_bytes())
    assert index["schema_version"] == "1.3.0"
    assert set(index["schemas"]) == {f"{name}.schema.json" for name in latest}
    for file, digest in index["schemas"].items():
        data = (tmp_path / file).read_bytes()
        assert json.loads(data) == latest[file.removesuffix(".schema.json")]
        assert hashlib.sha256(data).hexdigest() == digest


def test_benchmark_check_and_html(capsys):
    historical = run_benchmark(version="1.3.0")
    assert historical.passed and len(historical.scenarios) == 16
    assert historical.sha256 == "7b429574fb99926d8926bbb1945b5ded91cd91c94ad7a88b085dc09785fe7228"
    assert main(["benchmark", "--check", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    suite = BenchmarkSuite(scenarios=data["scenarios"])
    assert suite.passed and len(suite.scenarios) == 17
    assert suite.sha256 == data["sha256"] == EXPECTED_BENCHMARK_SHA256
    page = render_report(suite)
    assert "17 benchmark scenarios" in page
    assert all(escape(s.name) in page for s in suite.scenarios[-3:])
