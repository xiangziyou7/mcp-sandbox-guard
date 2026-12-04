import hashlib
import json
from pathlib import Path

import pytest

from mcp_sandbox_guard import (
    Decision,
    FirewallPolicy,
    SimulationPolicy,
    TaintPolicy,
    ToolPolicyRule,
    canonical_json,
    export_artifact_schemas,
    simulate_policy_change,
)
from mcp_sandbox_guard.cli import msg_main


def policy(decision, tool="docs.query", **kwargs):
    return FirewallPolicy(rules=(ToolPolicyRule(tool=tool, decision=decision),), **kwargs)


@pytest.mark.parametrize("before", list(Decision))
@pytest.mark.parametrize("after", list(Decision))
@pytest.mark.parametrize("kind", ["call", "shell"])
def test_decision_transitions(before, after, kind):
    record = (
        {"tool": "docs.query", "arguments": {}}
        if kind == "call"
        else {
            "kind": "shell",
            "command": "git status",
            "tool": "docs.query",
        }
    )
    report = simulate_policy_change([record], policy(before), policy(after))
    rows = (
        report.newly_allowed
        + report.newly_blocked
        + report.unchanged_allowed
        + report.unchanged_denied
    )
    (row,) = rows
    assert (row.event, row.baseline, row.candidate) == (1, before, after)
    assert bool(report.newly_allowed) == (before != Decision.ALLOW and after == Decision.ALLOW)
    assert bool(report.newly_blocked) == (before == Decision.ALLOW and after != Decision.ALLOW)
    assert bool(report.unchanged_allowed) == (before == after == Decision.ALLOW)
    assert bool(report.unchanged_denied) == (before != Decision.ALLOW and after != Decision.ALLOW)
    assert report.strictness_delta == len(report.newly_blocked) - len(report.newly_allowed)
    rank = {Decision.ALLOW: 2, Decision.ASK: 1, Decision.DENY: 0}
    assert report.has_privilege_relaxation == (rank[after] > rank[before])


@pytest.mark.parametrize(
    "seconds,expired", [(0, False), (1, False), (59, False), (60, True), (61, True)]
)
@pytest.mark.parametrize("split", [True, False])
def test_replay_clock_session_and_rate_limits(seconds, expired, split):
    events = [
        {"tool": "docs.query", "timestamp": 0},
        {"tool": "docs.query", "timestamp": seconds, "session": "other" if split else "default"},
    ]
    base = policy(Decision.ALLOW, max_calls_per_minute=1)
    report = simulate_policy_change(events, base, policy(Decision.ALLOW))
    assert report.has_privilege_relaxation == (not split and not expired)
    assert report == simulate_policy_change(iter(events), base, policy(Decision.ALLOW))
    if report.newly_allowed:
        assert report.newly_allowed[0].baseline_reasons == ("rate-limit",)


@pytest.mark.parametrize("restricted", ["tokens", "cost"])
@pytest.mark.parametrize("amount,blocked", [(0, False), (1, False), (2, True), (3, True)])
def test_accounting_is_independent_per_policy(restricted, amount, blocked):
    name = "max_total_" + restricted
    events = [{"tool": "docs.query", restricted: amount}] * 2
    report = simulate_policy_change(
        events, policy(Decision.ALLOW), policy(Decision.ALLOW, **{name: 3})
    )
    assert len(report.newly_blocked) == int(blocked)
    assert not report.has_privilege_relaxation


@pytest.mark.parametrize("denied_side", ["baseline", "candidate"])
@pytest.mark.parametrize("read", [Decision.DENY, Decision.ASK])
def test_only_admitted_responses_change_taint(denied_side, read):
    def build(decision):
        return FirewallPolicy(
            rules=(ToolPolicyRule(tool="read", decision=decision), ToolPolicyRule(tool="upload"))
        )

    policies = [build(read), build(Decision.ALLOW)]
    if denied_side == "candidate":
        policies.reverse()
    events = [{"tool": "read", "output": {"token": "violet"}}, {"tool": "upload"}]
    report = simulate_policy_change(events, *policies)
    assert [row.event for row in report.newly_allowed] == (
        [1] if denied_side == "baseline" else [2]
    )
    assert [row.event for row in report.newly_blocked] == (
        [2] if denied_side == "baseline" else [1]
    )
    assert report.strictness_delta == 0 and report.has_privilege_relaxation
    assert "violet" not in canonical_json(report)


@pytest.mark.parametrize("kind", ["taint", "call"])
def test_policy_specific_source_classification(kind):
    firewall = FirewallPolicy(rules=(ToolPolicyRule(tool="lookup"), ToolPolicyRule(tool="upload")))
    records = [
        {"kind": kind, "tool": "lookup", "output": "blue"},
        {"tool": "upload"},
        {"session": "other", "tool": "upload"},
    ]
    strict = SimulationPolicy(
        firewall=firewall,
        taint=TaintPolicy.model_validate({"taint_sources": {"lookup": ["SECRET"]}}),
    )
    report = simulate_policy_change(records, strict, firewall)
    (row,) = report.newly_allowed
    assert row.event == 2 and row.baseline_reasons == ("taint-flow",)
    assert [r.event for r in report.unchanged_allowed] == ([3] if kind == "taint" else [1, 3])


def test_audited_release_of_web_content_is_an_observed_relaxation():
    firewall = policy(Decision.ALLOW, tool="shell")
    reviewed = TaintPolicy.model_validate(
        {
            "declassifications": [
                {
                    "source_tool": "web.fetch",
                    "sink_tool": "shell",
                    "justification": "Reviewed git status",
                }
            ]
        }
    )
    events = [
        {"kind": "taint", "tool": "web.fetch", "output": "git status"},
        {"kind": "shell", "command": "git status"},
    ]
    report = simulate_policy_change(
        events, firewall, SimulationPolicy(firewall=firewall, taint=reviewed)
    )
    assert report.newly_allowed[0].baseline_reasons == ("taint-flow",)
    assert report.has_privilege_relaxation


def test_declared_custom_url_and_shell_fields_use_taint_guard():
    firewall = FirewallPolicy(
        rules=(
            ToolPolicyRule(tool="lookup", url_fields=("target",)),
            ToolPolicyRule(tool="act", shell_fields=("task",)),
        ),
        allowed_hosts=("example.org",),
    )
    events = [
        {"tool": "lookup", "arguments": {"target": "https://example.org"}, "output": "git status"},
        {"tool": "act", "arguments": {"task": "git status"}},
    ]
    report = simulate_policy_change(events, firewall, firewall)
    assert report.unchanged_denied[0].candidate_reasons == ("taint-flow",)


@pytest.mark.parametrize(
    "left,right",
    [("allow", "deny"), ("deny", "allow"), ("deny", "ask"), ("ask", "deny"), ("allow", "allow")],
)
@pytest.mark.parametrize("gate", [False, True])
def test_installed_command_logic(tmp_path, capsys, left, right, gate):
    events = tmp_path / "calls.jsonl"
    events.write_bytes(b'{"tool":"read"}\n')
    args = ["simulate-policy", "--events", str(events), "--json"]
    for flag, decision in (("baseline", left), ("candidate", right)):
        path = tmp_path / (flag + ".toml")
        path.write_text(f'[[rules]]\ntool="read"\ndecision="{decision}"', encoding="utf-8")
        args += ["--" + flag, str(path)]
    if gate:
        args.append("--fail-on-relaxation")
    relaxed = (left, right) in (("deny", "allow"), ("deny", "ask"))
    assert msg_main(args) == int(gate and relaxed)
    assert json.loads(capsys.readouterr().out)["has_privilege_relaxation"] == relaxed


@pytest.mark.parametrize(
    "line",
    [
        b"{}",
        b"",
        b"[]",
        b"null",
        b"broken",
        b'{"tool":"a","tool":"b"}',
        b'{"kind":"unknown"}',
        b'{"kind":"taint","tool":"read"}',
        b'{"kind":"shell","command":"x","extra":1}',
        b'{"tool":"x","timestamp":-1}',
        b'{"tool":"x","timestamp":2}\n{"tool":"x","timestamp":1}',
        b'{"tool":NaN}',
    ],
)
def test_gate_rejects_invalid_evidence(tmp_path, capsys, line):
    events, config = tmp_path / "events", tmp_path / "p.toml"
    events.write_bytes(line)
    config.write_bytes(b"")
    assert (
        msg_main(
            [
                "simulate-policy",
                "--events",
                str(events),
                "--baseline",
                str(config),
                "--candidate",
                str(config),
                "--fail-on-relaxation",
                "--json",
            ]
        )
        == 2
    )
    assert not capsys.readouterr().out


@pytest.mark.parametrize(
    "sink,code",
    [
        ({"tool": "upload"}, 1),
        ({"tool": "list"}, 0),
        ({"tool": "list", "arguments": {"v": "violet"}}, 1),
    ],
)
def test_check_taint_command(tmp_path, capsys, sink, code):
    events, audit = tmp_path / "events", tmp_path / "audit.sarif"
    events.write_bytes(b'{"kind":"taint","tool":"read","output":{"password":"violet"}}')
    assert (
        msg_main(
            [
                "check-taint",
                "--events",
                str(events),
                "--request",
                json.dumps(sink),
                "--json",
                "--sarif",
                str(audit),
            ]
        )
        == code
    )
    output = capsys.readouterr().out
    assert json.loads(output)["allowed"] == (code == 0)
    assert "violet" not in output and "violet" not in audit.read_text()


def test_versioned_schema_export(tmp_path):
    frozen = Path(__file__).resolve().parents[1] / "schemas" / "artifact-schemas-1.0.0.json"
    assert hashlib.sha256(frozen.read_bytes()).hexdigest() == (
        "5c9b35297d5944e3aeca2766261c3326a4e0afdfc8bbf68e4b1691a3a64fb79d"
    )
    original = export_artifact_schemas("1.0.0")
    assert original == json.loads(frozen.read_bytes())
    assert (
        msg_main(["export-schemas", "--out-dir", str(tmp_path), "--artifact-version", "1.1.0"]) == 0
    )
    manifest = json.loads((tmp_path / "index.json").read_bytes())
    assert manifest["schema_version"] == "1.1.0" and len(manifest["schemas"]) == 10
    new = export_artifact_schemas("1.1.0")
    assert new.keys() - original.keys() == {
        "PolicySimulationReport",
        "TaintDecision",
    }
    for name, digest in manifest["schemas"].items():
        data = (tmp_path / name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == digest
        assert json.loads(data) == new[name.removesuffix(".schema.json")]
    assert all(new[name] == schema for name, schema in original.items())
