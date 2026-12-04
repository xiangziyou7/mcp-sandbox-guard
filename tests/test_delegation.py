import json
from decimal import Decimal

import pytest

from mcp_sandbox_guard import (
    Decision,
    DelegationChain,
    DelegationError,
    FirewallPolicy,
    PolicyEscalationError,
    ToolPolicyRule,
    canonical_json,
    firewall_for_delegation,
    load_policy,
    sha256_canonical,
    verify_delegation_chain,
)
from mcp_sandbox_guard.cli import main
from mcp_sandbox_guard.policy_firewall import ToolCallRequest


@pytest.mark.parametrize(
    "policy,digest",
    [
        (FirewallPolicy(), "571609d4e008844e87e9d46837d5bbc3443a462770a5757a398f02ad2e2c3ae6"),
        (
            load_policy("examples/policy.toml"),
            "cf2ee1da4d7262dd041798110050a3c26496aad91541bd4e58fd070fc27feddd",
        ),
    ],
)
def test_v02_policy_fingerprints(policy, digest):
    assert sha256_canonical(policy) == digest


def policy(**updates):
    fields = {
        "rules": (ToolPolicyRule(tool="read", path_fields=("path",)),),
        "allowed_roots": ("docs",),
        "denied_paths": ("private",),
        "allowed_hosts": ("example.org",),
        "max_calls_per_minute": 3,
        "max_total_tokens": 5,
        "max_total_cost": Decimal("2.50"),
        "max_delegation_depth": 3,
    }
    return FirewallPolicy.model_validate({**fields, **updates})


@pytest.mark.parametrize(
    "update",
    [
        {"rules": [ToolPolicyRule(tool="read")]},
        {"rules": [ToolPolicyRule(tool="write")]},
        {"allowed_roots": ["."]},
        {"denied_paths": []},
        {"allowed_hosts": ["example.com"]},
        {"allowed_schemes": ["https", "http"]},
        {"max_calls_per_minute": 4},
        {"max_total_cost": None},
        {"max_total_tokens": 6},
        {"max_delegation_depth": 4},
        {"max_argument_bytes": 100000},
        {"default_decision": "ask"},
    ],
)
def test_attenuation_dimensions(update):
    root = policy()
    chain = DelegationChain(root_agent="root").delegate(root, "planner", root)
    with pytest.raises(PolicyEscalationError):
        chain.delegate(root, "worker", policy(**update))


def test_chain_leaf_firewall_and_depth():
    root = policy()
    chain = DelegationChain(root_agent="root")
    for depth, agent in enumerate(("planner", "worker", "tool_runner"), 1):
        child = policy(max_total_tokens=5 - depth)
        chain = chain.delegate(root, agent, child)
        report = verify_delegation_chain(chain, root)
        assert (
            report.valid
            and report.depth == depth
            and report.policy_sha256 == sha256_canonical(child)
        )
    with pytest.raises(DelegationError, match="depth"):
        chain.delegate(root, "fourth", child)
    fw = firewall_for_delegation(chain, root)
    req = ToolCallRequest(tool="read", arguments={"path": "public"}, tokens=2)
    assert fw.check_call(req).decision == Decision.ALLOW
    assert fw.check_call(req).violations == ("token-budget",)
    assert DelegationChain.model_validate_json(canonical_json(chain)) == chain


def test_zero_stops_delegation_and_cycle_checks_all_ancestors():
    root = policy()
    start = DelegationChain(root_agent="root")
    assert not verify_delegation_chain(start, root).valid
    chain = start.delegate(root, "planner", root).delegate(root, "worker", root)
    for name in ("worker", "planner", "root"):
        with pytest.raises(DelegationError, match="cycle"):
            chain.delegate(root, name, root)
    stopped = start.delegate(root, "leaf", policy(max_delegation_depth=0))
    with pytest.raises(DelegationError, match="depth"):
        stopped.delegate(root, "extra", policy(max_delegation_depth=0))


@pytest.mark.parametrize("field", ["token_sha256", "policy_sha256", "parent_token_sha256", "depth"])
@pytest.mark.parametrize("hop", [0, 1, 2])
def test_mutation_rejected_at_every_hop(field, hop):
    root = policy()
    chain = DelegationChain(root_agent="root")
    for name in ("a", "b", "c"):
        chain = chain.delegate(root, name, root)
    data = json.loads(canonical_json(chain))
    data["tokens"][hop][field] = 7 if field == "depth" else "0" * 64
    bad = DelegationChain.model_validate(data)
    assert not verify_delegation_chain(bad, root).valid
    with pytest.raises(DelegationError):
        firewall_for_delegation(bad, root)
    with pytest.raises(DelegationError):
        bad.delegate(root, "d", root)


def test_rehashed_policy_expansion():
    root = policy()
    chain = DelegationChain(root_agent="root").delegate(root, "child", root)
    hop = chain.tokens[0].model_dump(mode="json")
    hop["scope"]["policy"]["max_total_tokens"] = 20
    hop["policy_sha256"] = sha256_canonical(hop["scope"]["policy"])
    del hop["token_sha256"]
    hop["token_sha256"] = sha256_canonical(hop)
    bad = DelegationChain.model_validate({"root_agent": "root", "tokens": [hop]})
    assert verify_delegation_chain(bad, root).violations == ("policy-escalation",)
    with pytest.raises(PolicyEscalationError):
        firewall_for_delegation(bad, root)


def test_cli_contract(tmp_path, capsys):
    root = policy()
    chain = DelegationChain(root_agent="root").delegate(root, "child", root)
    path = tmp_path / "chain.json"
    path.write_bytes(canonical_json(chain).encode())
    args = [
        "verify-delegation",
        "--chain",
        str(path),
        "--root-policy",
        canonical_json(root),
        "--json",
    ]
    assert main(args) == 0 and json.loads(capsys.readouterr().out)["valid"]
    args[-2] = canonical_json(policy(max_total_tokens=3))
    assert main(args) == 1 and not json.loads(capsys.readouterr().out)["valid"]
    path.write_bytes(b"{")
    assert main(args) == 2
