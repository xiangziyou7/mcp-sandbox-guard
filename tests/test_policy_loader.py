import json
import os
from decimal import Decimal

import pytest

from mcp_sandbox_guard import (
    Decision,
    FirewallPolicy,
    PolicyEscalationError,
    ToolPolicyRule,
    canonical_json,
    diff_policies,
    load_policy,
)

CAPS = ("max_total_cost", "max_total_tokens", "max_calls_per_minute", "max_argument_bytes")


@pytest.mark.parametrize("field", CAPS)
@pytest.mark.parametrize("left,right", [(1, 2), (2, 1), (1, 1)])
def test_finite_caps(field, left, right):
    delta = diff_policies(FirewallPolicy(**{field: left}), FirewallPolicy(**{field: right}))
    assert bool(delta.escalations) == (right > left)
    assert bool(delta.restrictions) == (right < left)
    assert all(c.field == field for c in delta.escalations + delta.restrictions)


@pytest.mark.parametrize("field", CAPS[:3])
@pytest.mark.parametrize("left,right", [(None, 0), (None, 1), (1, None), (0, None), (None, None)])
def test_unlimited_caps(field, left, right):
    delta = diff_policies(FirewallPolicy(**{field: left}), FirewallPolicy(**{field: right}))
    assert delta.is_escalation == (left is not None and right is None)
    assert bool(delta.restrictions) == (left is None and right is not None)


@pytest.mark.parametrize("old", list(Decision))
@pytest.mark.parametrize("new", list(Decision))
def test_decision_order(old, new):
    ranks = [Decision.DENY, Decision.ASK, Decision.ALLOW]

    def policy(decision):
        return FirewallPolicy(rules=(ToolPolicyRule(tool="docs", decision=decision),))

    delta = diff_policies(policy(old), policy(new))
    assert delta.is_escalation == (ranks.index(new) > ranks.index(old))
    assert bool(delta.restrictions) == (ranks.index(new) < ranks.index(old))


@pytest.mark.parametrize("field", ["path_fields", "url_fields", "shell_fields"])
@pytest.mark.parametrize(
    "old,new,wider,tighter",
    [
        ([], ["a"], False, True),
        (["a"], [], True, False),
        (["a"], ["b"], True, True),
        (["a", "b"], ["b", "a"], False, False),
    ],
)
def test_rule_requirements(field, old, new, wider, tighter):
    def policy(values):
        return FirewallPolicy(rules=(ToolPolicyRule(tool="custom", **{field: values}),))

    delta = diff_policies(policy(old), policy(new))
    assert delta.is_escalation == wider and bool(delta.restrictions) == tighter
    assert all(c.tool == "custom" for c in delta.escalations + delta.restrictions)


@pytest.mark.parametrize("field", ["allowed_hosts", "allowed_schemes"])
@pytest.mark.parametrize(
    "old,new,wider,tighter",
    [
        ([], ["one"], True, False),
        (["one"], [], False, True),
        (["one"], ["two"], True, True),
        (["one", "two"], ["two", "one"], False, False),
    ],
)
def test_egress_set_changes(field, old, new, wider, tighter):
    delta = diff_policies(FirewallPolicy(**{field: old}), FirewallPolicy(**{field: new}))
    assert delta.is_escalation == wider and bool(delta.restrictions) == tighter


@pytest.mark.parametrize(
    "old,new,wider,tighter",
    [
        (["docs"], ["docs/sub"], False, True),
        (["docs/sub"], ["docs"], True, False),
        (["a"], ["ab"], True, True),
        ([], ["docs"], True, False),
        (["a"], [], False, True),
        (["a/b"], ["a\\b"], False, False),
        (["a"], ["a", "a/b"], False, False),
    ],
)
def test_root_coverage(old, new, wider, tighter):
    delta = diff_policies(FirewallPolicy(allowed_roots=old), FirewallPolicy(allowed_roots=new))
    assert delta.is_escalation == wider and bool(delta.restrictions) == tighter


@pytest.mark.parametrize(
    "old,new,wider",
    [
        (["private"], [], True),
        (["private"], ["private/sub"], True),
        (["private/sub"], ["private"], False),
        ([], ["private"], False),
    ],
)
def test_deny_subtrees(old, new, wider):
    def policy(denies):
        return FirewallPolicy(allowed_roots=("docs",), denied_paths=denies)

    assert diff_policies(policy(old), policy(new)).is_escalation == wider


def test_relative_denials_follow_first_root():
    policy = FirewallPolicy(allowed_roots=("docs", "data"), denied_paths=("private",))
    assert diff_policies(
        policy, policy.model_copy(update={"allowed_roots": ("data", "docs")})
    ).is_escalation
    limited = policy.model_copy(update={"allowed_roots": ("docs/public",)})
    assert not diff_policies(policy, limited).is_escalation


def test_diff_retains_narrowed_root_and_declared_denials():
    base = FirewallPolicy(allowed_roots=("docs",))
    a, b = (
        diff_policies(base, FirewallPolicy(allowed_roots=(f"docs/{name}",))) for name in ("a", "b")
    )
    assert a.sha256 != b.sha256 and a.restrictions[0].covered_paths == ("docs/a",)
    assert diff_policies(FirewallPolicy(denied_paths=("private",)), FirewallPolicy()).is_escalation


@pytest.mark.parametrize(
    "before,fallback,wider",
    [
        ("deny", "ask", True),
        ("ask", "deny", False),
        ("allow", "deny", False),
    ],
)
def test_removed_rule_fallback(before, fallback, wider):
    base = FirewallPolicy(
        rules=(ToolPolicyRule(tool="docs", decision=before),), default_decision=fallback
    )
    assert diff_policies(base, FirewallPolicy(default_decision=fallback)).is_escalation == wider


@pytest.mark.parametrize("decision", list(Decision))
def test_new_tool_requires_opt_in(decision):
    delta = diff_policies(
        FirewallPolicy(), FirewallPolicy(rules=(ToolPolicyRule(tool="new", decision=decision),))
    )
    assert delta.is_escalation and delta.escalations[0].value == "new"


def test_canonical_diff_order():
    base = FirewallPolicy()
    args = ["one.org", "two.org"]
    a, b = (
        diff_policies(base, FirewallPolicy(allowed_hosts=values)) for values in (args, args[::-1])
    )
    assert a == b
    assert len(a.sha256) == 64 and a.sha256 in a.summary()
    assert json.loads(canonical_json(a))["is_escalation"]


@pytest.mark.parametrize("child_format", ["json", "toml"])
def test_mixed_chain(tmp_path, child_format):
    (tmp_path / "base.toml").write_text('max_total_cost=0.125\n[[rules]]\ntool="docs"\n')
    child = tmp_path / ("child." + child_format)
    child.write_text(
        '{"extends":"base.toml","max_total_cost":"0.100"}'
        if child_format == "json"
        else 'extends="base.toml"\nmax_total_cost=0.100\n'
    )
    leaf = tmp_path / "leaf.json"
    leaf.write_text(json.dumps({"extends": child.name, "max_total_cost": 1}))
    assert load_policy(child).max_total_cost == Decimal("0.100")
    with pytest.raises(PolicyEscalationError, match="max_total_cost") as error:
        load_policy(leaf)
    assert error.value.diff.is_escalation
    assert load_policy(leaf, allow_privilege_expansion=True).rules[0].tool == "docs"


@pytest.mark.parametrize(
    "value", [None, 7, [], "/abs.json", "C:rel.json", "\\other", "../outer.json"]
)
def test_inheritance_reference_boundary(tmp_path, value):
    entry = tmp_path / "dir"
    entry.mkdir()
    (tmp_path / "outer.json").write_text("{}")
    path = entry / "p.json"
    path.write_text(json.dumps({"extends": value}))
    with pytest.raises(ValueError):
        load_policy(path, allow_privilege_expansion=True)


def test_cycle_and_depth(tmp_path):
    def write(i, data):
        path = tmp_path / f"{i}.json"
        path.write_text(json.dumps(data))
        return path

    write(0, {})
    for i in range(1, 10):
        write(i, {"extends": f"{i - 1}.json"})
    assert load_policy(tmp_path / "8.json") == FirewallPolicy()
    with pytest.raises(ValueError, match="depth"):
        load_policy(tmp_path / "9.json")
    write(0, {"extends": "1.json"})
    with pytest.raises(ValueError, match="cycle"):
        load_policy(tmp_path / "1.json")


def test_linked_parent_must_stay_inside_entry_directory(tmp_path):
    bundle, other = tmp_path / "bundle", tmp_path / "other"
    bundle.mkdir()
    other.mkdir()
    link = bundle / "linked"
    try:
        link.symlink_to(other, target_is_directory=True)
    except OSError:
        if os.name != "nt":
            raise
        import _winapi

        _winapi.CreateJunction(str(other), str(link))
    (other / "base.json").write_text("{}")
    entry = bundle / "entry.toml"
    entry.write_text('extends = "linked/base.json"')
    with pytest.raises(ValueError, match="outside"):
        load_policy(entry, allow_privilege_expansion=True)


@pytest.mark.parametrize(
    "content", ["[]", '{"rules":null}', '{"x":1}', '{"rules":[],"rules":[]}', ""]
)
def test_malformed_document(tmp_path, content):
    path = tmp_path / "policy.json"
    path.write_text(content)
    with pytest.raises(ValueError):
        load_policy(path)
