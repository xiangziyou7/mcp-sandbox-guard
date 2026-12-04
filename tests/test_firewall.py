import os
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal

import pytest
from pydantic import ValidationError

from mcp_sandbox_guard import (
    Decision,
    FirewallPolicy,
    MCPPolicyFirewall,
    ToolPolicyRule,
    canonical_json,
    sha256_canonical,
)
from mcp_sandbox_guard.policy_firewall import ToolCallRequest
from mcp_sandbox_guard.redactor import MASK


def make(**config):
    return MCPPolicyFirewall(FirewallPolicy(rules=(ToolPolicyRule(tool="read"),), **config))


def call(firewall, **args):
    return firewall.check_call(ToolCallRequest(tool="read", arguments=args))


@pytest.mark.parametrize(
    "host",
    [
        "127.0.0.1",
        "127.4.3.2",
        "10.9.8.7",
        "169.254.169.254",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.0.1",
        "[::1]",
        "[fc00::1]",
        "[fd00::1]",
        "[fe80::1]",
        "[::ffff:127.0.0.1]",
        "0.0.0.0",
        "localhost",
        "name.localhost",
        "metadata.internal",
        "2130706433",
        "0177.0.0.1",
        "0x7f000001",
        "224.0.0.1",
    ],
)
def test_private_destinations_even_if_listed(host):
    fw = make(allowed_hosts=(host.strip("[]"),))
    assert "egress-policy" in call(fw, url="https://" + host).violations


@pytest.mark.parametrize(
    "url",
    [
        "http://example.org",
        "file:///sample",
        "https://x@example.org",
        "https://example.org:invalid",
        "https://example.org:0",
        "https://example.org.invalid",
        "https://example.org\\else",
        "https://exa\tmple.org",
        "//example.org",
        "https://[broken",
    ],
)
def test_invalid_origin(url):
    assert call(make(allowed_hosts=("example.org",)), url=url).decision == Decision.DENY


@pytest.mark.parametrize(
    "url",
    [
        "https://example.org",
        "https://EXAMPLE.org:443/a",
        "https://example.org./b?query=1",
        "https://example.org/#section",
    ],
)
def test_allowed_origin(url):
    assert call(make(allowed_hosts=("example.org",)), url=url).decision == Decision.ALLOW


@pytest.mark.parametrize(
    "path",
    [
        "../outer",
        "..\\outer",
        "a/../../outer",
        "a\\..\\..\\outer",
        "a\x00b",
        "private",
        "private/sub",
        "public/../private",
        "//host/share",
        "x:relative",
        "file:stream",
        "NUL.txt",
        "trailing.",
    ],
)
def test_blocked_paths(tmp_path, path):
    fw = make(allowed_roots=(str(tmp_path),), denied_paths=("private",))
    assert "path-policy" in call(fw, path=path).violations


@pytest.mark.parametrize("path", ["a", "./a", "a//b", "a/../b", "a\\b", "private-sibling"])
def test_allowed_paths(tmp_path, path):
    fw = make(allowed_roots=(str(tmp_path),), denied_paths=("private",))
    assert call(fw, path=path).decision == Decision.ALLOW


def test_link_escape(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    other = tmp_path / "outside"
    other.mkdir()
    link = root / "alias"
    try:
        link.symlink_to(other, target_is_directory=True)
    except OSError:
        if os.name != "nt":
            raise
        import _winapi

        _winapi.CreateJunction(str(other), str(link))
    assert "path-policy" in call(make(allowed_roots=(str(root),)), path="alias/new").violations


def test_default_and_required_fields():
    assert MCPPolicyFirewall().check_call(ToolCallRequest(tool="read")).decision == Decision.DENY
    fw = MCPPolicyFirewall(
        FirewallPolicy(rules=(ToolPolicyRule(tool="read", url_fields=("endpoint",)),))
    )
    assert call(fw, nested={"endpoint": "https://example.org"}).decision == Decision.DENY


def test_shell_tools_and_receipts():
    fw = MCPPolicyFirewall(FirewallPolicy(rules=(ToolPolicyRule(tool="exec_command"),)))
    for args, expected in [
        ({"cmd": "git status"}, Decision.ALLOW),
        ({"cmd": "sudo"}, Decision.DENY),
        ({}, Decision.DENY),
        ({"cmd": []}, Decision.DENY),
    ]:
        req = ToolCallRequest(tool="exec_command", arguments=args)
        receipt = fw.check_call(req)
        assert receipt.decision == expected
        assert receipt.request_sha256 == sha256_canonical(req)
        assert receipt == fw.check_call(req)


def test_secret_inputs_and_outputs():
    fw = make()
    req = call(fw, password="fixture")
    assert req.decision == Decision.DENY
    assert req.redacted_arguments == {"password": MASK}
    assert "fixture" not in canonical_json(req)
    assert fw.inspect_output({"value": '{"token":"fixture"}'}) == {
        "value": '{"token":"[REDACTED]"}'
    }


def test_budgets_atomic():
    fw = make(max_total_tokens=5, max_total_cost=Decimal("0.50"))
    req = ToolCallRequest(tool="read", tokens=1, cost=Decimal("0.10"))
    with ThreadPoolExecutor(max_workers=8) as pool:
        decisions = list(pool.map(fw.check_call, [req] * 16))
    assert sum(r.decision == Decision.ALLOW for r in decisions) == 5
    assert fw.check_call(ToolCallRequest(tool="read", cost=Decimal("0.01"))).violations == (
        "cost-budget",
    )


def test_sliding_rate_limit():
    now = [0.0]
    fw = MCPPolicyFirewall(
        FirewallPolicy(rules=(ToolPolicyRule(tool="read"),), max_calls_per_minute=1),
        clock=lambda: now[0],
    )
    assert call(fw).decision == Decision.ALLOW
    now[0] = 59.9
    assert call(fw).violations == ("rate-limit",)
    now[0] = 60
    assert call(fw).decision == Decision.ALLOW


def test_argument_bytes_and_models():
    fw = make(max_argument_bytes=5)
    assert call(fw, x="fixture").redacted_arguments == "[OMITTED]"
    assert call(fw).decision == Decision.ALLOW
    with pytest.raises(ValidationError):
        ToolCallRequest.model_validate({"tool": "read", "unknown": True})
    with pytest.raises(ValidationError):
        ToolCallRequest(tool="read", tokens=-1)
    assert sha256_canonical({"b": 2, "a": 1}) == sha256_canonical({"a": 1, "b": 2})


def test_named_field_preserves_schema_case(tmp_path):
    rule = ToolPolicyRule(tool="read", path_fields=("targetPath",))
    fw = MCPPolicyFirewall(FirewallPolicy(rules=(rule,), allowed_roots=(str(tmp_path),)))
    assert call(fw, targetPath="../outside").violations == ("path-policy",)


def test_default_allow_requires_a_rule():
    with pytest.raises(ValidationError):
        FirewallPolicy(default_decision=Decision.ALLOW)
