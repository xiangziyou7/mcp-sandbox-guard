import hashlib
import json
import socket
from dataclasses import FrozenInstanceError, asdict

import pytest

from mcp_sandbox_guard import (
    EgressPolicy,
    canonical_json,
    evaluate_egress_url,
    export_artifact_schemas,
    write_schema_bundle,
)
from mcp_sandbox_guard.cli import msg_main

OPEN = EgressPolicy(default_action="allow")
DOCS = EgressPolicy(allowed_domains=("example.com",), denied_domains=("admin.example.com",))


@pytest.mark.parametrize(
    ("address", "reason"),
    [
        ("127.0.0.0", "loopback"),
        ("127.255.255.255", "loopback"),
        ("::1", "loopback"),
        ("10.0.0.0", "private_ip"),
        ("10.255.255.255", "private_ip"),
        ("172.16.0.0", "private_ip"),
        ("172.31.255.255", "private_ip"),
        ("192.168.0.0", "private_ip"),
        ("192.168.255.255", "private_ip"),
        ("169.254.0.0", "link_local"),
        ("169.254.255.255", "link_local"),
        ("fe80::", "link_local"),
        ("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "link_local"),
        ("fd00:ec2::254", "link_local"),
        ("fd01::2", "private_ip"),
        ("::ffff:127.0.0.1", "ipv4_mapped"),
        ("::ffff:169.254.169.254", "ipv4_mapped"),
        ("::ffff:0808:0808", "ipv4_mapped"),
        ("::", "private_ip"),
        ("0.0.0.0", "private_ip"),
    ],
)
@pytest.mark.parametrize("supplied", [False, True])
def test_blocked_addresses(address, reason, supplied):
    if supplied:
        verdict = evaluate_egress_url(
            "https://api.example.com", DOCS, resolved_ips=("8.8.8.8", address)
        )
    else:
        host = f"[{address}]" if ":" in address else address
        verdict = evaluate_egress_url("https://" + host, OPEN)
    assert not verdict.allowed and verdict.reason_codes == (reason,)


@pytest.mark.parametrize(
    "host",
    [
        "2130706433",
        "0x7f000001",
        "0X7F000001.",
        "0177.0.0.1",
        "127.1",
        "127.0.1",
        "0x7f.1",
        "1.000.0.1",
        "4294967296",
        "08.08.08.08",
        "0",
        "123.456.789.999",
    ],
)
def test_numeric_hosts(host):
    verdict = evaluate_egress_url("https://" + host, OPEN)
    assert not verdict.allowed and verdict.reason_codes == ("noncanonical_ipv4",)


@pytest.mark.parametrize(
    "host",
    [
        "example.com",
        "EXAMPLE.COM.",
        "one.two.Example.Com",
        "service-2.example.com",
        "xn--bcher-kva.example.com",
    ],
)
@pytest.mark.parametrize("suffix", ["", ":443", "/docs?q=localhost#read", ":443/v1/%E7%94%B2"])
def test_allowed_domain(host, suffix):
    verdict = evaluate_egress_url("HTTPS://" + host + suffix, DOCS)
    assert verdict.allowed and verdict.reason_codes == ("allowed",)
    assert (verdict.normalized_host, verdict.scheme, verdict.port) == (
        host.lower().removesuffix("."),
        "https",
        443,
    )


@pytest.mark.parametrize(
    ("host", "reason"),
    [
        ("evil-example.com", "domain_not_allowed"),
        ("sampleexample.com", "domain_not_allowed"),
        ("example.com.other", "domain_not_allowed"),
        ("admin.example.com", "domain_denied"),
        ("sub.ADMIN.Example.COM.", "domain_denied"),
        ("localhost", "loopback"),
        ("one.localhost", "loopback"),
        ("bücher.example.com", "non_ascii_host"),
        ("\u212a.example.com", "non_ascii_host"),
    ],
)
def test_domain_denials(host, reason):
    verdict = evaluate_egress_url("https://" + host, DOCS)
    assert not verdict.allowed and reason in verdict.reason_codes


@pytest.mark.parametrize(
    "url",
    [
        "",
        "/docs",
        "//example.com",
        "https:example.com",
        "https:///docs",
        "https://example.com:",
        "https://example.com:bad",
        "https://example.com:65536",
        "https://example.com:-1",
        "https://example.com:0",
        "https://example.com。/",
        "https://example.com../",
        "https://.example.com",
        "https://-doc.example.com",
        "https://abc-.example.com",
        "https://foo..example.com",
        "https://example%2ecom",
        "https://example.com\\@other.test",
        "https://example.com\\docs",
        "https://example.com\n",
        " https://example.com",
        "https://exa\tmple.com",
        "https://user@example.com",
        "https://@example.com",
        "https://example.com@other.test",
        "https://[::1",
        "https://[8.8.8.8]",
        "https://[2606:4700::1111]suffix:443/",
        "https://[v1.example.com]",
        "https://[fe80::1%25adapter]/",
        "https://2001:db8::1/",
        "file:///etc/hosts",
        "http://example.com:443",
        "https://example.com:80",
    ],
)
def test_malformed_or_disallowed_even_with_allow_fallback(url):
    assert not evaluate_egress_url(url, OPEN).allowed


@pytest.mark.parametrize(
    "address", ["", "other.test", "127.1", "0x08", "0177.0.0.1", "[::1]", "fe80::1%dev", " 8.8.8.8"]
)
def test_invalid_supplied_address(address):
    verdict = evaluate_egress_url("https://example.com", DOCS, resolved_ips=("8.8.8.8", address))
    assert not verdict.allowed and verdict.reason_codes == ("invalid_resolved_ip",)


def test_offline_and_stable_reason_order(monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("unexpected network operation")

    for name in ("getaddrinfo", "gethostbyname", "socket", "create_connection"):
        monkeypatch.setattr(socket, name, unexpected)
    addresses = ("127.0.0.1", "169.254.0.1", "10.0.0.1", "127.0.0.1")
    url = "http://name@example.com:80/"
    decision = evaluate_egress_url(url, DOCS, resolved_ips=addresses)
    assert decision == evaluate_egress_url(url, DOCS, resolved_ips=addresses[::-1])
    assert decision.reason_codes == (
        "link_local",
        "loopback",
        "port_denied",
        "private_ip",
        "scheme_denied",
        "userinfo",
    )
    assert evaluate_egress_url("https://example.com", DOCS).allowed
    assert evaluate_egress_url(
        "https://example.com", DOCS, resolved_ips=("1.1.1.1", "8.8.8.8")
    ).allowed


def test_fallback_deny_and_denied_domain_precedence():
    url = "https://example.com"
    assert not evaluate_egress_url(url, EgressPolicy()).allowed
    for action in ("deny", "allow"):
        policy = EgressPolicy(
            default_action=action,
            allowed_domains=("example.com",),
            denied_domains=("EXAMPLE.COM.",),
        )
        assert evaluate_egress_url(url, policy).reason_codes == ("domain_denied",)


def test_url_length_inclusive():
    url = "https://example.com"
    policy = EgressPolicy(default_action="allow", max_url_length=len(url))
    assert evaluate_egress_url(url, policy).allowed
    assert evaluate_egress_url(url + "/", policy).reason_codes == ("url_too_long",)


@pytest.mark.parametrize(
    ("url", "kwargs"),
    [
        ("https://10.0.0.1", {"block_private_ips": False}),
        ("https://[::1]", {"block_private_ips": False}),
        ("https://[fe80::2]", {"block_link_local": False}),
        ("https://u@example.com", {"block_userinfo_in_url": False}),
        ("https://bücher.example.com", {"block_non_ascii_host": False}),
        ("http://example.com", {"allowed_schemes": ("http",), "allowed_ports": (80,)}),
        ("https://example.com:8443", {"allowed_ports": (8443,)}),
    ],
)
def test_policy_exception(url, kwargs):
    assert evaluate_egress_url(url, EgressPolicy(default_action="allow", **kwargs)).allowed


def test_unicode_policy_domain_and_ipv6_canonical_literal():
    policy = EgressPolicy(
        block_non_ascii_host=False,
        allowed_domains=("BÜCHER.example.com.", "2606:4700:0:0:0:0:0:1111"),
    )
    unicode_result = evaluate_egress_url("https://bücher.example.com", policy)
    assert unicode_result.allowed and unicode_result.normalized_host == "xn--bcher-kva.example.com"
    literal = evaluate_egress_url("https://[2606:4700::1111]", policy)
    assert literal.allowed and literal.normalized_host == "2606:4700::1111"


def test_decision_checksum_and_schema_export(tmp_path):
    decision = evaluate_egress_url("https://Example.com./", DOCS)
    payload = asdict(decision)
    checksum = payload.pop("decision_sha256")
    assert hashlib.sha256(canonical_json(payload).encode("ascii")).hexdigest() == checksum
    assert decision == evaluate_egress_url(decision.url, DOCS)
    with pytest.raises(FrozenInstanceError):
        decision.allowed = False
    with pytest.raises(FrozenInstanceError):
        DOCS.default_action = "allow"
    old = export_artifact_schemas("1.1.0")
    new = export_artifact_schemas("1.2.0")
    assert len(new) == 12 and new.keys() - old.keys() == {"sanitization_report", "egress_decision"}
    assert all(new[name] == old[name] for name in old)
    assert set(asdict(decision)) == set(new["egress_decision"]["required"])
    index = write_schema_bundle(tmp_path, "1.2.0")
    assert (
        msg_main(["export-schemas", "--out-dir", str(tmp_path), "--artifact-version", "1.2.0"]) == 0
    )
    assert json.loads((tmp_path / "index.json").read_bytes()) == index
    for filename, expected in index["schemas"].items():
        assert hashlib.sha256((tmp_path / filename).read_bytes()).hexdigest() == expected
    for name in new.keys() - old.keys():
        assert new[name]["$id"] == "urn:mcp-sandbox-guard:1.2.0:" + name
        assert new[name]["$schema"] == "https://json-schema.org/draft/2020-12/schema"


@pytest.mark.parametrize("resolved", [(), ("8.8.8.8",), ("8.8.8.8", "10.0.0.1")])
def test_cli_api_parity(resolved, tmp_path, capsys):
    src = tmp_path / "policy.json"
    src.write_text(canonical_json(DOCS), encoding="ascii")
    url = "https://docs.example.com"
    args = ["check-egress", "--url", url, "--policy", str(src)]
    for addr in resolved:
        args.extend(["--resolved-ip", addr])
    decision = evaluate_egress_url(url, DOCS, resolved_ips=resolved)
    expected = canonical_json(decision) + "\n"
    assert msg_main(args) == int(not decision.allowed)
    assert capsys.readouterr().out == expected
    out = tmp_path / "decision.json"
    assert msg_main([*args, "--out", str(out)]) == int(not decision.allowed)
    assert out.read_bytes() == expected.encode("ascii")


@pytest.mark.parametrize(
    "policy",
    [
        '{"allowed_domains":"example.com"}',
        '{"unknown":true}',
        '{"block_private_ips":"false"}',
        '{"default_action":"pass"}',
        '{"allowed_ports":[true]}',
        '{"allowed_ports":[65536]}',
        '{"max_url_length":0}',
        "{",
        "[]",
    ],
)
def test_cli_policy_errors(policy, tmp_path, capsys):
    out = tmp_path / "decision.json"
    assert (
        msg_main(
            ["check-egress", "--url", "https://example.com", "--policy", policy, "--out", str(out)]
        )
        == 2
    )
    assert not out.exists() and not capsys.readouterr().out


def test_cli_default_deny(capsys):
    assert msg_main(["check-egress", "--url", "https://example.com"]) == 1
    assert json.loads(capsys.readouterr().out)["allowed"] is False
