import io
import json

import pytest

from mcp_sandbox_guard import (
    Decision,
    FailClosedRedactor,
    FirewallPolicy,
    MCPJsonRpcGuard,
    MCPPolicyFirewall,
    RedactionPolicy,
    ToolPolicyRule,
    canonical_json,
    guard_ndjson_stream,
)


def frame(name="read", **arguments):
    return {
        "id": 9,
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }


def firewall(**policy):
    return MCPPolicyFirewall(
        FirewallPolicy(
            rules=(
                ToolPolicyRule(tool="read"),
                ToolPolicyRule(tool="review", decision=Decision.ASK),
            ),
            **policy,
        ),
        redactor=FailClosedRedactor(RedactionPolicy(extra_secrets=("opaque-fixture",))),
    )


def unauthorized(*_):
    pytest.fail("backend received an unauthorized frame")


@pytest.mark.parametrize("source", ["read", "review", "tools/list"])
@pytest.mark.parametrize("shape", ["text", "json", "resource", "structured", "list"])
@pytest.mark.parametrize(
    "secret",
    [
        "Bearer fixturetext",
        "password='fixturetext",
        "https://user:fixturetext@example.org/",
        '{"api_key":"fixturetext"}',
        "opaque-fixture",
        "-----BEGIN " + "PRIVATE KEY-----\nfixturetext\n",
    ],
)
def test_response_scrubbing(source, shape, secret):
    fw = firewall()
    guard = MCPJsonRpcGuard(fw, approval_callback=lambda _: True)
    request = (
        frame(source) if source != "tools/list" else {"method": source, "id": 9, "jsonrpc": "2.0"}
    )
    payload = {
        "text": {"content": [{"type": "text", "text": secret}]},
        "json": {"content": [{"type": "json", "json": {"data": secret}}]},
        "resource": {"content": [{"type": "resource", "resource": {"text": secret}}]},
        "structured": {"structuredContent": {"fields": [{secret: secret}]}},
        "list": [secret, {"label": secret}],
    }[shape]
    response = guard.handle(request, lambda name, _: payload)
    assert response["id"] == 9 and response["jsonrpc"] == "2.0"
    assert response["result"] == fw.inspect_output(payload)
    assert "fixturetext" not in canonical_json(response)
    assert "opaque-fixture" not in canonical_json(response)
    fw.redactor.assert_redacted(response)


@pytest.mark.parametrize(
    "field,value",
    [
        ("jsonrpc", None),
        ("jsonrpc", 2),
        ("jsonrpc", "1.0"),
        ("method", 0),
        ("method", ""),
        ("method", None),
        ("id", []),
        ("id", {}),
        ("id", False),
        ("id", 1.5),
        ("id", "Bearer fixture"),
        ("result", {}),
        ("error", {}),
        ("params", []),
        ("params", None),
        ("params", {"name": "read"}),
        ("params", {"arguments": {}}),
        ("params", {"name": "", "arguments": {}}),
        ("params", {"name": 1, "arguments": {}}),
        ("params", {"name": "read", "arguments": []}),
        ("params", {"name": "read", "arguments": None}),
    ],
)
def test_invalid_frame_does_not_reserve_quota(field, value):
    guard = MCPJsonRpcGuard(firewall(max_calls_per_minute=1))
    request = {**frame(), field: value}
    response = guard.handle(request, unauthorized)
    assert response["error"]["code"] == (-32602 if field == "params" else -32600)
    assert "fixture" not in canonical_json(response)
    assert "result" in guard.handle(frame())


@pytest.mark.parametrize("request_frame", [None, [], "text", {}, {"jsonrpc": "2.0"}, 12])
def test_invalid_request_shape(request_frame):
    assert MCPJsonRpcGuard().handle(request_frame, unauthorized)["error"]["code"] == -32600


@pytest.mark.parametrize("name,code", [("unlisted", -32001), ("review", -32002)])
def test_blocked_dispatch(name, code):
    guard = MCPJsonRpcGuard(firewall(max_calls_per_minute=1))
    response = guard.handle(frame(name), unauthorized)
    assert response["error"]["code"] == code
    assert response["error"]["data"]["receipt"]["decision"] == ("deny" if code == -32001 else "ask")
    assert "result" in guard.handle(frame())


@pytest.mark.parametrize("approved", [1, "yes", [], None, False])
def test_requires_literal_host_approval(approved):
    guard = MCPJsonRpcGuard(firewall(), approval_callback=lambda _: approved)
    assert guard.handle(frame("review"), unauthorized)["error"]["code"] == -32002


def test_approval_rechecks_budget():
    guard = MCPJsonRpcGuard(firewall(max_calls_per_minute=1), approval_callback=lambda _: True)
    assert "result" in guard.handle(frame("review"))
    assert guard.handle(frame("review"), unauthorized)["error"]["data"]["receipt"][
        "violations"
    ] == ["rate-limit"]


@pytest.mark.parametrize("name", ["initialize", "notifications/initialized", "ping", "tools/list"])
def test_lifecycle_allowlist_and_notifications(name):
    call = {"method": name, "jsonrpc": "2.0", "params": {"value": 1}}
    seen = []
    guard = MCPJsonRpcGuard()
    assert guard.handle(call, lambda *args: seen.append(args)) is None
    assert seen == [(name, {"value": 1})]
    assert "result" in guard.handle({**call, "id": 10})
    assert (
        MCPJsonRpcGuard(passthrough_methods=()).handle({**call, "id": 1}, unauthorized)["error"][
            "code"
        ]
        == -32601
    )


def test_passthrough_cannot_override_tool_policy():
    assert (
        MCPJsonRpcGuard(passthrough_methods=["tools/call"]).handle(frame(), unauthorized)["error"][
            "code"
        ]
        == -32001
    )


def test_error_redaction_and_host_exception():
    guard = MCPJsonRpcGuard(firewall())
    response = guard.handle(frame(password="private-fixture"), unauthorized)
    assert "private-fixture" not in canonical_json(response)

    def broken(*_):
        raise RuntimeError("private-fixture")

    response = guard.handle(frame(), broken)
    assert response["error"]["code"] == -32603 and "private-fixture" not in canonical_json(response)


@pytest.mark.parametrize("line", [b"{", b"[]", b"\xff", b'{"id":1,"id":2}', b"NaN", b"null"])
def test_bad_record_resynchronizes(line):
    records = list(guard_ndjson_stream([line, json.dumps(frame())], firewall=firewall()))
    assert [(r.line, r.status) for r in records] == [(1, "invalid"), (2, "allow")]
    assert records[1].receipt.decision == Decision.ALLOW


@pytest.mark.parametrize(
    "wrap", [io.BytesIO, lambda b: io.StringIO(b.decode()), lambda b: b.splitlines(True)]
)
def test_capped_stream_recovery(wrap):
    valid = canonical_json(frame()).encode() + b"\n"
    records = list(
        MCPJsonRpcGuard(firewall(max_calls_per_minute=1)).guard_ndjson_stream(
            wrap(b"a" * 10000 + b"\n" + valid), max_line_bytes=len(valid)
        )
    )
    assert [r.status for r in records] == ["invalid", "allow"]
    assert records[1].line == 2


def test_deep_payloads_observe_the_enclosing_response_depth():
    guard = MCPJsonRpcGuard(firewall())
    nested = {"password": "private-fixture"}
    for _ in range(30):
        nested = {"nested": nested}
    response = guard.handle(frame(), lambda *_: nested)
    assert "result" in response and "[OMITTED]" in canonical_json(response)
    guard.firewall.redactor.assert_redacted(response)
    denial = guard.handle(frame(value=nested), unauthorized)
    assert denial["error"]["code"] == -32001
    assert "private-fixture" not in canonical_json(denial)


def test_unicode_cap_uses_bytes():
    raw = json.dumps(frame(text="\u00e9"), ensure_ascii=False)
    guard = MCPJsonRpcGuard(firewall())
    assert next(guard.guard_ndjson_stream([raw], max_line_bytes=len(raw))).status == "invalid"
    assert (
        next(guard.guard_ndjson_stream([raw], max_line_bytes=len(raw.encode()))).status == "allow"
    )
