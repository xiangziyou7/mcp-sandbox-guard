import hashlib
import json
import pickle

import pytest
from pydantic import ValidationError

from mcp_sandbox_guard import (
    Decision,
    DeclassificationRule,
    FirewallPolicy,
    MCPJsonRpcGuard,
    MCPPolicyFirewall,
    TaintLabel,
    TaintPolicy,
    TaintTracker,
    ToolPolicyRule,
    canonical_json,
    export_otlp_audit_bundle,
    render_sarif_json,
)

BODY = "violet limestone"
REVIEW = DeclassificationRule(
    source_tool="reader",
    sink_tool="shell",
    justification="Reviewed the recorded command",
    call_id="first",
)


@pytest.mark.parametrize("label", list(TaintLabel))
@pytest.mark.parametrize(
    "tool,external,risky",
    [
        ("upload", True, False),
        ("mcp__net__http.post", True, False),
        ("mail.send_message", True, False),
        ("shell", False, True),
        ("fs.write_file", False, True),
        ("delegate", False, True),
        ("preview", False, False),
        ("lookup", False, False),
    ],
)
@pytest.mark.parametrize("copied", [False, True])
def test_source_sink_matrix(label, tool, external, risky, copied):
    tracker = TaintTracker(TaintPolicy(taint_sources={"reader": (label,)}))
    provenance = tracker.record_output("reader", "r1", BODY)
    arguments = {"nested": [{"fragment": BODY[2:10] if copied else "different"}]}
    if tool == "lookup":
        arguments["endpoint"] = "https://example.org"
        external = True
    result = tracker.check_sink(tool, arguments)
    should_block = (
        external and label in (TaintLabel.SECRET, TaintLabel.PII, TaintLabel.RESTRICTED_FS)
    ) or (copied and (risky or label != TaintLabel.UNTRUSTED_WEB))
    assert result.allowed == (not should_block)
    assert result.matched_labels == ((label,) if should_block else ())
    assert result.matched_provenance == (provenance if should_block else ())
    assert BODY not in canonical_json(result)


@pytest.mark.parametrize("container", ["value", "key", "list", "nested"])
@pytest.mark.parametrize("offset", range(len(BODY) - 7))
def test_every_eight_byte_window(container, offset):
    tracker = TaintTracker()
    tracker.record_output("read", "r1", {"token": BODY})
    fragment = "prefix " + BODY[offset : offset + 8] + " suffix"
    variants = {
        "value": {"k": fragment},
        "key": {fragment: 0},
        "list": {"k": [fragment]},
        "nested": {"k": [{"v": fragment}]},
    }
    assert tracker.check_sink("log", variants[container]).action == Decision.DENY
    assert tracker.check_sink("log", {"k": BODY[offset : offset + 7]}).allowed


@pytest.mark.parametrize("text", ["q", "ab", "abc", "vier", "short", "violet", "orchids"])
@pytest.mark.parametrize("wrap", ["key", "bearer", "quoted"])
def test_short_values_match_inside_longer_arguments(text, wrap):
    values = {
        "key": {"api_key": text},
        "bearer": "Bearer " + text,
        "quoted": 'token="' + text + '"',
    }
    tracker = TaintTracker()
    (p,) = tracker.record_output("read", "r1", values[wrap])
    assert p.label == TaintLabel.SECRET
    assert tracker.check_sink("echo", {"v": "prefix-" + text + "-suffix"}).matched_provenance == (
        p,
    )
    assert tracker.check_sink("echo", {"v": "11111111"}).allowed


@pytest.mark.parametrize(
    "path",
    [
        ".env",
        "project/.env.test",
        r"project\key.PEM",
        "id_rsa",
        "nested/id_ed25519",
        "private/example.key",
    ],
)
@pytest.mark.parametrize("field", ["path", "paths", "filename"])
def test_sensitive_read_path_detection(path, field):
    tracker = TaintTracker()
    (p,) = tracker.record_output(
        "local.read", "42", BODY, arguments={field: [path] if field == "paths" else path}
    )
    assert p.label == TaintLabel.RESTRICTED_FS and p.byte_span == (0, len(BODY))
    assert not tracker.check_sink("post", {}).allowed


@pytest.mark.parametrize(
    "source,sink,call,approved",
    [
        ("reader", "shell", "first", True),
        ("Reader", "shell", "first", False),
        ("reader", "fs.write", "first", False),
        ("reader", "shell", "second", False),
    ],
)
@pytest.mark.parametrize("other_label", [None, TaintLabel.SECRET, TaintLabel.PII])
def test_review_is_scoped_and_preserves_other_denials(source, sink, call, approved, other_label):
    tracker = TaintTracker(TaintPolicy(declassifications=(REVIEW,)))
    labels = [TaintLabel.UNTRUSTED_WEB]
    if other_label:
        labels.append(other_label)
    tracker.record_output(source, call, BODY, labels=labels)
    result = tracker.check_sink(sink, {"v": BODY})
    assert result.allowed == (approved and other_label is None)
    assert result.declassifications == ((REVIEW,) if approved else ())
    sarif = json.loads(render_sarif_json(result))["runs"][0]["results"][0]
    assert sarif["level"] == ("note" if result.allowed else "error")
    audit = canonical_json(
        export_otlp_audit_bundle([result], start_time_unix_nano=0, end_time_unix_nano=1)
    )
    assert ("Reviewed the recorded command" in audit) == approved
    assert all(p.token_digest in audit for p in result.matched_provenance)
    assert BODY not in audit


@pytest.mark.parametrize("bad", ["", " ", "\t\n"])
def test_review_requires_justification(bad):
    with pytest.raises(ValidationError):
        DeclassificationRule(source_tool="read", sink_tool="shell", justification=bad)


@pytest.mark.parametrize(
    "kind", [TaintLabel.SECRET, TaintLabel.PII, TaintLabel.INTERNAL_REPO, TaintLabel.RESTRICTED_FS]
)
def test_review_cannot_release_sensitive_label(kind):
    with pytest.raises(ValidationError):
        DeclassificationRule(label=kind, source_tool="read", sink_tool="shell", justification="ok")


@pytest.mark.parametrize("structured", [False, True])
def test_provenance_spans_follow_wire_offsets_and_utf8(structured):
    text = 'é "π" token="短文"'
    payload = {"z": [text], "a": "é"} if structured else text
    tracker = TaintTracker()
    (p,) = tracker.record_output("read", "r1", payload)
    start, end = p.byte_span
    wire = canonical_json(payload).encode() if structured else text.encode()
    assert wire[start:end] == (
        canonical_json("短文")[1:-1].encode() if structured else "短文".encode()
    )
    assert tracker.check_sink("preview", {"v": "短文"}).matched_provenance == (p,)
    assert tracker.record_output("read", "r1", payload) == (p,)
    assert tracker.record_output("read", "r2", payload)[0].token_digest != p.token_digest


def test_detected_email_and_pem_have_session_provenance():
    tracker = TaintTracker()
    address = "sample@example.org"
    header = "-----BEGIN " + "PRIVATE KEY-----"
    data = header + "\nfixture\n-----END " + "PRIVATE KEY-----"
    rows = tracker.record_output("read", "r1", [address, data])
    assert {p.label for p in rows} == {TaintLabel.PII, TaintLabel.SECRET}
    result = tracker.check_sink("network", {})
    assert result.matched_provenance == rows
    assert address not in canonical_json(result) and header not in canonical_json(result)


def test_capacity_exhaustion_fails_closed():
    tracker = TaintTracker()
    text = "".join(hashlib.sha256(str(i).encode()).hexdigest() for i in range(1100))
    tracker.record_output("read", "1", text, labels=[TaintLabel.INTERNAL_REPO])
    assert tracker.check_sink("preview", {}).reason == "taint-capacity"
    assert not tracker.check_sink("preview", {}).allowed


def test_header_secret_is_tracked_without_scheme_or_plaintext_storage():
    tracker = TaintTracker()
    tracker.record_output("read", "r1", "Authorization: Bearer short")
    assert not tracker.check_sink("preview", {"value": "short"}).allowed
    assert b"short" not in pickle.dumps(tracker)


def test_data_in_external_object_key_is_tracked():
    tracker = TaintTracker()
    tracker.record_output("web.fetch", "r1", {"git status": True})
    assert not tracker.check_sink("shell", {"command": "git status"}).allowed


def test_custom_file_adapter_and_audit_callback():
    from mcp_sandbox_guard import FirewallToolCallRequest as ToolCallRequest

    firewall = MCPPolicyFirewall(
        FirewallPolicy(rules=(ToolPolicyRule(tool="read", path_fields=("item",)),))
    )
    audit = []
    tracker = TaintTracker(audit=audit.append)
    firewall.record_output(
        tracker, ToolCallRequest(tool="read", arguments={"item": "nested/.env"}), "r1", "opaque"
    )
    result = tracker.check_sink("web_search", {})
    assert audit == [result] and result.matched_labels == (TaintLabel.RESTRICTED_FS,)
    assert not result.allowed


def test_audit_failure_stops_rpc_dispatch_without_echoing_callback_exception():
    def audit(flow):
        raise RuntimeError("private diagnostic")

    firewall = MCPPolicyFirewall(FirewallPolicy(rules=(ToolPolicyRule(tool="preview"),)))
    guard = MCPJsonRpcGuard(firewall, taint_tracker=TaintTracker(audit=audit))
    dispatched = []
    response = guard.handle(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "preview", "arguments": {}},
        },
        lambda name, args: dispatched.append(name),
    )
    assert not dispatched and response["error"]["code"] == -32603
    assert "private diagnostic" not in canonical_json(response)


def test_live_guard_checks_before_dispatch_and_budget_reservation():
    policy = FirewallPolicy(
        rules=tuple(ToolPolicyRule(tool=t) for t in ("read", "upload", "list")),
        max_calls_per_minute=2,
    )
    guard = MCPJsonRpcGuard(MCPPolicyFirewall(policy), taint_tracker=TaintTracker())
    dispatched = []

    def handler(name, args):
        dispatched.append(name)
        return {"password": BODY}

    def call(name):
        return guard.handle(
            {
                "jsonrpc": "2.0",
                "method": "tools/call",
                "id": len(dispatched),
                "params": {"name": name, "arguments": {}},
            },
            handler,
        )

    assert BODY not in canonical_json(call("read"))
    assert call("upload")["error"]["data"]["receipt"]["violations"] == ["taint-flow"]
    assert "result" in call("list")
    assert dispatched == ["read", "list"]
