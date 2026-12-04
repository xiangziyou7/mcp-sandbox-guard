"""Black-box contract tests for ASK approvals and process-local replay accounting."""

import hashlib
import hmac
import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError
from threading import Barrier
from types import MappingProxyType

import pytest
from pydantic import ValidationError

from mcp_sandbox_guard.ask_approval import (
    ApprovalEnvelope,
    ApprovalFinding,
    ApprovalQuorumPolicy,
    ApprovalSignature,
    ApprovalVerificationResult,
    ApproverKey,
    SingleUseNonceRegistry,
    ToolCallRequest,
    arguments_sha256,
    create_approval_envelope,
    sign_approval_envelope,
    verify_ask_approval,
)

ALICE = ApproverKey("alice-key", "alice", "review", b"alice-test-secret!")
BOB = ApproverKey("bob-key", "bob", "ops", b"bob-test-secret!!")
CARA = ApproverKey("cara-key", "cara", "review", b"cara-test-secret!")
TRUSTED = MappingProxyType({k.key_id: k for k in (ALICE, BOB, CARA)})
ARGUMENTS_DIGEST = "b12ace703ef08cbc0e708c7293ca33b3984e3f9c89d8a2e80a4b0cad348e7b1f"
SIGNATURE_VECTOR = "f4536ec8d0fb470be379ba5cda889d1945e4bdf9b29bc0b0d841880b61fc329d"


def wire(value):
    return json.dumps(
        value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False
    ).encode("ascii")


def call(**updates):
    fields = {
        "session_id": "session-1",
        "tool_name": "catalog.lookup",
        "policy_sha256": "a" * 64,
        "arguments": {"count": 1, "meta": {"mode": "read", "tags": ["x", "y"]}},
    }
    return ToolCallRequest.model_validate(fields | updates)


def unsigned(request=None, **updates):
    fields = {
        "approval_id": "approval-1",
        "nonce": "nonce-0001",
        "issued_at_s": 100,
        "expires_at_s": 160,
        "reason": "Révision",
    }
    return create_approval_envelope(request or call(), **(fields | updates))


def signed(envelope=None, key=ALICE, at=105):
    return sign_approval_envelope(envelope or unsigned(), key, signed_at_s=at)


def verify(envelope, *, request=None, keys=TRUSTED, policy=None, now=110, registry=None):
    return verify_ask_approval(
        request or call(),
        envelope,
        keys,
        policy=policy or ApprovalQuorumPolicy(),
        now_s=now,
        nonce_registry=registry,
    )


def denied(result, *codes):
    assert result.approved is False
    assert set(codes) <= {finding.code for finding in result.findings}


def race(operation, workers=12):
    barrier = Barrier(workers)

    def contender(index):
        barrier.wait(timeout=10)
        return operation(index)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(contender, range(workers)))


def test_one_approval_then_replay():
    registry = SingleUseNonceRegistry()
    envelope = signed()
    first = verify(envelope, registry=registry)
    assert first.approved and first.approval_id == envelope.approval_id
    assert first.verified_approvers == ("alice",)
    assert first.verified_roles == ("review",)
    assert first.findings == ()
    denied(verify(envelope, registry=registry), "NONCE_REPLAYED")
    assert registry.is_consumed(envelope.nonce, session_id=envelope.session_id)


@pytest.mark.parametrize("order", [(ALICE, BOB), (BOB, ALICE), (CARA, BOB)])
def test_two_of_three_distinct_roles_then_replay(order):
    registry = SingleUseNonceRegistry()
    policy = ApprovalQuorumPolicy(min_approvals=2, required_roles=("ops", "review"))
    envelope = signed(signed(key=order[0]), order[1])
    result = verify(envelope, policy=policy, registry=registry)
    assert result.approved
    assert result.verified_approvers == tuple(sorted(k.approver_id for k in order))
    assert result.verified_roles == ("ops", "review")
    denied(verify(envelope, policy=policy, registry=registry), "NONCE_REPLAYED")


def test_policy_defaults():
    policy = ApprovalQuorumPolicy()
    assert policy.model_dump() == {
        "min_approvals": 1,
        "required_roles": (),
        "allowed_roles": (),
        "max_ttl_s": 300,
        "revoked_key_ids": (),
        "revoked_approver_ids": (),
        "require_policy_sha256": True,
    }


@pytest.mark.parametrize("field", ["min_approvals", "max_ttl_s"])
@pytest.mark.parametrize("bad", [-1, 0, True, 2.0, "2"])
def test_policy_limits_are_positive_strict_integers(field, bad):
    with pytest.raises(ValidationError):
        ApprovalQuorumPolicy.model_validate({field: bad})


def test_unknown_policy_field_rejected():
    with pytest.raises(ValidationError):
        ApprovalQuorumPolicy.model_validate({"approvals": 2})


@pytest.mark.parametrize("field", ["key_id", "approver_id", "role"])
@pytest.mark.parametrize("value", ["", "   ", " a", "a\t", None, 1])
def test_key_identity_requires_stripped_strings(field, value):
    fields = {"key_id": "id", "approver_id": "person", "role": "review", "secret": ALICE.secret}
    with pytest.raises(ValueError):
        ApproverKey(**(fields | {field: value}))


@pytest.mark.parametrize("value", [None, "abcdefghijklmnop", b"", b"x" * 15, bytearray(16)])
def test_key_secret_type_and_minimum_length(value):
    with pytest.raises(ValueError):
        ApproverKey("key", "person", "review", value)


def test_key_accepts_sixteen_binary_bytes():
    key = ApproverKey("key", "person", "review", bytes(range(16)))
    assert verify(signed(key=key), keys={key.key_id: key}).approved


@pytest.mark.parametrize("render", [repr, str])
def test_key_redacts_secret(render):
    rendered = render(ALICE)
    for sensitive in (ALICE.secret.decode(), ALICE.secret.hex(), "test-secret"):
        assert sensitive not in rendered


def test_key_is_frozen_and_slotted():
    assert not hasattr(ALICE, "__dict__")
    with pytest.raises(FrozenInstanceError):
        ALICE.role = "owner"


@pytest.mark.parametrize("field", ["session_id", "tool_name"])
def test_request_requires_nonempty_binding(field):
    with pytest.raises(ValidationError):
        call(**{field: ""})


@pytest.mark.parametrize("digest", ["A" * 64, "a" * 63, "0" * 65, "g" * 64, "0" * 64 + "\n"])
def test_request_hash_format(digest):
    with pytest.raises(ValidationError):
        call(policy_sha256=digest)


def test_arguments_hash_matches_external_vector():
    assert arguments_sha256(MappingProxyType(call().arguments)) == ARGUMENTS_DIGEST


def test_arguments_hash_ignores_mapping_order_at_each_depth():
    reordered = {"meta": {"tags": ["x", "y"], "mode": "read"}, "count": 1}
    assert verify(signed(), request=call(arguments=reordered)).approved


@pytest.mark.parametrize("value", [float("inf"), float("-inf"), float("nan")])
def test_nonfinite_arguments_have_no_canonical_digest(value):
    with pytest.raises(ValueError):
        arguments_sha256({"nested": [value]})


@pytest.mark.parametrize("a,b", [(1, True), (0, False), (1, 1.0), ("1", 1), (None, False)])
def test_json_distinctions_survive_argument_binding(a, b):
    original = call(arguments={"v": a})
    envelope = signed(unsigned(original))
    denied(verify(envelope, request=call(arguments={"v": b})), "ARGUMENTS_MISMATCH")


def test_creation_binds_fields_and_starts_unsigned():
    request = call()
    envelope = unsigned(request)
    assert envelope.arguments_sha256 == ARGUMENTS_DIGEST
    assert envelope.policy_sha256 == request.policy_sha256
    assert envelope.session_id == request.session_id and envelope.tool_name == request.tool_name
    assert (envelope.reason, envelope.nonce, envelope.approval_id) == (
        "Révision",
        "nonce-0001",
        "approval-1",
    )
    assert (envelope.issued_at_s, envelope.expires_at_s, envelope.signatures) == (100, 160, ())


@pytest.mark.parametrize("expires", [100, 99])
def test_creation_requires_positive_lifetime(expires):
    with pytest.raises(ValueError):
        unsigned(expires_at_s=expires)


def test_shortest_nonce_accepted():
    assert verify(signed(unsigned(nonce="12345678"))).approved


def test_unsigned_approval_fails_quorum():
    result = verify(unsigned())
    denied(result, "QUORUM_NOT_MET")
    assert result.verified_approvers == result.verified_roles == ()


def test_signing_matches_external_hmac_vector():
    assert signed().signatures[0].signature_hex == SIGNATURE_VECTOR


def test_accept_external_signature_in_wire_mapping():
    raw = unsigned().model_dump(mode="json")
    raw["signatures"] = [
        {
            "key_id": "alice-key",
            "approver_id": "alice",
            "role": "review",
            "signed_at_s": 105,
            "signature_hex": SIGNATURE_VECTOR,
        }
    ]
    assert verify(MappingProxyType(raw)).approved


def test_signing_appends_without_changing_previous_envelopes():
    original = unsigned()
    first = signed(original)
    second = signed(first, BOB)
    assert original.signatures == ()
    assert len(first.signatures) == 1
    assert second.signatures[:-1] == first.signatures
    assert second.signatures[-1].key_id == BOB.key_id


@pytest.mark.parametrize("timestamp", [99, 160, 161])
def test_signing_refuses_time_outside_window(timestamp):
    with pytest.raises(ValueError):
        signed(at=timestamp)


@pytest.mark.parametrize("at", [100, 159])
def test_signature_time_endpoints_inside_window(at):
    assert verify(signed(at=at), now=at).approved


def test_signing_refuses_second_key_for_same_person():
    rotated = ApproverKey("alice-new", ALICE.approver_id, "ops", BOB.secret)
    with pytest.raises(ValueError):
        signed(signed(), rotated)


def test_value_changed_after_signing():
    request = call()
    envelope = signed(unsigned(request))
    request.arguments["count"] = 2
    denied(verify(envelope, request=request), "ARGUMENTS_MISMATCH")


def test_extra_argument_after_signing():
    request = call()
    envelope = signed(unsigned(request))
    request.arguments["extra"] = None
    denied(verify(envelope, request=request), "ARGUMENTS_MISMATCH")


@pytest.mark.parametrize("edit", ["rename-key", "reorder-list", "change-mode"])
def test_nested_argument_substitution(edit):
    request = call()
    envelope = signed(unsigned(request))
    meta = request.arguments["meta"]
    if edit == "rename-key":
        meta["renamed"] = meta.pop("tags")
    elif edit == "reorder-list":
        meta["tags"].reverse()
    else:
        meta["mode"] = "write"
    denied(verify(envelope, request=request), "ARGUMENTS_MISMATCH")


@pytest.mark.parametrize(
    "field,value,code",
    [
        ("session_id", "session-2", "SESSION_MISMATCH"),
        ("tool_name", "catalog.list", "TOOL_MISMATCH"),
        ("policy_sha256", "b" * 64, "POLICY_HASH_MISMATCH"),
    ],
)
def test_individual_call_binding_checks(field, value, code):
    denied(verify(signed(), request=call(**{field: value})), code)


def test_policy_hash_opt_out():
    policy = ApprovalQuorumPolicy(require_policy_sha256=False)
    assert verify(signed(), request=call(policy_sha256="b" * 64), policy=policy).approved


def test_policy_hash_stays_signed_with_binding_opt_out():
    raw = signed().model_dump(mode="json")
    raw["policy_sha256"] = "b" * 64
    denied(
        verify(raw, policy=ApprovalQuorumPolicy(require_policy_sha256=False)), "INVALID_SIGNATURE"
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("approval_id", "approval-2"),
        ("nonce", "nonce-0002"),
        ("issued_at_s", 99),
        ("expires_at_s", 161),
        ("reason", "Other purpose"),
        ("arguments_sha256", "1" * 64),
        ("policy_sha256", "2" * 64),
        ("tool_name", "catalog.list"),
        ("session_id", "session-2"),
    ],
)
def test_every_envelope_payload_field_is_authenticated(field, value):
    raw = signed().model_dump(mode="json")
    raw[field] = value
    denied(verify(raw), "INVALID_SIGNATURE")


@pytest.mark.parametrize(
    "field,value",
    [
        ("key_id", "alternate"),
        ("approver_id", "other"),
        ("role", "ops"),
        ("signed_at_s", 106),
    ],
)
def test_signer_metadata_is_authenticated(field, value):
    raw = signed().model_dump(mode="json")
    sig = raw["signatures"][0]
    sig[field] = value
    # Supply a matching trusted identity, isolating the HMAC check from key lookup.
    key = ApproverKey(sig["key_id"], sig["approver_id"], sig["role"], ALICE.secret)
    denied(verify(raw, keys={key.key_id: key}), "INVALID_SIGNATURE")


@pytest.mark.parametrize("now,approved", [(99, False), (100, True), (159, True), (160, False)])
def test_envelope_time_bounds(now, approved):
    result = verify(signed(at=100), now=now)
    if approved:
        assert result.approved
    else:
        denied(result, "EXPIRED_OR_NOT_YET_VALID")


@pytest.mark.parametrize("ttl,approved", [(59, True), (60, True), (61, False)])
def test_policy_ttl_limit(ttl, approved):
    result = verify(
        signed(unsigned(expires_at_s=100 + ttl)), policy=ApprovalQuorumPolicy(max_ttl_s=60)
    )
    if approved:
        assert result.approved
    else:
        denied(result, "EXPIRED_OR_NOT_YET_VALID")


def test_future_signature_does_not_count():
    result = verify(signed(at=111))
    denied(result, "EXPIRED_OR_NOT_YET_VALID", "QUORUM_NOT_MET")
    assert result.verified_approvers == ()


@pytest.mark.parametrize("at", [99, 160])
def test_authentic_signature_outside_envelope_window(at):
    raw = unsigned().model_dump(mode="json")
    fields = {
        "key_id": ALICE.key_id,
        "approver_id": ALICE.approver_id,
        "role": ALICE.role,
        "signed_at_s": at,
    }
    payload = {k: v for k, v in raw.items() if k != "signatures"} | fields
    digest = hmac.digest(ALICE.secret, b"msg:ask-approval:v1\0" + wire(payload), "sha256").hex()
    raw["signatures"] = [fields | {"signature_hex": digest}]
    denied(verify(raw, now=160), "EXPIRED_OR_NOT_YET_VALID", "QUORUM_NOT_MET")


def test_untrusted_key_rejected():
    result = verify(signed(), keys={})
    denied(result, "UNKNOWN_APPROVER_KEY", "QUORUM_NOT_MET")
    assert result.verified_roles == ()


@pytest.mark.parametrize("field", ["key_id", "approver_id", "role"])
def test_lookup_must_match_entire_trusted_identity(field):
    fields = {
        "key_id": ALICE.key_id,
        "approver_id": ALICE.approver_id,
        "role": ALICE.role,
        "secret": ALICE.secret,
    }
    key = ApproverKey(**(fields | {field: "other"}))
    result = verify(signed(), keys={ALICE.key_id: key})
    denied(result, "QUORUM_NOT_MET")
    assert {"UNKNOWN_APPROVER_KEY", "INVALID_SIGNATURE", "UNAUTHORIZED_ROLE"} & {
        f.code for f in result.findings
    }


def test_wrong_trusted_secret():
    key = ApproverKey(ALICE.key_id, ALICE.approver_id, ALICE.role, BOB.secret)
    denied(verify(signed(), keys={ALICE.key_id: key}), "INVALID_SIGNATURE", "QUORUM_NOT_MET")


@pytest.mark.parametrize(
    "field,value",
    [
        ("revoked_key_ids", ALICE.key_id),
        ("revoked_approver_ids", ALICE.approver_id),
    ],
)
def test_revoked_identity_excluded_from_quorum_and_roles(field, value):
    policy = ApprovalQuorumPolicy.model_validate({field: [value], "required_roles": ["review"]})
    result = verify(signed(), policy=policy)
    denied(result, "APPROVER_REVOKED", "QUORUM_NOT_MET", "REQUIRED_ROLES_MISSING")
    assert result.verified_roles == result.verified_approvers == ()


def test_revoked_key_does_not_revoke_another_key_of_same_approver():
    replacement = ApproverKey("replacement", "alice", "review", BOB.secret)
    policy = ApprovalQuorumPolicy(revoked_key_ids=(ALICE.key_id,))
    assert verify(
        signed(key=replacement), keys={"replacement": replacement}, policy=policy
    ).approved


@pytest.mark.parametrize("allowed", [(), ("review",), ("ops", "review")])
def test_allowed_role_accepted(allowed):
    assert verify(signed(), policy=ApprovalQuorumPolicy(allowed_roles=allowed)).approved


def test_unauthorized_role_excluded():
    result = verify(signed(), policy=ApprovalQuorumPolicy(allowed_roles=("ops",)))
    denied(result, "UNAUTHORIZED_ROLE", "QUORUM_NOT_MET")
    assert result.verified_roles == ()


def test_numeric_quorum_without_required_role():
    policy = ApprovalQuorumPolicy(min_approvals=2, required_roles=("ops",))
    result = verify(signed(signed(), CARA), policy=policy)
    denied(result, "REQUIRED_ROLES_MISSING")
    assert result.verified_approvers == ("alice", "cara")
    assert result.verified_roles == ("review",)


def test_required_role_without_numeric_quorum():
    policy = ApprovalQuorumPolicy(min_approvals=2, required_roles=("review",))
    denied(verify(signed(), policy=policy), "QUORUM_NOT_MET")


@pytest.mark.parametrize("rotate", [False, True])
def test_duplicate_identity_cannot_fill_second_seat(rotate):
    key = ApproverKey("alice-rotated", "alice", "ops", BOB.secret) if rotate else ALICE
    raw = signed().model_dump(mode="json")
    raw["signatures"].extend(signed(key=key).model_dump(mode="json")["signatures"])
    result = verify(
        raw, keys={**TRUSTED, key.key_id: key}, policy=ApprovalQuorumPolicy(min_approvals=2)
    )
    denied(result, "DUPLICATE_APPROVER", "QUORUM_NOT_MET")
    assert len(result.verified_approvers) <= 1


def test_bad_signature_rejects_otherwise_sufficient_quorum():
    raw = signed(signed(), BOB).model_dump(mode="json")
    raw["signatures"][0]["signature_hex"] = "0" * 64
    result = verify(raw)
    denied(result, "INVALID_SIGNATURE")
    assert result.verified_approvers == ("bob",)
    assert result.verified_roles == ("ops",)


def test_independent_checks_accumulate_findings():
    registry = SingleUseNonceRegistry()
    envelope = signed()
    registry.consume(envelope.nonce, session_id=envelope.session_id, expires_at_s=160)
    request = call(tool_name="other", session_id="other", arguments={}, policy_sha256="f" * 64)
    result = verify(
        envelope,
        request=request,
        keys={},
        now=170,
        registry=registry,
        policy=ApprovalQuorumPolicy(required_roles=("ops",)),
    )
    denied(
        result,
        "SESSION_MISMATCH",
        "TOOL_MISMATCH",
        "ARGUMENTS_MISMATCH",
        "POLICY_HASH_MISMATCH",
        "EXPIRED_OR_NOT_YET_VALID",
        "NONCE_REPLAYED",
        "UNKNOWN_APPROVER_KEY",
        "QUORUM_NOT_MET",
        "REQUIRED_ROLES_MISSING",
    )


def test_findings_are_sorted_and_independent_of_signature_order():
    raw = signed(signed(), BOB).model_dump(mode="json")
    policy = ApprovalQuorumPolicy(revoked_approver_ids=("alice", "bob"), required_roles=("ops",))
    result = verify(raw, policy=policy)
    codes = [f.code for f in result.findings]
    assert codes == sorted(codes)
    raw["signatures"].reverse()
    assert verify(raw, policy=policy) == result


@pytest.mark.parametrize("variant", ["approved", "denied", "malformed", "replayed"])
def test_receipt_commits_to_all_returned_fields(variant):
    registry = SingleUseNonceRegistry()
    envelope = signed()
    if variant == "replayed":
        verify(envelope, registry=registry)
    source = {"approved": envelope, "denied": unsigned(), "malformed": {}, "replayed": envelope}
    result = verify(source[variant], registry=registry)
    fields = result.model_dump(mode="json")
    digest = fields.pop("receipt_sha256")
    assert digest == hashlib.sha256(wire(fields)).hexdigest()


def test_success_receipt_same_for_model_and_deserialized_json():
    envelope = signed(signed(), BOB)
    assert verify(json.loads(envelope.model_dump_json())) == verify(envelope)


def test_findings_and_receipt_do_not_echo_key_material():
    result = verify(signed(), keys={}, policy=ApprovalQuorumPolicy(required_roles=("review",)))
    assert ALICE.secret.decode() not in result.model_dump_json()
    assert ALICE.secret.hex() not in result.model_dump_json()


@pytest.mark.parametrize(
    "field,value",
    [
        ("approval_id", ""),
        ("nonce", "1234567"),
        ("nonce", None),
        ("session_id", True),
        ("tool_name", []),
        ("reason", ""),
        ("reason", float("nan")),
        ("extra", 1),
        ("arguments_sha256", "B" * 64),
        ("policy_sha256", "a" * 63),
        ("issued_at_s", True),
        ("issued_at_s", 100.0),
        ("issued_at_s", -1),
        ("expires_at_s", "160"),
        ("expires_at_s", 100),
        ("signatures", {}),
        ("signatures", [None]),
    ],
)
def test_malformed_wire_fields_return_denial(field, value):
    raw = signed().model_dump(mode="json")
    raw[field] = value
    result = verify(raw)
    denied(result, "MALFORMED_ENVELOPE")
    assert result.approval_id == "<none>"
    assert result.verified_roles == result.verified_approvers == ()


@pytest.mark.parametrize(
    "field",
    [
        "approval_id",
        "nonce",
        "tool_name",
        "session_id",
        "arguments_sha256",
        "policy_sha256",
        "issued_at_s",
        "expires_at_s",
        "reason",
    ],
)
def test_malformed_missing_required_field(field):
    raw = signed().model_dump(mode="json")
    del raw[field]
    denied(verify(raw), "MALFORMED_ENVELOPE")


@pytest.mark.parametrize(
    "field,value",
    [
        ("key_id", ""),
        ("approver_id", 123),
        ("role", ""),
        ("signed_at_s", float("nan")),
        ("signed_at_s", True),
        ("signed_at_s", -1),
        ("signature_hex", "F" * 64),
        ("signature_hex", "0" * 65),
        ("unexpected", "extra"),
    ],
)
def test_malformed_signature_fails_entire_envelope(field, value):
    raw = signed(signed(), BOB).model_dump(mode="json")
    raw["signatures"][1][field] = value
    denied(verify(raw), "MALFORMED_ENVELOPE")


def test_malformed_envelope_does_not_burn_nonce():
    registry = SingleUseNonceRegistry()
    envelope = signed()
    raw = envelope.model_dump(mode="json") | {"unexpected": 42}
    denied(verify(raw, registry=registry), "MALFORMED_ENVELOPE")
    assert registry.size() == 0
    assert verify(envelope, registry=registry).approved


def test_forged_signature_does_not_burn_nonce():
    registry = SingleUseNonceRegistry()
    envelope = signed()
    raw = envelope.model_dump(mode="json")
    raw["signatures"][0]["signature_hex"] = "1" * 64
    denied(verify(raw, registry=registry), "INVALID_SIGNATURE")
    assert not registry.is_consumed(envelope.nonce, session_id=envelope.session_id)
    assert verify(envelope, registry=registry).approved


def test_binding_failure_does_not_burn_nonce():
    registry = SingleUseNonceRegistry()
    envelope = signed()
    denied(verify(envelope, request=call(arguments={}), registry=registry), "ARGUMENTS_MISMATCH")
    assert verify(envelope, registry=registry).approved


def test_partial_quorum_can_be_completed_later():
    registry = SingleUseNonceRegistry()
    policy = ApprovalQuorumPolicy(min_approvals=2)
    first = signed()
    denied(verify(first, policy=policy, registry=registry), "QUORUM_NOT_MET")
    assert verify(signed(first, BOB), policy=policy, registry=registry).approved


def test_stateless_verification_is_repeatable():
    envelope = signed()
    assert verify(envelope).approved and verify(envelope).approved


def test_direct_registry_default_session_and_duplicate():
    registry = SingleUseNonceRegistry()
    assert not registry.is_consumed("nonce-0001")
    assert registry.consume("nonce-0001", expires_at_s=160)
    assert registry.is_consumed("nonce-0001")
    assert not registry.consume("nonce-0001", expires_at_s=320)
    assert registry.purge_expired(160) == 1
    assert registry.size() == 0


def test_same_nonce_independent_sessions():
    registry = SingleUseNonceRegistry()
    for session in ("A", "B"):
        request = call(session_id=session)
        envelope = signed(unsigned(request, approval_id="id-" + session))
        assert verify(envelope, request=request, registry=registry).approved
    assert registry.is_consumed("nonce-0001", session_id="A")
    assert registry.is_consumed("nonce-0001", session_id="B")


def test_same_nonce_fresh_approval_id():
    registry = SingleUseNonceRegistry()
    assert verify(signed(), registry=registry).approved
    denied(verify(signed(unsigned(approval_id="different")), registry=registry), "NONCE_REPLAYED")
    assert verify(
        signed(unsigned(approval_id="different", nonce="different")), registry=registry
    ).approved


@pytest.mark.parametrize("session", ["session-1", "session-2"])
def test_reused_approval_id_fresh_nonce(session):
    registry = SingleUseNonceRegistry()
    assert verify(signed(), registry=registry).approved
    request = call(session_id=session)
    second = signed(unsigned(request, nonce="alternate"))
    denied(verify(second, request=request, registry=registry), "NONCE_REPLAYED")
    assert not registry.is_consumed(second.nonce, session_id=session)


def test_expiry_purges_only_due_entries():
    registry = SingleUseNonceRegistry()
    for session, expiry in (("early", 159), ("exact", 160), ("later", 161)):
        assert registry.consume("nonce-0001", session_id=session, expires_at_s=expiry)
    assert registry.purge_expired(160) == 2
    assert registry.purge_expired(160) == 0
    assert registry.size() == 1
    assert registry.is_consumed("nonce-0001", session_id="later")
    assert not registry.is_consumed("nonce-0001", session_id="exact")


def test_purging_expiry_releases_both_identifiers():
    registry = SingleUseNonceRegistry()
    assert verify(signed(), registry=registry).approved
    assert registry.purge_expired(159) == 0
    assert registry.purge_expired(160) >= 1
    new = signed(unsigned(issued_at_s=160, expires_at_s=220), at=160)
    assert verify(new, now=160, registry=registry).approved


def test_direct_registry_concurrent_consumption_has_one_winner():
    registry = SingleUseNonceRegistry()
    outcomes = race(
        lambda _: registry.consume("nonce-0001", session_id="session-1", expires_at_s=160)
    )
    assert outcomes.count(True) == 1
    assert registry.size() == 1


@pytest.mark.parametrize("shared", ["both", "approval_id", "nonce"])
def test_concurrent_verification_has_one_winner_per_shared_identifier(shared):
    registry = SingleUseNonceRegistry()
    envelopes = [
        signed(
            unsigned(
                approval_id=f"id-{i}" if shared == "nonce" else "approval-1",
                nonce=f"nonce-{i:04}" if shared == "approval_id" else "nonce-0001",
            )
        )
        for i in range(12)
    ]
    results = race(lambda i: verify(envelopes[i], registry=registry))
    assert sum(result.approved for result in results) == 1
    for result in results:
        if not result.approved:
            denied(result, "NONCE_REPLAYED")


@pytest.mark.parametrize(
    "model,field",
    [
        (ApprovalEnvelope, "reason"),
        (ApprovalSignature, "role"),
        (ApprovalFinding, "code"),
        (ApprovalVerificationResult, "approved"),
    ],
)
def test_returned_wire_models_are_frozen(model, field):
    envelope = signed()
    result = verify(unsigned())
    values = {
        ApprovalEnvelope: envelope,
        ApprovalSignature: envelope.signatures[0],
        ApprovalVerificationResult: result,
        ApprovalFinding: result.findings[0],
    }
    with pytest.raises(ValidationError):
        setattr(values[model], field, None)
