"""Public wire-format, verification and replay tests for signed ASK approvals."""

import hashlib
import hmac
import json
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
from itertools import permutations
from threading import Barrier
from types import MappingProxyType
from typing import get_args

import pytest
from pydantic import ValidationError

from mcp_sandbox_guard.ask_approval import (
    ApprovalEnvelope,
    ApprovalErrorCode,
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

OPERATOR = ApproverKey("key-b", "bea", "operator", b"operator test fixture")
OFFICER = ApproverKey("key-a", "ali", "security_officer", b"officer test fixture")
REVIEWER = ApproverKey("key-c", "cam", "operator", b"reviewer test fixture")
TRUST = {k.key_id: k for k in (OPERATOR, OFFICER, REVIEWER)}
DEFAULT = ApprovalQuorumPolicy()
BAD_HEX = ["A" * 64, "0" * 63, "0" * 65, "g" * 64, "0" * 64 + "\n"]


@pytest.fixture
def request_call():
    return ToolCallRequest(
        session_id="session-a",
        tool_name="catalog.lookup",
        arguments={"labels": ["\u03b1", None], "count": 1},
        policy_sha256="a" * 64,
    )


def new_envelope(call, **overrides):
    fields = {
        "approval_id": "approval-a",
        "nonce": "nonce-01",
        "issued_at_s": 100,
        "expires_at_s": 200,
        "reason": "Review \u03b1",
    }
    return create_approval_envelope(call, **(fields | overrides))


@pytest.fixture
def envelope(request_call):
    return new_envelope(request_call)


@pytest.fixture
def signed(envelope):
    return sign_approval_envelope(envelope, OPERATOR, signed_at_s=110)


def wire_signature(env, key, signed_at_s=110):
    """Independent peer implementation using only the documented wire protocol."""
    identity = {
        "key_id": key.key_id,
        "approver_id": key.approver_id,
        "role": key.role,
        "signed_at_s": signed_at_s,
    }
    payload = {
        "approval_id": env.approval_id,
        "arguments_sha256": env.arguments_sha256,
        "expires_at_s": env.expires_at_s,
        "issued_at_s": env.issued_at_s,
        "nonce": env.nonce,
        "policy_sha256": env.policy_sha256,
        "reason": env.reason,
        "session_id": env.session_id,
        "tool_name": env.tool_name,
        **identity,
    }
    encoded = json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    digest = hmac.digest(key.secret, b"msg:ask-approval:v1\x00" + encoded.encode("ascii"), "sha256")
    return dict(**identity, signature_hex=digest.hex())


def verify(call, envelope, *, trust=TRUST, policy=DEFAULT, now=120, registry=None):
    return verify_ask_approval(
        call,
        envelope,
        trust,
        policy=policy,
        now_s=now,
        nonce_registry=registry,
    )


def codes(result):
    return {f.code for f in result.findings}


def assert_denied(result, *expected):
    assert result.approved is False
    assert result.findings
    assert set(expected) <= codes(result)


def assert_malformed(result):
    assert_denied(result, "MALFORMED_ENVELOPE")
    assert result.approval_id == "<none>"
    assert result.verified_approvers == ()
    assert result.verified_roles == ()
    assert re.fullmatch("[0-9a-f]{64}", result.receipt_sha256)


def test_error_code_vocabulary():
    assert set(get_args(ApprovalErrorCode)) == {
        "MALFORMED_ENVELOPE",
        "EXPIRED_OR_NOT_YET_VALID",
        "TOOL_MISMATCH",
        "SESSION_MISMATCH",
        "ARGUMENTS_MISMATCH",
        "POLICY_HASH_MISMATCH",
        "NONCE_REPLAYED",
        "UNKNOWN_APPROVER_KEY",
        "APPROVER_REVOKED",
        "UNAUTHORIZED_ROLE",
        "DUPLICATE_APPROVER",
        "INVALID_SIGNATURE",
        "QUORUM_NOT_MET",
        "REQUIRED_ROLES_MISSING",
    }


@pytest.mark.parametrize("render", [repr, str])
def test_key_redacts_secret(render):
    secret = b"opaque-prefix.secret-suffix"
    rendered = render(replace(OPERATOR, secret=secret))
    for fragment in (repr(secret), secret.hex(), "opaque-prefix", "secret-suffix"):
        assert fragment not in rendered


@pytest.mark.parametrize("field", ["key_id", "approver_id", "role"])
@pytest.mark.parametrize("invalid", ["", " \t\n", " padded", "padded ", None, 7])
def test_key_requires_nonblank_string_identity(field, invalid):
    with pytest.raises(ValueError):
        replace(OPERATOR, **{field: invalid})


@pytest.mark.parametrize("secret", [None, "a" * 16, bytearray(16), b"", bytes(15)])
def test_key_rejects_invalid_secret(secret):
    with pytest.raises(ValueError):
        replace(OPERATOR, secret=secret)


def test_key_accepts_minimum_secret():
    assert replace(OPERATOR, secret=bytes(16)).secret == bytes(16)


def test_key_is_slotted_and_frozen():
    assert not hasattr(OPERATOR, "__dict__")
    with pytest.raises(FrozenInstanceError):
        OPERATOR.role = "guest"


def test_policy_defaults():
    assert DEFAULT.model_dump() == {
        "min_approvals": 1,
        "required_roles": (),
        "allowed_roles": (),
        "max_ttl_s": 300,
        "revoked_key_ids": (),
        "revoked_approver_ids": (),
        "require_policy_sha256": True,
    }


@pytest.mark.parametrize("field", ["min_approvals", "max_ttl_s"])
@pytest.mark.parametrize("invalid", [-1, 0, True, 1.0, "2"])
def test_policy_positive_strict_integers(field, invalid):
    with pytest.raises(ValidationError):
        ApprovalQuorumPolicy(**{field: invalid})


@pytest.mark.parametrize("field", ["session_id", "tool_name"])
def test_request_requires_identifiers(request_call, field):
    with pytest.raises(ValidationError):
        ToolCallRequest.model_validate(request_call.model_dump() | {field: ""})


@pytest.mark.parametrize("invalid", BAD_HEX)
def test_request_requires_lowercase_policy_hash(request_call, invalid):
    with pytest.raises(ValidationError):
        ToolCallRequest.model_validate(request_call.model_dump() | {"policy_sha256": invalid})


def test_request_forbids_nonfinite_json(request_call):
    with pytest.raises(ValidationError):
        ToolCallRequest.model_validate(
            request_call.model_dump() | {"arguments": {"n": [float("inf")]}}
        )


def test_models_forbid_extra_fields_and_mutation(request_call, signed):
    result = verify(request_call, signed)
    finding = ApprovalFinding(code="TOOL_MISMATCH", detail="different tool")
    for model in (DEFAULT, request_call, signed, signed.signatures[0], finding, result):
        with pytest.raises(ValidationError):
            type(model).model_validate(model.model_dump() | {"extra_field": "invalid"})
        field = next(iter(type(model).model_fields))
        with pytest.raises(ValidationError):
            setattr(model, field, getattr(model, field))


def test_argument_hash_matches_canonical_ascii_json():
    value = MappingProxyType({"z": [True, None], "a": "\u00e9"})
    expected = hashlib.sha256(rb'{"a":"\u00e9","z":[true,null]}').hexdigest()
    assert arguments_sha256(value) == expected


def test_argument_hash_ignores_nested_object_key_order():
    assert arguments_sha256({"n": {"a": 2, "b": 1}}) == arguments_sha256({"n": {"b": 1, "a": 2}})


@pytest.mark.parametrize(
    "left,right",
    [(1, True), (1, "1"), (False, 0), (None, "null"), ([1, 2], [2, 1]), ({"b": True}, {"b": 1})],
)
def test_argument_hash_distinguishes_json_values(left, right):
    assert arguments_sha256({"count": left}) != arguments_sha256({"count": right})


def test_create_binds_request_and_metadata(request_call, envelope):
    assert envelope.model_dump() == {
        "approval_id": "approval-a",
        "nonce": "nonce-01",
        "session_id": request_call.session_id,
        "tool_name": request_call.tool_name,
        "arguments_sha256": arguments_sha256(request_call.arguments),
        "policy_sha256": request_call.policy_sha256,
        "issued_at_s": 100,
        "expires_at_s": 200,
        "reason": "Review \u03b1",
        "signatures": (),
    }


@pytest.mark.parametrize("expiry", [99, 100])
def test_create_rejects_empty_validity_window(request_call, expiry):
    with pytest.raises(ValueError):
        new_envelope(request_call, expires_at_s=expiry)


def test_signature_matches_independent_peer(envelope, signed):
    assert signed.signatures[0].model_dump() == wire_signature(envelope, OPERATOR)


def test_accepts_independently_signed_raw_mapping(request_call, envelope):
    raw = envelope.model_dump() | {"signatures": [wire_signature(envelope, OPERATOR)]}
    result = verify(request_call, MappingProxyType(raw))
    assert isinstance(result, ApprovalVerificationResult)
    assert result.approved
    assert result.approval_id == envelope.approval_id
    assert result.verified_approvers == (OPERATOR.approver_id,)
    assert result.verified_roles == (OPERATOR.role,)
    assert result.findings == ()
    assert re.fullmatch("[0-9a-f]{64}", result.receipt_sha256)


def test_sign_appends_without_mutating_previous_envelope(envelope, signed):
    second = sign_approval_envelope(signed, OFFICER, signed_at_s=119)
    assert envelope.signatures == ()
    assert second.signatures[0:1] == signed.signatures
    assert second.signatures[1].model_dump() == wire_signature(envelope, OFFICER, 119)


@pytest.mark.parametrize(
    "field,value",
    [
        ("approval_id", "approval-b"),
        ("nonce", "nonce-02"),
        ("session_id", "s2"),
        ("tool_name", "catalog.list"),
        ("arguments_sha256", "b" * 64),
        ("policy_sha256", "c" * 64),
        ("issued_at_s", 99),
        ("expires_at_s", 201),
        ("reason", "new reason"),
    ],
)
def test_hmac_covers_each_envelope_field(request_call, signed, field, value):
    result = verify(request_call, signed.model_dump() | {field: value})
    assert_denied(result, "INVALID_SIGNATURE")


@pytest.mark.parametrize(
    "field,value",
    [
        ("key_id", "key-d"),
        ("approver_id", "dee"),
        ("role", "guest"),
        ("signed_at_s", 111),
    ],
)
def test_hmac_covers_each_signer_field(request_call, signed, field, value):
    # Keep the key map consistent with the modified identity to isolate HMAC coverage.
    key = OPERATOR if field == "signed_at_s" else replace(OPERATOR, **{field: value})
    sig = signed.signatures[0].model_dump() | {field: value}
    result = verify(
        request_call, signed.model_dump() | {"signatures": [sig]}, trust={key.key_id: key}
    )
    assert_denied(result, "INVALID_SIGNATURE")


@pytest.mark.parametrize(
    "field,value,code",
    [
        ("session_id", "session-b", "SESSION_MISMATCH"),
        ("tool_name", "catalog.list", "TOOL_MISMATCH"),
        ("policy_sha256", "f" * 64, "POLICY_HASH_MISMATCH"),
        ("arguments", {"count": True, "labels": ["\u03b1", None]}, "ARGUMENTS_MISMATCH"),
        ("arguments", {"count": "1", "labels": ["\u03b1", None]}, "ARGUMENTS_MISMATCH"),
    ],
)
def test_request_binding_checks(request_call, signed, field, value, code):
    different = ToolCallRequest.model_validate(request_call.model_dump() | {field: value})
    assert_denied(verify(different, signed), code)


def test_policy_binding_can_be_disabled(request_call, signed):
    different = request_call.model_copy(update={"policy_sha256": "b" * 64})
    assert verify(
        different, signed, policy=ApprovalQuorumPolicy(require_policy_sha256=False)
    ).approved


def test_disabling_policy_comparison_preserves_hmac_coverage(request_call, signed):
    altered = signed.model_dump() | {"policy_sha256": "b" * 64}
    assert_denied(
        verify(request_call, altered, policy=ApprovalQuorumPolicy(require_policy_sha256=False)),
        "INVALID_SIGNATURE",
    )


def test_unsigned_envelope_lacks_quorum(request_call, envelope):
    result = verify(request_call, envelope)
    assert_denied(result, "QUORUM_NOT_MET")
    assert result.verified_approvers == ()


@pytest.mark.parametrize("now", [99, 200, 201])
def test_outside_approval_window(request_call, signed, now):
    assert_denied(verify(request_call, signed, now=now), "EXPIRED_OR_NOT_YET_VALID")


def test_negative_verification_time_fails_closed(request_call, signed):
    registry = SingleUseNonceRegistry()
    assert_denied(verify(request_call, signed, now=-1, registry=registry))
    assert registry.size() == 0


@pytest.mark.parametrize("timestamp", [100, 199])
def test_inclusive_issue_and_last_valid_second(request_call, envelope, timestamp):
    signed = sign_approval_envelope(envelope, OPERATOR, signed_at_s=timestamp)
    assert verify(request_call, signed, now=timestamp).approved


@pytest.mark.parametrize("signed_at", [99, 121, 200])
def test_signature_time_must_be_in_window_and_observed(request_call, envelope, signed_at):
    raw = envelope.model_dump() | {"signatures": [wire_signature(envelope, OPERATOR, signed_at)]}
    result = verify(request_call, raw)
    assert_denied(result)
    assert result.verified_approvers == ()


@pytest.mark.parametrize("limit,allowed", [(99, False), (100, True), (101, True)])
def test_ttl_limit_boundary(request_call, signed, limit, allowed):
    result = verify(request_call, signed, policy=ApprovalQuorumPolicy(max_ttl_s=limit))
    assert result.approved is allowed
    if not allowed:
        assert_denied(result, "EXPIRED_OR_NOT_YET_VALID")


def test_unknown_key_cannot_vote(request_call, signed):
    result = verify(request_call, signed, trust={})
    assert_denied(result, "UNKNOWN_APPROVER_KEY", "QUORUM_NOT_MET")
    assert result.verified_approvers == ()


def test_key_lookup_alias_cannot_authenticate(request_call, signed):
    result = verify(
        request_call, signed, trust={OPERATOR.key_id: replace(OPERATOR, key_id="other")}
    )
    assert_denied(result, "QUORUM_NOT_MET")
    assert result.verified_approvers == ()


@pytest.mark.parametrize(
    "field,value", [("approver_id", "supervisor"), ("role", "security_officer")]
)
def test_valid_mac_for_false_identity_cannot_vote(request_call, envelope, field, value):
    claimed = replace(OPERATOR, **{field: value})
    raw = envelope.model_dump() | {"signatures": [wire_signature(envelope, claimed)]}
    result = verify(request_call, raw)
    assert_denied(result, "QUORUM_NOT_MET")
    assert result.verified_approvers == result.verified_roles == ()


def test_wrong_secret_cannot_vote(request_call, signed):
    wrong = replace(OPERATOR, secret=b"different test fixture")
    assert_denied(
        verify(request_call, signed, trust={wrong.key_id: wrong}),
        "INVALID_SIGNATURE",
        "QUORUM_NOT_MET",
    )


@pytest.mark.parametrize(
    "options",
    [
        {"revoked_key_ids": (OPERATOR.key_id,)},
        {"revoked_approver_ids": (OPERATOR.approver_id,)},
    ],
)
def test_revoked_signer_cannot_vote(request_call, signed, options):
    result = verify(request_call, signed, policy=ApprovalQuorumPolicy(**options))
    assert_denied(result, "APPROVER_REVOKED", "QUORUM_NOT_MET")
    assert result.verified_roles == ()


def test_unrelated_revocations_do_not_block_signer(request_call, signed):
    policy = ApprovalQuorumPolicy(
        revoked_key_ids=(OFFICER.key_id,), revoked_approver_ids=("other",)
    )
    assert verify(request_call, signed, policy=policy).approved


def test_role_allowlist_excludes_votes(request_call, signed):
    policy = ApprovalQuorumPolicy(allowed_roles=(OFFICER.role,), required_roles=(OPERATOR.role,))
    result = verify(request_call, signed, policy=policy)
    assert_denied(result, "UNAUTHORIZED_ROLE", "REQUIRED_ROLES_MISSING", "QUORUM_NOT_MET")


def test_required_role_is_checked_even_with_quorum(request_call, signed):
    result = verify(
        request_call, signed, policy=ApprovalQuorumPolicy(required_roles=(OFFICER.role,))
    )
    assert_denied(result, "REQUIRED_ROLES_MISSING")
    assert result.verified_approvers == (OPERATOR.approver_id,)


def test_distinct_people_can_satisfy_quorum_in_one_role(request_call, signed):
    two = sign_approval_envelope(signed, REVIEWER, signed_at_s=111)
    policy = ApprovalQuorumPolicy(
        min_approvals=2, required_roles=("operator",), allowed_roles=("operator",)
    )
    result = verify(request_call, two, policy=policy)
    assert result.approved
    assert result.verified_approvers == ("bea", "cam")
    assert result.verified_roles == ("operator",)


def test_bad_extra_signature_denies_even_after_quorum(request_call, signed):
    wrong = replace(OFFICER, secret=b"different test fixture")
    two = sign_approval_envelope(signed, wrong, signed_at_s=110)
    result = verify(request_call, two)
    assert_denied(result, "INVALID_SIGNATURE")
    assert result.verified_approvers == (OPERATOR.approver_id,)


def test_duplicate_signature_denies_even_if_one_vote_suffices(request_call, signed):
    raw = signed.model_dump(mode="json")
    raw["signatures"] *= 2
    assert_denied(verify(request_call, raw), "DUPLICATE_APPROVER")


@pytest.mark.parametrize("role", ["operator", "security_officer"])
def test_two_keys_for_one_person_cannot_fill_quorum(request_call, signed, role):
    rotated = replace(OFFICER, approver_id=OPERATOR.approver_id, role=role)
    with pytest.raises(ValueError, match="already signed"):
        sign_approval_envelope(signed, rotated, signed_at_s=111)
    second = sign_approval_envelope(new_envelope(request_call), rotated, signed_at_s=111)
    two = signed.model_copy(update={"signatures": signed.signatures + second.signatures})
    result = verify(
        request_call,
        two,
        trust=TRUST | {rotated.key_id: rotated},
        policy=ApprovalQuorumPolicy(min_approvals=2),
    )
    assert_denied(result, "DUPLICATE_APPROVER", "QUORUM_NOT_MET")
    assert len(result.verified_approvers) <= 1


def test_independent_faults_are_all_reported(request_call, signed):
    raw = signed.model_dump(mode="json")
    raw["signatures"][0]["signature_hex"] = "0" * 64
    different = request_call.model_copy(update={"tool_name": "catalog.list", "arguments": {}})
    result = verify(
        different, raw, now=201, policy=ApprovalQuorumPolicy(revoked_key_ids=(OPERATOR.key_id,))
    )
    assert_denied(
        result,
        "TOOL_MISMATCH",
        "ARGUMENTS_MISMATCH",
        "EXPIRED_OR_NOT_YET_VALID",
        "APPROVER_REVOKED",
        "INVALID_SIGNATURE",
        "QUORUM_NOT_MET",
    )
    code_order = [f.code for f in result.findings]
    assert code_order == sorted(code_order)


def test_receipt_invariant_to_all_signer_permutations(request_call, envelope):
    policy = ApprovalQuorumPolicy(min_approvals=3, required_roles=("security_officer", "operator"))
    receipts = set()
    for order in permutations(TRUST.values()):
        raw = envelope.model_dump() | {"signatures": [wire_signature(envelope, k) for k in order]}
        result = verify(request_call, raw, policy=policy)
        assert result.approved
        assert result.verified_approvers == ("ali", "bea", "cam")
        assert result.verified_roles == ("operator", "security_officer")
        receipts.add(result.receipt_sha256)
    assert len(receipts) == 1


def test_denial_findings_stable_under_signature_reordering(request_call, envelope):
    signatures = [wire_signature(envelope, k) | {"signature_hex": "0" * 64} for k in TRUST.values()]
    first, second = [
        verify(request_call, envelope.model_dump() | {"signatures": order})
        for order in (signatures, signatures[::-1])
    ]
    assert_denied(first, "INVALID_SIGNATURE")
    assert {f.approver_id for f in first.findings if f.code == "INVALID_SIGNATURE"} == {
        "ali",
        "bea",
        "cam",
    }
    assert first.findings == second.findings
    assert first.receipt_sha256 == second.receipt_sha256


@pytest.mark.parametrize("invalid", [None, False, 1, [], "{}", b"{}"])
def test_non_mapping_is_malformed(request_call, invalid):
    assert_malformed(verify(request_call, invalid))


@pytest.mark.parametrize(
    "field",
    [
        "approval_id",
        "nonce",
        "session_id",
        "tool_name",
        "arguments_sha256",
        "policy_sha256",
        "issued_at_s",
        "expires_at_s",
        "reason",
    ],
)
def test_missing_required_envelope_field(request_call, signed, field):
    raw = signed.model_dump()
    del raw[field]
    assert_malformed(verify(request_call, raw))


@pytest.mark.parametrize("field", ["approval_id", "session_id", "tool_name", "reason", "nonce"])
def test_empty_envelope_text_field(request_call, signed, field):
    assert_malformed(verify(request_call, signed.model_dump() | {field: ""}))


@pytest.mark.parametrize("field", ["issued_at_s", "expires_at_s"])
@pytest.mark.parametrize("value", [True, "150", 150.0, -1])
def test_malformed_envelope_timestamps(request_call, signed, field, value):
    assert_malformed(verify(request_call, signed.model_dump() | {field: value}))


@pytest.mark.parametrize("field", ["arguments_sha256", "policy_sha256"])
@pytest.mark.parametrize("value", BAD_HEX)
def test_malformed_envelope_hashes(request_call, signed, field, value):
    assert_malformed(verify(request_call, signed.model_dump() | {field: value}))


@pytest.mark.parametrize(
    "changes",
    [
        {"expires_at_s": 100},
        {"nonce": "1234567"},
        {"extra": 1},
        {"signatures": None},
        {"signatures": "invalid"},
    ],
)
def test_malformed_envelope_shape(request_call, signed, changes):
    assert_malformed(verify(request_call, signed.model_dump() | changes))


@pytest.mark.parametrize("field", ["key_id", "approver_id", "role", "signed_at_s", "signature_hex"])
def test_missing_signature_field(request_call, signed, field):
    raw = signed.model_dump(mode="json")
    del raw["signatures"][0][field]
    assert_malformed(verify(request_call, raw))


@pytest.mark.parametrize(
    "changes",
    [
        {"extra": 1},
        {"key_id": ""},
        {"approver_id": ""},
        {"role": ""},
        {"signed_at_s": True},
        {"signed_at_s": -1},
        {"signed_at_s": "110"},
        *[{"signature_hex": x} for x in BAD_HEX],
    ],
)
def test_malformed_nested_signature(request_call, signed, changes):
    raw = signed.model_dump(mode="json")
    raw["signatures"][0].update(changes)
    assert_malformed(verify(request_call, raw))


def test_signature_and_envelope_json_round_trip(request_call, signed):
    round_trip = ApprovalEnvelope.model_validate_json(signed.model_dump_json())
    assert isinstance(round_trip.signatures[0], ApprovalSignature)
    assert verify(request_call, round_trip) == verify(request_call, signed)


def test_model_copy_cannot_skip_envelope_validation(request_call, signed):
    invalid = signed.model_copy(update={"issued_at_s": True})
    assert_malformed(verify(request_call, invalid))


def test_model_copy_cannot_skip_nested_signature_validation(request_call, signed):
    invalid = signed.signatures[0].model_copy(update={"signature_hex": "x"})
    assert_malformed(verify(request_call, signed.model_copy(update={"signatures": (invalid,)})))


def test_duplicate_person_with_two_roles_has_order_independent_denial(request_call, envelope):
    other_key = replace(OFFICER, approver_id=OPERATOR.approver_id)
    trust = TRUST | {other_key.key_id: other_key}
    signatures = [wire_signature(envelope, key) for key in (OPERATOR, other_key)]
    policy = ApprovalQuorumPolicy(min_approvals=2)
    results = [
        verify(
            request_call, envelope.model_dump() | {"signatures": order}, trust=trust, policy=policy
        )
        for order in permutations(signatures)
    ]
    assert_denied(results[0], "DUPLICATE_APPROVER", "QUORUM_NOT_MET")
    assert results[0] == results[1]


def test_registry_starts_empty():
    registry = SingleUseNonceRegistry()
    assert registry.size() == 0
    assert not registry.is_consumed("nonce-01")
    assert registry.purge_expired(123) == 0


def test_registry_default_namespace_supports_single_use():
    registry = SingleUseNonceRegistry()
    assert registry.consume("nonce-01", expires_at_s=200)
    assert registry.is_consumed("nonce-01")
    assert not registry.consume("nonce-01", expires_at_s=999)
    assert registry.size() == 1
    assert registry.purge_expired(200) == 1


def test_purge_expiry_boundary_is_session_specific():
    registry = SingleUseNonceRegistry()
    for session, expiry in [("a", 99), ("b", 100), ("c", 101)]:
        assert registry.consume("nonce-01", session_id=session, expires_at_s=expiry)
    assert registry.purge_expired(100) == 2
    assert not registry.is_consumed("nonce-01", session_id="a")
    assert not registry.is_consumed("nonce-01", session_id="b")
    assert registry.is_consumed("nonce-01", session_id="c")
    assert registry.size() == 1
    assert registry.purge_expired(100) == 0
    assert registry.consume("nonce-01", session_id="b", expires_at_s=120)


def test_replay_rejected_after_success(request_call, signed):
    registry = SingleUseNonceRegistry()
    first = verify(request_call, signed, registry=registry)
    second = verify(request_call, signed, registry=registry)
    assert first.approved
    assert_denied(second, "NONCE_REPLAYED")
    assert first.receipt_sha256 != second.receipt_sha256
    assert registry.is_consumed(signed.nonce, session_id=signed.session_id)
    assert registry.size() == 1


def test_same_nonce_in_two_sessions(request_call, signed):
    registry = SingleUseNonceRegistry()
    other = request_call.model_copy(update={"session_id": "session-b"})
    second = sign_approval_envelope(
        new_envelope(other, approval_id="approval-2"), OPERATOR, signed_at_s=110
    )
    for call, env in [(request_call, signed), (other, second)]:
        assert verify(call, env, registry=registry).approved
        assert_denied(verify(call, env, registry=registry), "NONCE_REPLAYED")
    assert registry.size() == 2


def test_fresh_nonce_in_same_session(request_call, signed):
    registry = SingleUseNonceRegistry()
    second = sign_approval_envelope(
        new_envelope(request_call, nonce="nonce-02", approval_id="approval-2"),
        OPERATOR,
        signed_at_s=110,
    )
    for env in (signed, second):
        assert verify(request_call, env, registry=registry).approved
    assert registry.size() == 2


@pytest.mark.parametrize(
    "fault", ["bad-mac", "wrong-args", "insufficient-quorum", "revoked", "malformed"]
)
def test_failed_request_does_not_burn_nonce(request_call, signed, fault):
    registry = SingleUseNonceRegistry()
    raw = signed.model_dump(mode="json")
    call, policy = request_call, DEFAULT
    if fault == "bad-mac":
        raw["signatures"][0]["signature_hex"] = "0" * 64
    elif fault == "wrong-args":
        call = request_call.model_copy(update={"arguments": {}})
    elif fault == "insufficient-quorum":
        policy = ApprovalQuorumPolicy(min_approvals=2)
    elif fault == "revoked":
        policy = ApprovalQuorumPolicy(revoked_approver_ids=("bea",))
    else:
        del raw["reason"]
    assert_denied(verify(call, raw, policy=policy, registry=registry))
    assert registry.size() == 0
    assert verify(request_call, signed, registry=registry).approved


def test_expired_nonce_cleanup_does_not_reopen_expired_approval(request_call, signed):
    registry = SingleUseNonceRegistry()
    assert verify(request_call, signed, registry=registry).approved
    assert registry.purge_expired(signed.expires_at_s) == 1
    assert_denied(
        verify(request_call, signed, now=signed.expires_at_s, registry=registry),
        "EXPIRED_OR_NOT_YET_VALID",
    )
    assert registry.size() == 0


def test_concurrent_replay_has_exactly_one_winner(request_call, signed):
    registry = SingleUseNonceRegistry()
    gate = Barrier(16, timeout=10)

    def contend():
        gate.wait()
        return verify(request_call, signed, registry=registry)

    with ThreadPoolExecutor(max_workers=16) as workers:
        futures = [workers.submit(contend) for _ in range(16)]
        results = [future.result(timeout=15) for future in futures]
    assert sum(result.approved for result in results) == 1
    assert (
        sum(not result.approved and "NONCE_REPLAYED" in codes(result) for result in results) == 15
    )
    assert registry.size() == 1
