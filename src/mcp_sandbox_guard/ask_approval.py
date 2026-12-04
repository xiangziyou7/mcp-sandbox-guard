"""Signed, time-limited approvals bound to a single tool call."""

import hashlib
import hmac
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from threading import Lock
from typing import Annotated, Any, Literal, Self

from pydantic import ConfigDict, Field, JsonValue, model_validator

from ._core import GuardModel, canonical_json, sha256_canonical

ApprovalErrorCode = Literal[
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
]

_Digest = Annotated[str, Field(strict=True, pattern=r"^[0-9a-f]{64}$")]


@dataclass(frozen=True, slots=True)
class ApproverKey:
    key_id: str
    approver_id: str
    role: str
    secret: bytes = field(repr=False)

    def __post_init__(self) -> None:
        for value in (self.key_id, self.approver_id, self.role):
            if not isinstance(value, str) or not value or value != value.strip():
                raise ValueError("Key identifiers and role must be non-empty, stripped strings")
        if not isinstance(self.secret, bytes) or len(self.secret) < 16:
            raise ValueError("Key secret must contain at least 16 bytes")


class ApprovalQuorumPolicy(GuardModel):
    min_approvals: int = Field(default=1, ge=1, strict=True)
    required_roles: tuple[str, ...] = ()
    allowed_roles: tuple[str, ...] = ()
    max_ttl_s: int = Field(default=300, ge=1, strict=True)
    revoked_key_ids: tuple[str, ...] = ()
    revoked_approver_ids: tuple[str, ...] = ()
    require_policy_sha256: bool = True


class ToolCallRequest(GuardModel):
    session_id: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    arguments: dict[str, JsonValue]
    policy_sha256: _Digest


def arguments_sha256(arguments: Mapping[str, Any]) -> str:
    return sha256_canonical(dict(arguments))


class ApprovalSignature(GuardModel):
    model_config = ConfigDict(revalidate_instances="always")

    key_id: str = Field(min_length=1, strict=True)
    approver_id: str = Field(min_length=1, strict=True)
    role: str = Field(min_length=1, strict=True)
    signed_at_s: int = Field(ge=0, strict=True)
    signature_hex: _Digest


class ApprovalEnvelope(GuardModel):
    model_config = ConfigDict(revalidate_instances="always")

    approval_id: str = Field(min_length=1, strict=True)
    nonce: str = Field(min_length=8, strict=True)
    session_id: str = Field(min_length=1, strict=True)
    tool_name: str = Field(min_length=1, strict=True)
    arguments_sha256: _Digest
    policy_sha256: _Digest
    issued_at_s: int = Field(ge=0, strict=True)
    expires_at_s: int = Field(ge=0, strict=True)
    reason: str = Field(min_length=1, strict=True)
    signatures: tuple[ApprovalSignature, ...] = ()

    @model_validator(mode="after")
    def _positive_lifetime(self) -> Self:
        if self.expires_at_s <= self.issued_at_s:
            raise ValueError("Expiry must follow issuance")
        return self


class ApprovalFinding(GuardModel):
    code: ApprovalErrorCode
    approver_id: str | None = None
    detail: str


class ApprovalVerificationResult(GuardModel):
    approved: bool
    approval_id: str
    verified_approvers: tuple[str, ...]
    verified_roles: tuple[str, ...]
    findings: tuple[ApprovalFinding, ...]
    receipt_sha256: str


class SingleUseNonceRegistry:
    """Store one expiring entry per claim, indexed by session/nonce and approval ID."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._entries: dict[tuple[str | None, str], tuple[int, str | None]] = {}
        self._approval_ids: set[str] = set()

    def _check_and_record(
        self, nonce: str, session_id: str | None, approval_id: str | None, expires_at_s: int | None
    ) -> bool:
        """Return availability. Supplying an expiry also claims both identifiers."""
        token = (session_id, nonce)
        with self._lock:
            if token in self._entries or approval_id in self._approval_ids:
                return False
            if expires_at_s is not None:
                self._entries[token] = (expires_at_s, approval_id)
                if approval_id is not None:
                    self._approval_ids.add(approval_id)
            return True

    def is_consumed(self, nonce: str, *, session_id: str | None = None) -> bool:
        return not self._check_and_record(nonce, session_id, None, None)

    def consume(self, nonce: str, *, expires_at_s: int, session_id: str | None = None) -> bool:
        return self._check_and_record(nonce, session_id, None, expires_at_s)

    def purge_expired(self, now_s: int) -> int:
        with self._lock:
            expired = [token for token, (expiry, _) in self._entries.items() if expiry <= now_s]
            for token in expired:
                _, approval_id = self._entries.pop(token)
                if approval_id is not None:
                    self._approval_ids.remove(approval_id)
            return len(expired)

    def size(self) -> int:
        with self._lock:
            return len(self._entries)


def create_approval_envelope(
    request: ToolCallRequest,
    *,
    approval_id: str,
    nonce: str,
    issued_at_s: int,
    expires_at_s: int,
    reason: str,
) -> ApprovalEnvelope:
    return ApprovalEnvelope(
        approval_id=approval_id,
        nonce=nonce,
        session_id=request.session_id,
        tool_name=request.tool_name,
        arguments_sha256=arguments_sha256(request.arguments),
        policy_sha256=request.policy_sha256,
        issued_at_s=issued_at_s,
        expires_at_s=expires_at_s,
        reason=reason,
    )


def _signature_hex(
    envelope: ApprovalEnvelope,
    secret: bytes,
    *,
    key_id: str,
    approver_id: str,
    role: str,
    signed_at_s: int,
) -> str:
    payload = {
        "approval_id": envelope.approval_id,
        "approver_id": approver_id,
        "arguments_sha256": envelope.arguments_sha256,
        "expires_at_s": envelope.expires_at_s,
        "issued_at_s": envelope.issued_at_s,
        "key_id": key_id,
        "nonce": envelope.nonce,
        "policy_sha256": envelope.policy_sha256,
        "reason": envelope.reason,
        "role": role,
        "session_id": envelope.session_id,
        "signed_at_s": signed_at_s,
        "tool_name": envelope.tool_name,
    }
    message = b"msg:ask-approval:v1\x00" + canonical_json(payload).encode("ascii")
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def sign_approval_envelope(
    envelope: ApprovalEnvelope, key: ApproverKey, *, signed_at_s: int
) -> ApprovalEnvelope:
    if not envelope.issued_at_s <= signed_at_s < envelope.expires_at_s:
        raise ValueError("Signature time is outside the approval window")
    if any(sig.approver_id == key.approver_id for sig in envelope.signatures):
        raise ValueError("Approver has already signed")
    signature = ApprovalSignature(
        key_id=key.key_id,
        approver_id=key.approver_id,
        role=key.role,
        signed_at_s=signed_at_s,
        signature_hex=_signature_hex(
            envelope,
            key.secret,
            key_id=key.key_id,
            approver_id=key.approver_id,
            role=key.role,
            signed_at_s=signed_at_s,
        ),
    )
    return envelope.model_copy(update={"signatures": (*envelope.signatures, signature)})


def _signature_findings(
    envelope: ApprovalEnvelope,
    sig: ApprovalSignature,
    key: ApproverKey | None,
    policy: ApprovalQuorumPolicy,
    now_s: int,
) -> list[ApprovalFinding]:
    findings: list[ApprovalFinding] = []

    def report(code: ApprovalErrorCode, detail: str) -> None:
        findings.append(ApprovalFinding(code=code, approver_id=sig.approver_id, detail=detail))

    if not (
        envelope.issued_at_s <= sig.signed_at_s < envelope.expires_at_s and sig.signed_at_s <= now_s
    ):
        report("EXPIRED_OR_NOT_YET_VALID", "Signature time is outside the permitted window")
    if sig.key_id in policy.revoked_key_ids or sig.approver_id in policy.revoked_approver_ids:
        report("APPROVER_REVOKED", "Signing key or approver has been revoked")
    if policy.allowed_roles and sig.role not in policy.allowed_roles:
        report("UNAUTHORIZED_ROLE", "Signer role is outside the allowlist")
    if key is None:
        report("UNKNOWN_APPROVER_KEY", "Unknown signing key")
    else:
        if (key.key_id, key.approver_id, key.role) != (sig.key_id, sig.approver_id, sig.role):
            report("UNKNOWN_APPROVER_KEY", "Signer identity does not match the trusted key")
        expected = _signature_hex(
            envelope,
            key.secret,
            key_id=sig.key_id,
            approver_id=sig.approver_id,
            role=sig.role,
            signed_at_s=sig.signed_at_s,
        )
        if not hmac.compare_digest(expected, sig.signature_hex):
            report("INVALID_SIGNATURE", "Signature authentication failed")
    return findings


def _result(
    approval_id: str,
    findings: list[ApprovalFinding],
    approvers: Iterable[str] = (),
    roles: Iterable[str] = (),
) -> ApprovalVerificationResult:
    ordered = sorted(findings, key=lambda f: (f.code, f.approver_id or "", f.detail))
    fields = {
        "approved": not findings,
        "approval_id": approval_id,
        "verified_approvers": sorted(approvers),
        "verified_roles": sorted(roles),
        "findings": [f.model_dump(mode="json") for f in ordered],
    }
    return ApprovalVerificationResult.model_validate(
        {**fields, "receipt_sha256": sha256_canonical(fields)}
    )


def verify_ask_approval(
    request: ToolCallRequest,
    envelope: ApprovalEnvelope | Mapping[str, Any],
    trusted_keys: Mapping[str, ApproverKey],
    *,
    policy: ApprovalQuorumPolicy,
    now_s: int,
    nonce_registry: SingleUseNonceRegistry | None = None,
) -> ApprovalVerificationResult:
    try:
        env = ApprovalEnvelope.model_validate(envelope)
        # The wire format must also have a canonical representation for signing.
        canonical_json(env)
    except (ValueError, TypeError, OverflowError, RecursionError):
        return _result(
            "<none>",
            [ApprovalFinding(code="MALFORMED_ENVELOPE", detail="Invalid approval envelope")],
        )

    findings: list[ApprovalFinding] = []

    def report(code: ApprovalErrorCode, detail: str) -> None:
        findings.append(ApprovalFinding(code=code, detail=detail))

    if env.tool_name != request.tool_name:
        report("TOOL_MISMATCH", "Tool differs from the approved call")
    if env.session_id != request.session_id:
        report("SESSION_MISMATCH", "Session differs from the approved call")
    if env.arguments_sha256 != arguments_sha256(request.arguments):
        report("ARGUMENTS_MISMATCH", "Arguments differ from the approved call")
    if policy.require_policy_sha256 and env.policy_sha256 != request.policy_sha256:
        report("POLICY_HASH_MISMATCH", "Policy differs from the approved call")
    if not env.issued_at_s <= now_s < env.expires_at_s:
        report("EXPIRED_OR_NOT_YET_VALID", "Approval is outside its validity window")
    if env.expires_at_s - env.issued_at_s > policy.max_ttl_s:
        report("EXPIRED_OR_NOT_YET_VALID", "Approval lifetime exceeds the policy limit")

    valid_approvers: set[str] = set()
    valid_roles: set[str] = set()
    counts: Counter[str] = Counter()
    for sig in env.signatures:
        counts[sig.approver_id] += 1
        issues = _signature_findings(env, sig, trusted_keys.get(sig.key_id), policy, now_s)
        if issues:
            findings.extend(issues)
        else:
            valid_approvers.add(sig.approver_id)
            valid_roles.add(sig.role)
    for approver, count in counts.items():
        if count > 1:
            findings.append(
                ApprovalFinding(
                    code="DUPLICATE_APPROVER",
                    approver_id=approver,
                    detail="Approver signed repeatedly",
                )
            )
    if len(valid_approvers) < policy.min_approvals:
        report("QUORUM_NOT_MET", "Insufficient distinct verified approvers")
    if not valid_roles.issuperset(policy.required_roles):
        report("REQUIRED_ROLES_MISSING", "Required signer roles are missing")

    # Failed checks still report replay. Only an otherwise valid call claims the identifiers.
    if nonce_registry is not None and not nonce_registry._check_and_record(
        env.nonce, env.session_id, env.approval_id, None if findings else env.expires_at_s
    ):
        report("NONCE_REPLAYED", "Session nonce or approval ID has already been consumed")
    return _result(env.approval_id, findings, valid_approvers, valid_roles)
