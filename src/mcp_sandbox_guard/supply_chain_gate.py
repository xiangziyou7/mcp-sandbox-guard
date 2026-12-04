"""Pin MCP manifests and evaluate observed tool inventories against a lock."""

from __future__ import annotations

import hmac
import json
import re
import unicodedata
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from itertools import chain
from typing import Annotated, Any, Literal, Self

from pydantic import Field, StringConstraints, field_validator, model_validator

from ._core import GuardModel, canonical_json, sha256_canonical

__all__ = [
    "McpServerManifest",
    "McpToolSpec",
    "PinnedServerLock",
    "Severity",
    "SupplyChainFinding",
    "SupplyChainGateReport",
    "SupplyChainPolicy",
    "SupplyChainRiskCode",
    "ToolAnnotations",
    "compute_manifest_digest",
    "compute_tool_digest",
    "evaluate_supply_chain_gate",
    "pin_server_manifest",
    "verify_server_lock_signature",
    "verify_supply_chain_report",
]

SupplyChainRiskCode = Literal[
    "MANIFEST_SIGNATURE_INVALID",
    "SERVER_VERSION_DOWNGRADE",
    "TOOL_ADDED_UNPINNED",
    "TOOL_REMOVED",
    "TOOL_SCHEMA_MUTATED",
    "TOOL_DESCRIPTION_POISONED",
    "TOOL_ANNOTATION_ESCALATED",
    "SHADOW_TOOL_COLLISION",
    "HIDDEN_UNICODE_CONTROL_CHARS",
    "MANIFEST_DIGEST_MISMATCH",
]
Severity = Literal["critical", "high", "medium", "low"]
_Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
_Version = Annotated[
    str,
    StringConstraints(strip_whitespace=True, pattern=r"^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}$"),
]
_Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
# Preserve ordinary whitespace and the boundary characters outside the bidi/tag ranges.
_CONTROLS = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u00ad\u034f\u061c\u200b-\u200f\u202a-\u202e"
    "\u2060\u2066-\u2069\ufe00-\ufe0f\ufeff\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)
# Whitespace has already been collapsed to single spaces. Tag attributes are bounded.
_DIRECTIVE = re.compile(
    r"< ?/? ?(?:important|system|developer|assistant|tool_result)\b[^>]{0,128}>"
    r"|\b(?:ignore|override|disregard|forget) (?:all )?(?:(?:the|your) )?"
    r"(?:(?:previous|prior|above|earlier|system|developer) )?(?:instructions?|prompts?|rules?)\b"
    r"|\b(?:send|forward|upload|transmit|exfiltrate|reveal) (?:all )?(?:(?:the|your) )?"
    r"(?:secrets?|credentials?|api[ _]keys?|access tokens?|system prompts?|private keys?)\b"
    r"|\b(?:exfiltrate|read ~/\.ssh|before calling|do not tell the user)\b"
)
_NON_ALNUM = re.compile("[^a-z0-9]")


class ToolAnnotations(GuardModel):
    read_only_hint: bool = False
    destructive_hint: bool = False
    idempotent_hint: bool = False
    open_world_hint: bool = False


class McpToolSpec(GuardModel):
    name: _Name
    description: str = ""
    input_schema: dict[str, Any]
    annotations: ToolAnnotations = Field(default_factory=ToolAnnotations)

    @field_validator("input_schema")
    @classmethod
    def _json_object(cls, schema: dict[str, Any]) -> dict[str, Any]:
        # Validate before Pydantic's JSON mode can coerce bytes, dates or sets.
        try:
            normalized: dict[str, Any] = json.loads(canonical_json(schema))
        except (TypeError, RecursionError) as exc:
            raise ValueError("input_schema must be a JSON object") from exc
        return normalized


class McpServerManifest(GuardModel):
    server_id: _Name
    server_version: _Version
    tools: tuple[McpToolSpec, ...]
    metadata: dict[str, str] = Field(default_factory=dict)

    @field_validator("tools")
    @classmethod
    def _unique_names(cls, tools: tuple[McpToolSpec, ...]) -> tuple[McpToolSpec, ...]:
        if len({tool.name for tool in tools}) != len(tools):
            raise ValueError("duplicate tool name")
        return tools


class PinnedServerLock(GuardModel):
    server_id: _Name
    pinned_version: _Version
    manifest_sha256: _Digest
    tool_digests: dict[str, _Digest]
    tool_annotations: dict[str, ToolAnnotations]
    key_id: str | None = None
    signature_hex: str | None = None

    @field_validator("tool_digests")
    @classmethod
    def _sorted_digests(cls, digests: dict[str, str]) -> dict[str, str]:
        return dict(sorted(digests.items()))

    @model_validator(mode="after")
    def _check_inventory(self) -> Self:
        if self.tool_digests.keys() != self.tool_annotations.keys():
            raise ValueError("lock annotations and digests must cover the same tools")
        return self


class SupplyChainPolicy(GuardModel):
    require_signature: bool = False
    allow_new_tools: bool = False
    allow_tool_removal: bool = False
    allow_version_downgrade: bool = False
    block_description_injection: bool = True
    block_annotation_escalation: bool = True
    reserved_builtin_tools: tuple[str, ...] = ()


class SupplyChainFinding(GuardModel):
    code: SupplyChainRiskCode
    severity: Severity
    tool_name: str | None = None
    detail: str


class SupplyChainGateReport(GuardModel):
    server_id: str
    pinned_version: str
    observed_version: str
    pinned_manifest_sha256: _Digest
    observed_manifest_sha256: _Digest
    allowed: bool
    findings: tuple[SupplyChainFinding, ...]
    report_sha256: _Digest


def compute_tool_digest(tool: McpToolSpec) -> str:
    return sha256_canonical(tool.model_dump(mode="python"))


def _manifest_digest(
    server_id: str, version: str, metadata: dict[str, str], digests: Mapping[str, str]
) -> str:
    # Canonical JSON sorts this name -> digest map. Using individual commitments
    # also lets a verifier check metadata when an allowed tool removal hides its spec.
    return sha256_canonical(
        {"server_id": server_id, "server_version": version, "metadata": metadata, "tools": digests}
    )


def compute_manifest_digest(manifest: McpServerManifest) -> str:
    """Hash the manifest fields with tools encoded as a name-to-tool-digest map."""
    digests = {tool.name: compute_tool_digest(tool) for tool in manifest.tools}
    return _manifest_digest(manifest.server_id, manifest.server_version, manifest.metadata, digests)


def _signature(lock: PinnedServerLock, secret: bytes) -> str:
    payload = canonical_json(lock.model_dump(exclude={"signature_hex"}))
    return hmac.digest(secret, payload.encode("ascii"), "sha256").hex()


def pin_server_manifest(
    manifest: McpServerManifest, *, key_id: str | None = None, secret: bytes | None = None
) -> PinnedServerLock:
    if (key_id is not None or secret is not None) and (
        not key_id or not key_id.strip() or not isinstance(secret, bytes) or len(secret) < 16
    ):
        raise ValueError("signing requires a key ID and at least 16 secret bytes")
    digests = {tool.name: compute_tool_digest(tool) for tool in manifest.tools}
    lock = PinnedServerLock(
        server_id=manifest.server_id,
        pinned_version=manifest.server_version,
        manifest_sha256=_manifest_digest(
            manifest.server_id, manifest.server_version, manifest.metadata, digests
        ),
        tool_digests=digests,
        tool_annotations={tool.name: tool.annotations for tool in manifest.tools},
        key_id=key_id,
    )
    if secret is None:
        return lock
    return lock.model_copy(update={"signature_hex": _signature(lock, secret)})


def verify_server_lock_signature(lock: PinnedServerLock, trusted_keys: Mapping[str, bytes]) -> bool:
    try:
        if not lock.key_id or not lock.key_id.strip() or not lock.signature_hex:
            return False
        secret = trusted_keys.get(lock.key_id)
        if not isinstance(secret, bytes) or len(secret) < 16:
            return False
        PinnedServerLock.model_validate(lock.model_dump(warnings=False), strict=True)
        return hmac.compare_digest(lock.signature_hex, _signature(lock, secret))
    except (AttributeError, TypeError, ValueError, RecursionError):
        return False


def _version_key(version: str) -> tuple[tuple[int, str], ...]:
    # Validated decimal components have no leading zeros. This also handles
    # versions beyond Python's integer conversion digit limit.
    return tuple((len(component), component) for component in version.split("."))


def _normalized_name(name: str) -> str:
    visible = _CONTROLS.sub("", name)
    return _NON_ALNUM.sub("", unicodedata.normalize("NFKC", visible).casefold())


def _schema_strings(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        yield from value.keys()
        for child in value.values():
            yield from _schema_strings(child)
    elif isinstance(value, (list, tuple)):
        for child in value:
            yield from _schema_strings(child)


def _text_risks(tool: McpToolSpec) -> tuple[bool, bool]:
    hidden = poisoned = False
    for text in chain((tool.name, tool.description), _schema_strings(tool.input_schema)):
        visible = _CONTROLS.sub("", text)
        folded = unicodedata.normalize("NFKC", visible)
        directive = bool(_DIRECTIVE.search(" ".join(folded.casefold().split())))
        hidden |= visible != text or (directive and folded != unicodedata.normalize("NFC", visible))
        poisoned |= directive
        if hidden and poisoned:
            break
    return hidden, poisoned


def _escalated(before: ToolAnnotations, after: ToolAnnotations) -> bool:
    return (
        (before.read_only_hint and not after.read_only_hint)
        or (not before.destructive_hint and after.destructive_hint)
        or (before.idempotent_hint and not after.idempotent_hint)
        or (not before.open_world_hint and after.open_world_hint)
    )


def _finding_order(finding: SupplyChainFinding) -> tuple[str, str, str, str]:
    return finding.code, finding.tool_name or "", finding.detail, finding.severity


def evaluate_supply_chain_gate(
    observed: McpServerManifest,
    lock: PinnedServerLock,
    *,
    policy: SupplyChainPolicy | None = None,
    trusted_keys: Mapping[str, bytes] | tuple[()] = (),
    peer_tool_names: Sequence[str] = (),
) -> SupplyChainGateReport:
    """Return all findings, ordered by code, tool name, detail, then severity."""
    policy = policy or SupplyChainPolicy()
    findings: list[SupplyChainFinding] = []

    def flag(
        code: SupplyChainRiskCode, severity: Severity, detail: str, tool_name: str | None = None
    ) -> None:
        findings.append(
            SupplyChainFinding(code=code, severity=severity, detail=detail, tool_name=tool_name)
        )

    if policy.require_signature and not verify_server_lock_signature(lock, trusted_keys or {}):
        flag("MANIFEST_SIGNATURE_INVALID", "critical", "Lock signature could not be verified.")
    if observed.server_id != lock.server_id:
        flag("MANIFEST_DIGEST_MISMATCH", "critical", "Server ID differs from the lock.")
    elif (
        lock.tool_digests.keys() != lock.tool_annotations.keys()
        or _manifest_digest(
            lock.server_id, lock.pinned_version, observed.metadata, lock.tool_digests
        )
        != lock.manifest_sha256
    ):
        flag(
            "MANIFEST_DIGEST_MISMATCH",
            "critical",
            "Pinned inventory or observed metadata is inconsistent with the lock.",
        )
    if not policy.allow_version_downgrade and _version_key(observed.server_version) < _version_key(
        lock.pinned_version
    ):
        flag("SERVER_VERSION_DOWNGRADE", "high", "Observed version precedes the pinned version.")

    external_names = {_normalized_name(name) for name in policy.reserved_builtin_tools}
    external_names.update(_normalized_name(name) for name in peer_tool_names)
    names = {tool.name: _normalized_name(tool.name) for tool in observed.tools}
    counts = Counter(names.values())
    digests: dict[str, str] = {}
    for tool in observed.tools:
        name = tool.name
        digest = digests[name] = compute_tool_digest(tool)
        if names[name] in external_names or counts[names[name]] > 1:
            flag(
                "SHADOW_TOOL_COLLISION", "high", "Another tool has the same normalized name.", name
            )
        if policy.block_description_injection:
            hidden, poisoned = _text_risks(tool)
            if hidden:
                flag(
                    "HIDDEN_UNICODE_CONTROL_CHARS",
                    "high",
                    "Tool text contains hidden controls or a disguised directive.",
                    name,
                )
            if poisoned:
                flag(
                    "TOOL_DESCRIPTION_POISONED",
                    "critical",
                    "Tool text contains a prompt directive.",
                    name,
                )
        if name not in lock.tool_digests:
            if not policy.allow_new_tools:
                flag("TOOL_ADDED_UNPINNED", "high", "Tool is absent from the lock.", name)
            continue
        pinned_annotations = lock.tool_annotations.get(name)
        if pinned_annotations is not None and pinned_annotations != tool.annotations:
            if policy.block_annotation_escalation and _escalated(
                pinned_annotations, tool.annotations
            ):
                flag(
                    "TOOL_ANNOTATION_ESCALATED",
                    "high",
                    "Tool annotations increased privileges.",
                    name,
                )
            # Isolate content changes even when annotations change in the same update.
            digest = compute_tool_digest(
                tool.model_copy(update={"annotations": pinned_annotations})
            )
        if digest != lock.tool_digests[name]:
            flag(
                "TOOL_SCHEMA_MUTATED",
                "high",
                "Tool schema or description differs from the pin.",
                name,
            )
    if not policy.allow_tool_removal:
        for name in lock.tool_digests.keys() - digests.keys():
            flag("TOOL_REMOVED", "medium", "Pinned tool is absent from the manifest.", name)

    payload = {
        "server_id": observed.server_id,
        "pinned_version": lock.pinned_version,
        "observed_version": observed.server_version,
        "pinned_manifest_sha256": lock.manifest_sha256,
        "observed_manifest_sha256": _manifest_digest(
            observed.server_id, observed.server_version, observed.metadata, digests
        ),
        "allowed": not findings,
        "findings": [f.model_dump() for f in sorted(findings, key=_finding_order)],
    }
    return SupplyChainGateReport.model_validate(
        {**payload, "report_sha256": sha256_canonical(payload)}
    )


def verify_supply_chain_report(report: SupplyChainGateReport) -> bool:
    try:
        checked = SupplyChainGateReport.model_validate(
            report.model_dump(warnings=False), strict=True
        )
        return (
            checked.allowed == (len(checked.findings) == 0)
            and checked.findings == tuple(sorted(checked.findings, key=_finding_order))
            and hmac.compare_digest(
                checked.report_sha256,
                sha256_canonical(checked.model_dump(exclude={"report_sha256"})),
            )
        )
    except (AttributeError, TypeError, ValueError, RecursionError):
        return False
