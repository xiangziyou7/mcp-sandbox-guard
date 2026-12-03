"""Session-local information flow over recorded JSON values and declared tool effects."""

import hashlib
from collections.abc import Callable, Iterable, Iterator
from enum import StrEnum
from fnmatch import fnmatchcase
from typing import Annotated, Literal

from pydantic import Field, JsonValue, StringConstraints, computed_field

from ._core import Decision, GuardModel, canonical_json, sha256_canonical
from .policy_firewall import _PATH_KEYS, _SHELL_TOOLS, _URL_KEYS, _fields
from .redactor import _SENSITIVE, FailClosedRedactor


class TaintLabel(StrEnum):
    SECRET = "SECRET"
    PII = "PII"
    UNTRUSTED_WEB = "UNTRUSTED_WEB"
    INTERNAL_REPO = "INTERNAL_REPO"
    RESTRICTED_FS = "RESTRICTED_FS"


class TaintProvenance(GuardModel):
    label: TaintLabel
    source_tool: str
    call_id: str
    token_digest: str
    byte_span: tuple[int, int]


class DeclassificationRule(GuardModel):
    """Host approval for direct web content on one exact source and sink pair."""

    label: Literal[TaintLabel.UNTRUSTED_WEB] = TaintLabel.UNTRUSTED_WEB
    source_tool: str = Field(min_length=1)
    sink_tool: str = Field(min_length=1)
    call_id: str | None = None
    justification: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class TaintPolicy(GuardModel):
    taint_sources: dict[str, tuple[TaintLabel, ...]] = Field(default_factory=dict)
    sensitive_globs: tuple[str, ...] = (
        ".env",
        ".env.*",
        "*.pem",
        "*.key",
        "id_rsa",
        "id_ed25519",
        "credentials.json",
    )
    web_sources: tuple[str, ...] = (
        "web.*",
        "fetch",
        "fetch_url",
        "web_fetch",
        "web_search",
        "http.get",
        "http_get",
        "browse*",
    )
    egress_sinks: tuple[str, ...] = (
        "network",
        "network.*",
        "network_*",
        "http",
        "curl",
        "wget",
        "http.*",
        "http_*",
        "web.*",
        "fetch",
        "fetch_url",
        "web_fetch",
        "upload*",
        "web_search",
        "browse*",
        "send*",
        "post",
        "publish*",
        "email",
        "egress",
        "request",
    )
    high_risk_sinks: tuple[str, ...] = (
        *sorted(_SHELL_TOOLS),
        "powershell",
        "shell.*",
        "write*",
        "edit*",
        "append*",
        "apply_patch",
        "file_write",
        "fs_write",
        "create_file",
        "delete_file",
        "execute_command",
        "run_shell_command",
        "delegate*",
        "delegation",
        "delegation.*",
        "spawn*",
    )
    declassifications: tuple[DeclassificationRule, ...] = ()


class TaintDecision(GuardModel):
    action: Literal[Decision.ALLOW, Decision.DENY]
    matched_labels: tuple[TaintLabel, ...]
    matched_provenance: tuple[TaintProvenance, ...]
    reason: str
    declassifications: tuple[DeclassificationRule, ...] = ()

    @computed_field  # type: ignore[prop-decorator]
    @property
    def allowed(self) -> bool:
        return self.action == Decision.ALLOW


def _tool_matches(name: str, patterns: Iterable[str]) -> bool:
    full = name.lower().replace("__", ".")
    parts = full.split(".")
    return any(
        fnmatchcase(".".join(parts[i:]), pattern.lower())
        for pattern in patterns
        for i in range(len(parts))
    )


def _leaves(
    value: JsonValue, offset: int = 0, *, secret: bool = False, nested: bool = False
) -> Iterator[tuple[str, int, bool, bool]]:
    """Yield text, start byte, JSON-escaped and sensitive-field status for keys and values."""
    if isinstance(value, dict) and value:
        pos = offset + 1
        for key, child in sorted(value.items()):
            yield key, pos + 1, True, secret
            pos += len(canonical_json(key)) + 1
            yield from _leaves(
                child, pos, secret=secret or bool(_SENSITIVE.fullmatch(key)), nested=True
            )
            pos += len(canonical_json(child)) + 1
    elif isinstance(value, list) and value:
        pos = offset + 1
        for child in value:
            yield from _leaves(child, pos, secret=secret, nested=True)
            pos += len(canonical_json(child)) + 1
    elif isinstance(value, str):
        yield value, offset + int(nested), nested, secret
    else:
        yield canonical_json(value), offset, False, secret


def _windows(data: bytes, size: int) -> Iterator[bytes]:
    for pos in range(len(data) - size + 1):
        yield hashlib.sha256(data[pos : pos + size]).digest()


_SESSION_SENSITIVE = {TaintLabel.SECRET, TaintLabel.PII, TaintLabel.RESTRICTED_FS}
_CAPACITY = 65536


class TaintTracker:
    """One ordered host session. Retains digest indexes and trusted metadata only."""

    def __init__(
        self,
        policy: TaintPolicy | None = None,
        *,
        audit: Callable[[TaintDecision], None] | None = None,
    ) -> None:
        self.policy = policy or TaintPolicy()
        self._audit = audit
        self._tokens: set[TaintProvenance] = set()
        self._index: dict[int, dict[bytes, set[TaintProvenance]]] = {}
        self._entries = 0

    def _remember(self, token: TaintProvenance, data: bytes) -> None:
        if token in self._tokens:
            return
        self._tokens.add(token)
        self._entries += 1
        if not data or self._entries >= _CAPACITY:
            return
        size = min(8, len(data))
        index = self._index.setdefault(size, {})
        for fingerprint in _windows(data, size):
            matches = index.setdefault(fingerprint, set())
            if token not in matches:
                matches.add(token)
                self._entries += 1
                if self._entries >= _CAPACITY:
                    return

    def record_output(
        self,
        source_tool: str,
        call_id: str,
        output: JsonValue,
        *,
        arguments: dict[str, JsonValue] | None = None,
        labels: Iterable[TaintLabel] = (),
        redactor: FailClosedRedactor | None = None,
        path_fields: tuple[str, ...] = (),
    ) -> tuple[TaintProvenance, ...]:
        """Observe a successful read before redaction. Offsets are half-open byte ranges."""
        active = {TaintLabel(label) for label in labels}
        for pattern, configured in self.policy.taint_sources.items():
            if _tool_matches(source_tool, (pattern,)):
                active.update(configured)
        if _tool_matches(source_tool, self.policy.web_sources):
            active.add(TaintLabel.UNTRUSTED_WEB)
        for key, field in _fields(arguments or {}):
            if key.lower() in _URL_KEYS:
                active.add(TaintLabel.UNTRUSTED_WEB)
            if key.lower() in _PATH_KEYS or key in path_fields:
                for path in field if isinstance(field, list) else [field]:
                    if isinstance(path, str):
                        normal = path.replace("\\", "/").casefold()
                        if any(
                            fnmatchcase(p, g.casefold())
                            for g in self.policy.sensitive_globs
                            for p in (normal, normal.rsplit("/", 1)[-1])
                        ):
                            active.add(TaintLabel.RESTRICTED_FS)
        seen: set[TaintProvenance] = set()
        scrub = redactor or FailClosedRedactor()
        for text, offset, escaped, sensitive in _leaves(output):
            spans = scrub.redacted_spans(text)
            inherited = set(active)
            envelope = text.lstrip().startswith(("{", "[", '"'))
            if sensitive or (not spans and envelope and scrub.redact_value(text) != text):
                inherited.add(TaintLabel.SECRET)
            spans.extend((0, len(text), label.value) for label in inherited)
            # Compute only required boundaries in one pass, including JSON escape widths.
            positions = sorted({p for a, b, _ in spans for p in (a, b)})
            last = 0
            offsets = {}
            for pos in positions:
                part = text[last:pos]
                offset += (
                    len(canonical_json(part)) - 2
                    if escaped
                    else len(part.encode("utf-8", "surrogatepass"))
                )
                offsets[pos] = offset
                last = pos
            for start, end, kind in sorted(set(spans)):
                if self._entries >= _CAPACITY:
                    return tuple(sorted(seen, key=lambda t: t.token_digest))
                data = text[start:end].encode("utf-8", "surrogatepass")
                span = offsets[start], offsets[end]
                digest = sha256_canonical(
                    [kind, source_tool, call_id, span, hashlib.sha256(data).hexdigest()]
                )
                token = TaintProvenance(
                    label=TaintLabel(kind),
                    source_tool=source_tool,
                    call_id=call_id,
                    token_digest=digest,
                    byte_span=span,
                )
                seen.add(token)
                self._remember(token, data)
        return tuple(sorted(seen, key=lambda t: t.token_digest))

    def check_sink(
        self,
        tool_name: str,
        arguments: dict[str, JsonValue],
        sink_policy: TaintPolicy | None = None,
        *,
        high_risk: bool = False,
        external: bool = False,
    ) -> TaintDecision:
        if self._entries >= _CAPACITY:
            return self._emit(
                TaintDecision(
                    action=Decision.DENY,
                    matched_labels=(),
                    matched_provenance=(),
                    reason="taint-capacity",
                )
            )
        policy = sink_policy or self.policy
        egress = (
            external
            or _tool_matches(tool_name, policy.egress_sinks)
            or any(k.lower() in _URL_KEYS for k, _ in _fields(arguments))
        )
        risky = high_risk or _tool_matches(tool_name, policy.high_risk_sinks)
        matches = {t for t in self._tokens if egress and t.label in _SESSION_SENSITIVE}
        if self._index:
            visited: set[tuple[int, bytes]] = set()
            for text, *_ in _leaves(arguments):
                data = text.encode("utf-8", "surrogatepass")
                for size, index in self._index.items():
                    for digest in _windows(data, size):
                        hits = index.get(digest)
                        if hits and (size, digest) not in visited:
                            visited.add((size, digest))
                            matches.update(
                                t for t in hits if risky or t.label != TaintLabel.UNTRUSTED_WEB
                            )
        approvals: set[DeclassificationRule] = set()
        denied = False
        for token in matches:
            approval = next(
                (
                    rule
                    for rule in policy.declassifications
                    if rule.label == token.label
                    and rule.source_tool == token.source_tool
                    and rule.sink_tool == tool_name
                    and rule.call_id in (None, token.call_id)
                ),
                None,
            )
            if approval:
                approvals.add(approval)
            else:
                denied = True
        return self._emit(
            TaintDecision(
                action=Decision.DENY if denied else Decision.ALLOW,
                matched_labels=tuple(sorted({t.label for t in matches})),
                matched_provenance=tuple(sorted(matches, key=lambda t: t.token_digest)),
                reason="taint-flow" if denied else ("declassified" if approvals else "clear"),
                declassifications=tuple(sorted(approvals, key=canonical_json)),
            )
        )

    def _emit(self, decision: TaintDecision) -> TaintDecision:
        if self._audit is not None:
            self._audit(decision)
        return decision
