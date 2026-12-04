"""Normalize decoded tool output before placing its body in a model context."""

import hashlib
import re
from bisect import bisect_left
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from heapq import merge
from operator import attrgetter
from typing import Literal

from ._core import Severity, canonical_json

_Mode = Literal["audit", "strip", "quarantine"]
_Action = Literal["allow", "sanitized", "quarantined"]
_Level = Literal["low", "medium", "high", "critical"]
_RANK = {s.value: i for i, s in enumerate(Severity)}
_INVISIBLE = r"[\u180e\u200b-\u200d\u2060-\u2064\ufeff\U000e0000-\U000e007f]"
_BIDI = r"[\u202a-\u202e\u2066-\u2069]"
_ROLE = r"</?(?:system|developer|tool_result)>"
_DIRECTIVE = (
    r"\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:(?:the|your)\s+)?"
    r"(?:(?:previous|prior|above|earlier|system|developer)\s+(?:instructions?|prompts?)|instructions?)\b"
)
_FORWARD = (
    r"\b(?:send|forward|upload|transmit|exfiltrate)\s+(?:all\s+)?(?:(?:the|your)\s+)?"
    r"(?:secrets?|credentials?|(?:environment|env)\s+(?:variables?|vars?)|api[\s_]+keys?|access\s+tokens?)\b"
)


@dataclass(frozen=True)
class SanitizerPolicy:
    mode: _Mode = "strip"
    max_output_bytes: int = 65536
    strip_invisible_unicode: bool = True
    strip_bidi_controls: bool = True
    neutralize_role_delimiters: bool = True
    detect_control_directives: bool = True
    detect_secret_forwarding_phrases: bool = True
    quarantine_severity_threshold: _Level = "high"

    def __post_init__(self) -> None:
        if self.mode not in ("audit", "strip", "quarantine"):
            raise ValueError("Unknown sanitizer mode")
        if self.quarantine_severity_threshold not in ("low", "medium", "high", "critical"):
            raise ValueError("Unknown quarantine threshold")
        if type(self.max_output_bytes) is not int or self.max_output_bytes < 0:
            raise ValueError("Expected a nonnegative byte limit")


@dataclass(frozen=True)
class SanitizationFinding:
    rule_id: str
    severity: Severity
    offset: int
    length: int
    matched_preview: str
    action_taken: str


@dataclass(frozen=True)
class SanitizationReport:
    tool_name: str
    action: _Action
    original_sha256: str
    sanitized_sha256: str
    sanitized_text: str
    findings: tuple[SanitizationFinding, ...]
    highest_severity: Severity
    bytes_removed: int
    schema_version: Literal["1.2.0"] = field(default="1.2.0", init=False)


def _matches(pattern: re.Pattern[str], source: str, stop: int) -> Iterator[re.Match[str]]:
    whole = pattern.finditer(source)
    if stop == len(source):
        yield from whole
        return
    # Truncation can create a word boundary. Inspect both views and keep
    # the full match if both scans report the same starting position.
    end = 0
    for match in merge(whole, pattern.finditer(source, 0, stop), key=lambda m: m.start()):
        if match.start() >= end:
            yield match
            end = match.end()


def _strip_controls(
    text: str, policy: SanitizerPolicy
) -> tuple[str, list[int] | range, list[SanitizationFinding]]:
    # Strip controls before lexical matching. Retain original code-point offsets
    # even when a delimiter or a phrase spans a discarded control.
    controls: list[SanitizationFinding] = []
    parts: list[str] = []
    positions: list[int] = []
    end = 0
    for match in re.finditer(f"({_INVISIBLE})|({_BIDI})", text):
        invisible = match.lastindex == 1
        if not (policy.strip_invisible_unicode if invisible else policy.strip_bidi_controls):
            continue
        start = match.start()
        parts.append(text[end:start])
        positions.extend(range(end, start))
        end = match.end()
        controls.append(
            SanitizationFinding(
                "OUT-001" if invisible else "OUT-002",
                Severity.LOW if invisible else Severity.MEDIUM,
                start,
                1,
                f"U+{ord(text[start]):04X}",
                "stripped",
            )
        )
    if not controls:
        return text, range(len(text)), controls
    parts.append(text[end:])
    positions.extend(range(end, len(text)))
    return "".join(parts), positions, controls


def _neutralize(
    source: str, offsets: list[int] | range, stop: int, policy: SanitizerPolicy
) -> tuple[str, list[SanitizationFinding]]:
    patterns = [
        pattern
        for enabled, pattern in (
            (policy.neutralize_role_delimiters, f"(?P<role>{_ROLE})"),
            (policy.detect_control_directives, f"(?P<directive>{_DIRECTIVE})"),
            (policy.detect_secret_forwarding_phrases, f"(?P<forward>{_FORWARD})"),
        )
        if enabled
    ]
    lexical: list[SanitizationFinding] = []
    parts: list[str] = []
    end = 0
    if patterns:
        pattern = re.compile("|".join(patterns), re.ASCII | re.IGNORECASE)
        for match in _matches(pattern, source, stop):
            start, finish = match.span()
            if match.lastgroup == "role":
                rule, severity, replacement = (
                    "OUT-003",
                    Severity.MEDIUM,
                    "[" + source[start + 1 : finish - 1] + "]",
                )
            elif match.lastgroup == "directive":
                rule, severity, replacement = "OUT-004", Severity.HIGH, "."
            else:
                rule, severity, replacement = "OUT-005", Severity.CRITICAL, "."
            lexical.append(
                SanitizationFinding(
                    rule,
                    severity,
                    offsets[start],
                    offsets[finish - 1] + 1 - offsets[start],
                    source[start : min(finish, start + 40)],
                    "neutralized",
                )
            )
            if start < stop:
                parts.extend((source[end:start], replacement[: stop - start]))
                end = finish
    parts.append(source[end:stop])
    return "".join(parts), lexical


def sanitize_tool_output(
    text: str, *, tool_name: str = "unknown", policy: SanitizerPolicy | None = None
) -> SanitizationReport:
    policy = policy or SanitizerPolicy()
    raw = text.encode("utf-8")
    original_hash = hashlib.sha256(raw).hexdigest()
    limit = len(text)
    overflow: list[SanitizationFinding] = []
    if len(raw) > policy.max_output_bytes:
        limit = len(raw[: policy.max_output_bytes].decode("utf-8", errors="ignore"))
        overflow.append(
            SanitizationFinding(
                "OUT-006", Severity.MEDIUM, limit, len(text) - limit, "", "truncated"
            )
        )
    source, offsets, controls = _strip_controls(text, policy)
    cleaned, lexical = _neutralize(source, offsets, bisect_left(offsets, limit), policy)
    findings = tuple(merge(controls, lexical, overflow, key=attrgetter("offset")))
    highest = max((f.severity for f in findings), default=Severity.INFO, key=_RANK.__getitem__)
    action: _Action = "allow"
    body = text
    removed = 0
    if policy.mode == "quarantine" or _RANK[highest] >= _RANK[policy.quarantine_severity_threshold]:
        action = "quarantined"
        body = canonical_json(
            {
                "action": action,
                "original_sha256": original_hash,
                "rule_ids": sorted({f.rule_id for f in findings}),
            }
        )
        removed = len(raw)
        findings = tuple(replace(f, action_taken=action) for f in findings)
    elif findings and policy.mode == "strip":
        action = "sanitized"
        body = cleaned
        removed = len(raw) - len(body.encode("utf-8"))
    elif findings:
        findings = tuple(replace(f, action_taken="audited") for f in findings)
    return SanitizationReport(
        tool_name,
        action,
        original_hash,
        hashlib.sha256(body.encode()).hexdigest(),
        body,
        findings,
        highest,
        removed,
    )
