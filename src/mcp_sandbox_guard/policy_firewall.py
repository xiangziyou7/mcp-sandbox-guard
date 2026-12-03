"""Deterministic local admission checks and process-local accounting."""

import hashlib
import ipaddress
import re
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator
from decimal import Decimal
from fractions import Fraction
from pathlib import Path, PureWindowsPath
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from pydantic import (
    Field,
    GetJsonSchemaHandler,
    JsonValue,
    SerializerFunctionWrapHandler,
    field_validator,
    model_serializer,
)
from pydantic.json_schema import JsonSchemaValue

if TYPE_CHECKING:
    from pydantic_core import CoreSchema

    from .taint import TaintLabel, TaintTracker

from ._core import Decision, GuardModel, canonical_json, sha256_canonical
from .redactor import FailClosedRedactor
from .shell_analyzer import ShellAnalyzer

_PATH_KEYS = frozenset(
    (
        "path",
        "paths",
        "file",
        "filename",
        "directory",
        "cwd",
        "source_path",
        "destination_path",
        "output_path",
        "input_path",
    )
)
_URL_KEYS = frozenset(("url", "urls", "uri", "endpoint"))
_COMMAND_KEYS = frozenset(("command", "cmd", "script", "code"))
_SHELL_TOOLS = frozenset(
    (
        "shell",
        "bash",
        "sh",
        "zsh",
        "exec",
        "exec_command",
        "run_command",
        "run_shell",
        "execute_shell",
        "terminal",
    )
)
_HOST = re.compile(
    r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z",
    re.ASCII,
)
_NUMERIC = re.compile(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*\Z")


class ToolPolicyRule(GuardModel):
    tool: str = Field(min_length=1)
    decision: Decision = Decision.ALLOW
    path_fields: tuple[str, ...] = ()
    url_fields: tuple[str, ...] = ()
    shell_fields: tuple[str, ...] = ()


class FirewallPolicy(GuardModel):
    rules: tuple[ToolPolicyRule, ...] = ()
    default_decision: Decision = Decision.DENY
    allowed_roots: tuple[str, ...] = ()
    denied_paths: tuple[str, ...] = ()
    allowed_hosts: tuple[str, ...] = ()
    allowed_schemes: tuple[str, ...] = ("https",)
    max_argument_bytes: int = Field(default=65536, ge=1)
    max_calls_per_minute: int | None = Field(default=None, ge=0)
    max_total_tokens: int | None = Field(default=None, ge=0)
    max_total_cost: Decimal | None = Field(default=None, ge=0, max_digits=28, decimal_places=12)
    max_delegation_depth: int = Field(default=8, ge=0, strict=True)

    @model_serializer(mode="wrap")
    def _wire_policy(self, handler: SerializerFunctionWrapHandler) -> dict[str, object]:
        # Keep historical receipt fingerprints for policies with the default depth.
        data: dict[str, object] = handler(self)
        if self.max_delegation_depth == 8:
            data.pop("max_delegation_depth", None)
        return data

    @classmethod
    def __get_pydantic_json_schema__(
        cls, core_schema: "CoreSchema", handler: GetJsonSchemaHandler
    ) -> JsonSchemaValue:
        # The wrapper only omits an optional default. Describe the model's typed
        # fields in both modes instead of its serializer's generic dict return type.
        if core_schema["type"] == "model":
            return handler(
                {key: value for key, value in core_schema.items() if key != "serialization"}
            )
        return handler(core_schema)

    @field_validator("default_decision")
    @classmethod
    def explicit_allow(cls, decision: Decision) -> Decision:
        if decision == Decision.ALLOW:
            raise ValueError("allow requires an explicit tool rule")
        return decision

    @field_validator("rules")
    @classmethod
    def unique_tools(cls, rules: tuple[ToolPolicyRule, ...]) -> tuple[ToolPolicyRule, ...]:
        if len({r.tool for r in rules}) != len(rules):
            raise ValueError("duplicate tool rule")
        return rules


class ToolCallRequest(GuardModel):
    tool: str = Field(min_length=1)
    arguments: dict[str, JsonValue] = Field(default_factory=dict)
    tokens: int = Field(default=0, ge=0, strict=True)
    cost: Decimal = Field(default=Decimal(0), ge=0, max_digits=28, decimal_places=12)


class PolicyDecisionReceipt(GuardModel):
    policy_sha256: str
    request_sha256: str
    decision: Decision
    violations: tuple[str, ...]
    redacted_arguments: JsonValue


def _canonical_path(raw: str, base: Path) -> Path:
    if not raw or "\x00" in raw:
        raise ValueError("invalid path")
    uniform = raw.replace("\\", "/")
    win = PureWindowsPath(uniform)
    if uniform.startswith("//") or (win.drive and not Path(uniform).is_absolute()):
        raise ValueError("ambiguous drive")
    parts = win.parts[1:] if win.anchor else win.parts
    if any(
        ":" in p
        or (p not in (".", "..") and p.endswith((" ", ".")))
        or re.fullmatch(r"(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?", p, re.IGNORECASE)
        for p in parts
    ):
        raise ValueError("ambiguous path component")
    return (base / uniform).resolve()


def _public_url(raw: str, policy: FirewallPolicy) -> bool:
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in raw) or "\\" in raw:
        return False
    try:
        url = urlsplit(raw)
        host = (url.hostname or "").lower().removesuffix(".")
        if (
            url.scheme not in policy.allowed_schemes
            or not host
            or "@" in url.netloc
            or "%" in url.netloc
            or url.port == 0
        ):
            return False
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            if not _HOST.fullmatch(host) or _NUMERIC.fullmatch(host):
                return False
            if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
                return False
        else:
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
                ip = ip.ipv4_mapped
            if not ip.is_global or ip.is_multicast:
                return False
        return host in {h.lower().removesuffix(".") for h in policy.allowed_hosts}
    except (UnicodeError, ValueError):
        return False


def _fields(value: JsonValue) -> Iterator[tuple[str, JsonValue]]:
    if isinstance(value, dict):
        for key, child in value.items():
            yield key, child
            yield from _fields(child)
    elif isinstance(value, list):
        for item in value:
            yield from _fields(item)


class MCPPolicyFirewall:
    def __init__(
        self,
        policy: FirewallPolicy | None = None,
        *,
        redactor: FailClosedRedactor | None = None,
        analyzer: ShellAnalyzer | None = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.policy = policy or FirewallPolicy()
        self.policy_sha256 = sha256_canonical(self.policy)
        self.redactor = redactor or FailClosedRedactor()
        self.analyzer = analyzer or ShellAnalyzer()
        self._rules = {r.tool: r for r in self.policy.rules}
        self._base = Path.cwd().resolve()
        self._clock = clock
        self._lock = threading.Lock()
        self._admitted: deque[float] = deque()
        self._tokens = 0
        self._cost = Fraction(0)

    def _path_ok(self, raw: str) -> bool:
        try:
            roots = tuple(_canonical_path(p, self._base) for p in self.policy.allowed_roots)
            if not roots:
                return False
            path = _canonical_path(raw, roots[0])
            if not any(path.is_relative_to(root) for root in roots):
                return False
            return not any(
                path.is_relative_to(_canonical_path(p, roots[0])) for p in self.policy.denied_paths
            )
        except (OSError, RuntimeError, ValueError):
            return False

    def _admit(self, request: ToolCallRequest) -> str | None:
        policy = self.policy
        with self._lock:
            now = self._clock()
            while self._admitted and self._admitted[0] <= now - 60:
                self._admitted.popleft()
            if (
                policy.max_calls_per_minute is not None
                and len(self._admitted) >= policy.max_calls_per_minute
            ):
                return "rate-limit"
            tokens = self._tokens + request.tokens
            cost = self._cost + Fraction(request.cost)
            if policy.max_total_tokens is not None and tokens > policy.max_total_tokens:
                return "token-budget"
            if policy.max_total_cost is not None and cost > policy.max_total_cost:
                return "cost-budget"
            if policy.max_calls_per_minute is not None:
                self._admitted.append(now)
            self._tokens, self._cost = tokens, cost
            return None

    def _admit_reviewed(
        self, request: ToolCallRequest, receipt: PolicyDecisionReceipt
    ) -> PolicyDecisionReceipt:
        """Reserve quota after the guard obtains explicit approval for this ASK."""
        reason = self._admit(request)
        return receipt.model_copy(
            update={
                "decision": Decision.DENY if reason else Decision.ALLOW,
                "violations": (reason,) if reason else (),
            }
        )

    def check_call(
        self,
        request: ToolCallRequest,
        *,
        shell_command: bool = False,
        taint_tracker: "TaintTracker | None" = None,
    ) -> PolicyDecisionReceipt:
        encoded = canonical_json(request)
        digest = hashlib.sha256(encoded.encode("ascii")).hexdigest()
        request = ToolCallRequest.model_validate_json(encoded)
        args = request.arguments
        rule = self._rules.get(request.tool)
        oversized = len(canonical_json(args)) > self.policy.max_argument_bytes
        if taint_tracker is not None and not oversized:
            flow = taint_tracker.check_sink(
                request.tool,
                args,
                external=bool(rule and rule.url_fields),
                high_risk=shell_command or bool(rule and rule.shell_fields),
            )
            if not flow.allowed:
                return PolicyDecisionReceipt(
                    policy_sha256=self.policy_sha256,
                    request_sha256=digest,
                    decision=Decision.DENY,
                    violations=(flow.reason,),
                    redacted_arguments="[OMITTED]",
                )
        decision = rule.decision if rule else self.policy.default_decision
        issues: set[str] = set()
        if decision == Decision.DENY:
            issues.add("tool-denied")
        clean: JsonValue
        if oversized:
            issues.add("argument-size")
            clean = "[OMITTED]"
        else:
            clean = self.redactor.redact_value(args)
            if clean != args:
                issues.add("sensitive-arguments")
            path_keys = set(rule.path_fields if rule else ())
            url_keys = set(rule.url_fields if rule else ())
            shell_keys = set(rule.shell_fields if rule else ())
            for required in path_keys | url_keys | shell_keys:
                if required not in args:
                    issues.add("required-field")
            shell_tool = shell_command or request.tool.lower().split(".")[-1] in _SHELL_TOOLS
            inspected = False
            ask = False
            for key, value in _fields(args):
                path_field = key in path_keys or key.lower() in _PATH_KEYS
                url_field = key in url_keys or key.lower() in _URL_KEYS
                if path_field or url_field:
                    values = value if isinstance(value, list) else [value]
                    if path_field and (
                        not values
                        or not all(isinstance(v, str) and self._path_ok(v) for v in values)
                    ):
                        issues.add("path-policy")
                    if url_field and (
                        not values
                        or not all(
                            isinstance(v, str) and _public_url(v, self.policy) for v in values
                        )
                    ):
                        issues.add("egress-policy")
                if key in shell_keys or (shell_tool and key.lower() in _COMMAND_KEYS):
                    inspected = True
                    if not isinstance(value, str) or not value.strip():
                        issues.add("shell-argument")
                    else:
                        verdict = self.analyzer.scan(value).decision
                        if verdict == Decision.DENY:
                            issues.add("shell-policy")
                        ask |= verdict == Decision.ASK
            if shell_tool and not inspected:
                issues.add("shell-argument")
            if ask and decision == Decision.ALLOW:
                decision = Decision.ASK
        if not issues and decision == Decision.ALLOW and (reason := self._admit(request)):
            issues.add(reason)
        return PolicyDecisionReceipt(
            policy_sha256=self.policy_sha256,
            request_sha256=digest,
            decision=Decision.DENY if issues else decision,
            violations=tuple(sorted(issues)),
            redacted_arguments=clean,
        )

    def inspect_output(self, value: object) -> JsonValue:
        clean = self.redactor.redact_value(value)
        self.redactor.assert_redacted(clean)
        return clean

    def record_output(
        self,
        tracker: "TaintTracker",
        request: ToolCallRequest,
        call_id: str,
        output: JsonValue,
        *,
        labels: tuple["TaintLabel", ...] = (),
    ) -> None:
        """Observe an admitted response using this adapter's declared fields and redactor."""
        from .taint import TaintLabel

        rule = self._rules.get(request.tool)
        tracker.record_output(
            request.tool,
            call_id,
            output,
            arguments=request.arguments,
            path_fields=rule.path_fields if rule else (),
            redactor=self.redactor,
            labels=(*labels, TaintLabel.UNTRUSTED_WEB) if rule and rule.url_fields else labels,
        )
