"""Offline MCP JSON-RPC dispatch and bounded, per-frame transcript auditing."""

import json
from collections.abc import Callable, Iterable, Iterator
from io import BufferedIOBase, RawIOBase, TextIOBase
from typing import Literal, Protocol

from pydantic import JsonValue, TypeAdapter

from ._core import Decision, GuardModel, canonical_json
from .policy_firewall import MCPPolicyFirewall, PolicyDecisionReceipt, ToolCallRequest
from .taint import TaintTracker

Handler = Callable[[str, dict[str, JsonValue]], object]
ApprovalCallback = Callable[[PolicyDecisionReceipt], bool]
_DEFAULT_METHODS = ("initialize", "notifications/initialized", "ping", "tools/list")
_DEFAULT_LIMIT = 1024 * 1024
_JSON_VALUE = TypeAdapter[JsonValue](JsonValue)
RpcResponse = dict[str, JsonValue]


class RpcAuditRecord(GuardModel):
    line: int
    status: Literal["allow", "ask", "deny", "invalid", "error"]
    response: RpcResponse | None
    receipt: PolicyDecisionReceipt | None = None


def _error(request_id: JsonValue, code: int, message: str, data: JsonValue = None) -> RpcResponse:
    detail: dict[str, JsonValue] = {"code": code, "message": message}
    if data is not None:
        detail["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": detail}


def _invalid(line: int, code: int = -32600, request_id: JsonValue = None) -> RpcAuditRecord:
    message = {-32700: "Parse error", -32600: "Invalid Request", -32602: "Invalid Params"}[code]
    return RpcAuditRecord(line=line, status="invalid", response=_error(request_id, code, message))


def _decode(raw: str | bytes) -> object:
    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        obj = dict(items)
        if len(obj) != len(items):
            raise ValueError("Duplicate JSON-RPC member")
        return obj

    def invalid_constant(_: str) -> None:
        raise ValueError("Invalid JSON number")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid_constant)


class MCPJsonRpcGuard:
    def __init__(
        self,
        firewall: MCPPolicyFirewall | None = None,
        *,
        approval_callback: ApprovalCallback | None = None,
        passthrough_methods: Iterable[str] = _DEFAULT_METHODS,
        taint_tracker: TaintTracker | None = None,
    ):
        self.firewall = firewall or MCPPolicyFirewall()
        self.approval_callback = approval_callback
        self.passthrough_methods = frozenset(passthrough_methods)
        self.taint_tracker = taint_tracker

    def handle(self, frame: object, handler: Handler | None = None) -> RpcResponse | None:
        """Return a wire response, or None for a valid lifecycle notification."""
        return self._process(frame, handler, 1).response

    def _process(self, frame: object, handler: Handler | None, line: int) -> RpcAuditRecord:
        if not isinstance(frame, dict) or frame.get("jsonrpc") != "2.0":
            return _invalid(line)
        method, request_id = frame.get("method"), frame.get("id")
        if (
            not isinstance(method, str)
            or not method
            or isinstance(request_id, bool)
            or not isinstance(request_id, (str, int, type(None)))
            or "result" in frame
            or "error" in frame
        ):
            return _invalid(line)
        try:
            if self.firewall.inspect_output(request_id) != request_id:
                return _invalid(line)
        except (ValueError, RecursionError):
            return _invalid(line)
        notification = "id" not in frame
        if notification and method == "tools/call":
            return _invalid(line)
        params = frame.get("params", {})
        if not isinstance(params, dict):
            return _invalid(line, -32602, request_id)

        receipt = None
        try:
            canonical_json(frame)
            if method == "tools/call":
                name, arguments = params.get("name"), params.get("arguments")
                if not isinstance(name, str) or not name or not isinstance(arguments, dict):
                    return _invalid(line, -32602, request_id)
                request = ToolCallRequest(tool=name, arguments=arguments)
                receipt = (
                    self.firewall.check_call(request, taint_tracker=self.taint_tracker)
                    if self.taint_tracker
                    else self.firewall.check_call(request)
                )
                arguments = request.arguments
                receipt = PolicyDecisionReceipt.model_validate(
                    self.firewall.inspect_output(receipt.model_dump(mode="json"))
                )
            elif method in self.passthrough_methods:
                name, arguments = method, params
            else:
                return RpcAuditRecord(
                    line=line,
                    status="deny",
                    response=None
                    if notification
                    else _error(request_id, -32601, "Method not found"),
                )
        except (ValueError, TypeError, RecursionError, OverflowError):
            return _invalid(line, -32602, request_id)
        except Exception:
            if self.taint_tracker is None:
                raise
            return RpcAuditRecord(
                line=line,
                status="error",
                response=None if notification else _error(request_id, -32603, "Internal error"),
            )

        try:
            if (
                receipt
                and receipt.decision == Decision.ASK
                and self.approval_callback is not None
                and self.approval_callback(receipt.model_copy(deep=True)) is True
            ):
                receipt = self.firewall._admit_reviewed(request, receipt)
            if receipt and receipt.decision != Decision.ALLOW:
                denied = receipt.decision == Decision.DENY
                data = self.firewall.inspect_output({"receipt": receipt.model_dump(mode="json")})
                return RpcAuditRecord(
                    line=line,
                    status="deny" if denied else "ask",
                    receipt=receipt,
                    response=_error(
                        request_id,
                        -32001 if denied else -32002,
                        "Policy denied" if denied else "Approval required",
                        data,
                    ),
                )
            payload = (
                handler(name, arguments)
                if handler is not None
                else {"authorized": True, "name": name, "arguments": arguments}
            )
            response = self.firewall.inspect_output(
                {"jsonrpc": "2.0", "id": request_id, "result": payload}
            )
            if self.taint_tracker and handler is not None and method == "tools/call":
                self.firewall.record_output(
                    self.taint_tracker,
                    request,
                    str(request_id),
                    _JSON_VALUE.validate_python(payload),
                )
            if not isinstance(response, dict) or "result" not in response:
                raise ValueError("Invalid redacted response")
            canonical_json(response)
            return RpcAuditRecord(
                line=line,
                status="allow",
                receipt=receipt,
                response=None if notification else response,
            )
        except Exception:  # noqa: BLE001 - host exceptions must not cross the RPC boundary
            # Host callbacks and output checks can fail with secret-bearing exceptions.
            return RpcAuditRecord(
                line=line,
                status="error",
                receipt=receipt,
                response=None if notification else _error(request_id, -32603, "Internal error"),
            )

    def guard_ndjson_stream(
        self,
        lines: Iterable[str | bytes],
        handler: Handler | None = None,
        *,
        max_line_bytes: int = _DEFAULT_LIMIT,
    ) -> Iterator[RpcAuditRecord]:
        if max_line_bytes < 1:
            raise ValueError("Expected a positive byte limit")
        if isinstance(lines, (BufferedIOBase, RawIOBase, TextIOBase)):
            lines = _bounded_lines(lines, max_line_bytes)
        for number, raw in enumerate(lines, 1):
            try:
                if len(raw) > max_line_bytes or (
                    isinstance(raw, str) and len(raw.encode("utf-8")) > max_line_bytes
                ):
                    yield _invalid(number)
                    continue
                frame = _decode(raw)
            except (ValueError, RecursionError):
                yield _invalid(number, -32700)
                continue
            yield self._process(frame, handler, number)


def guard_ndjson_stream(
    lines: Iterable[str | bytes],
    handler: Handler | None = None,
    *,
    firewall: MCPPolicyFirewall | None = None,
    max_line_bytes: int = _DEFAULT_LIMIT,
) -> Iterator[RpcAuditRecord]:
    return MCPJsonRpcGuard(firewall).guard_ndjson_stream(
        lines, handler, max_line_bytes=max_line_bytes
    )


class _LineReader(Protocol):
    def readline(self, size: int, /) -> str | bytes: ...


def _bounded_lines(stream: _LineReader, limit: int) -> Iterator[str | bytes]:
    while chunk := stream.readline(limit + 1):
        if len(chunk) > limit:
            while chunk and chunk[-1:] not in (b"\n", "\n"):
                chunk = stream.readline(limit + 1)
            yield b"!" * (limit + 1)
        else:
            yield chunk
