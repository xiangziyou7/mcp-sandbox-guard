"""Ordered offline replay with independent admission and taint state on each side."""

import json
import tomllib
from collections.abc import Iterable, Iterator
from decimal import Decimal
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, JsonValue, TypeAdapter, computed_field

from ._core import Decision, GuardModel
from .mcp_middleware import _bounded_lines, _decode
from .policy_firewall import FirewallPolicy, MCPPolicyFirewall, ToolCallRequest
from .policy_loader import _unique, load_policy
from .taint import TaintLabel, TaintPolicy, TaintTracker


class SimulationPolicy(GuardModel):
    firewall: FirewallPolicy = Field(default_factory=FirewallPolicy)
    taint: TaintPolicy = Field(default_factory=TaintPolicy)


def load_simulation_policy(path: Path) -> SimulationPolicy:
    """Accept ordinary inherited firewall files or a composite firewall/taint document."""
    with path.open("rb") as stream:
        if path.suffix.lower() == ".toml":
            data = tomllib.load(stream, parse_float=Decimal)
        elif path.suffix.lower() == ".json":
            data = json.load(stream, parse_float=Decimal, object_pairs_hook=_unique)
        else:
            raise ValueError("Expected a JSON or TOML policy")
    if isinstance(data, dict) and ("firewall" in data or "taint" in data):
        return SimulationPolicy.model_validate(data)
    return SimulationPolicy(firewall=load_policy(path, allow_privilege_expansion=True))


class _Event(GuardModel):
    session: str = Field(default="default", min_length=1)
    call_id: str | None = None
    timestamp: int | None = Field(default=None, ge=0, strict=True)


class ToolEvent(_Event, ToolCallRequest):
    kind: Literal["call"] = "call"
    output: JsonValue = None


class ShellEvent(_Event):
    kind: Literal["shell"]
    command: str = Field(min_length=1)
    tool: str = Field(default="shell", min_length=1)


class TaintEvent(_Event):
    kind: Literal["taint"]
    tool: str = Field(min_length=1)
    output: JsonValue
    arguments: dict[str, JsonValue] = Field(default_factory=dict)
    labels: tuple[TaintLabel, ...] = ()


ReplayEvent = ToolEvent | ShellEvent | TaintEvent
_EVENT = TypeAdapter[ReplayEvent](Annotated[ReplayEvent, Field(discriminator="kind")])


def _event(raw: object) -> ReplayEvent:
    if isinstance(raw, dict) and "kind" not in raw:
        raw = {"kind": "call", **raw}
    return _EVENT.validate_python(raw)


def read_events(path: Path) -> Iterator[ReplayEvent]:
    with path.open("rb") as stream:
        for line in _bounded_lines(stream, 1024 * 1024):
            yield _event(_decode(line))


class SimulationRow(GuardModel):
    event: int
    baseline: Decision
    candidate: Decision
    baseline_reasons: tuple[str, ...]
    candidate_reasons: tuple[str, ...]


class PolicySimulationReport(GuardModel):
    newly_blocked: tuple[SimulationRow, ...]
    newly_allowed: tuple[SimulationRow, ...]
    unchanged_allowed: tuple[SimulationRow, ...]
    unchanged_denied: tuple[SimulationRow, ...]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def strictness_delta(self) -> int:
        return len(self.newly_blocked) - len(self.newly_allowed)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def has_privilege_relaxation(self) -> bool:
        return bool(self.newly_allowed) or any(
            row.baseline == Decision.DENY and row.candidate == Decision.ASK
            for row in self.unchanged_denied
        )


class _Session:
    def __init__(self, policy: SimulationPolicy) -> None:
        self.now = 0
        self.firewall = MCPPolicyFirewall(policy.firewall, clock=lambda: self.now)
        self.tracker = TaintTracker(policy.taint)

    def evaluate(self, event: ReplayEvent, number: int) -> tuple[Decision, tuple[str, ...]]:
        if event.timestamp is not None:
            if event.timestamp < self.now:
                raise ValueError("Replay timestamps must be nondecreasing within a session")
            self.now = event.timestamp
        call_id = event.call_id if event.call_id is not None else str(number)
        if isinstance(event, TaintEvent):
            self.firewall.record_output(
                self.tracker,
                ToolCallRequest(tool=event.tool, arguments=event.arguments),
                call_id,
                event.output,
                labels=event.labels,
            )
            return Decision.ALLOW, ()
        if isinstance(event, ShellEvent):
            request = ToolCallRequest(tool=event.tool, arguments={"command": event.command})
        else:
            request = ToolCallRequest(
                tool=event.tool, arguments=event.arguments, tokens=event.tokens, cost=event.cost
            )
        receipt = self.firewall.check_call(
            request, shell_command=isinstance(event, ShellEvent), taint_tracker=self.tracker
        )
        if (
            receipt.decision == Decision.ALLOW
            and isinstance(event, ToolEvent)
            and "output" in event.model_fields_set
        ):
            self.firewall.record_output(self.tracker, request, call_id, event.output)
        return receipt.decision, receipt.violations


def simulate_policy_change(
    events: Iterable[object],
    baseline_policy: FirewallPolicy | SimulationPolicy,
    candidate_policy: FirewallPolicy | SimulationPolicy,
) -> PolicySimulationReport:
    policies = tuple(
        p if isinstance(p, SimulationPolicy) else SimulationPolicy(firewall=p)
        for p in (baseline_policy, candidate_policy)
    )
    sessions: dict[str, tuple[_Session, _Session]] = {}
    matrix: dict[tuple[bool, bool], list[SimulationRow]] = {
        (a, b): [] for a in (True, False) for b in (True, False)
    }
    for number, raw in enumerate(events, 1):
        event = _event(raw)
        if event.session not in sessions:
            sessions[event.session] = _Session(policies[0]), _Session(policies[1])
        base, candidate = sessions[event.session]
        before, left = base.evaluate(event, number)
        after, right = candidate.evaluate(event, number)
        if not isinstance(event, TaintEvent):
            matrix[before == Decision.ALLOW, after == Decision.ALLOW].append(
                SimulationRow(
                    event=number,
                    baseline=before,
                    candidate=after,
                    baseline_reasons=left,
                    candidate_reasons=right,
                )
            )
    if not any(matrix.values()):
        raise ValueError("Replay requires at least one decision event")
    return PolicySimulationReport(
        newly_blocked=tuple(matrix[True, False]),
        newly_allowed=tuple(matrix[False, True]),
        unchanged_allowed=tuple(matrix[True, True]),
        unchanged_denied=tuple(matrix[False, False]),
    )
