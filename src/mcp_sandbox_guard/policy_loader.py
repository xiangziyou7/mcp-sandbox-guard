"""Load local policy documents and compare their effective security boundaries."""

import json
import tomllib
from decimal import Decimal
from pathlib import Path, PureWindowsPath

from pydantic import computed_field

from ._core import Decision, GuardModel, sha256_canonical
from .policy_firewall import FirewallPolicy, ToolPolicyRule, _canonical_path


class PolicyChange(GuardModel):
    field: str
    value: str
    operation: str
    tool: str | None = None
    covered_paths: tuple[str, ...] = ()
    rule: ToolPolicyRule | None = None


class PolicyDiff(GuardModel):
    escalations: tuple[PolicyChange, ...]
    restrictions: tuple[PolicyChange, ...]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def is_escalation(self) -> bool:
        return bool(self.escalations)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def sha256(self) -> str:
        return sha256_canonical(
            {
                k: [c.model_dump() for c in changes]
                for k, changes in (
                    ("escalations", self.escalations),
                    ("restrictions", self.restrictions),
                )
            }
        )

    def summary(self) -> str:
        return (
            f"{len(self.escalations)} escalations, {len(self.restrictions)} restrictions"
            f"\nPolicy diff SHA-256 {self.sha256}"
        )


class PolicyEscalationError(ValueError):
    def __init__(self, diff: PolicyDiff):
        self.diff = diff
        fields = ", ".join(sorted({c.field for c in diff.escalations}))
        super().__init__(f"Policy inheritance expands privileges ({fields})")


def _paths(policy: FirewallPolicy) -> tuple[dict[Path, str], dict[Path, str]]:
    cwd = Path.cwd()
    roots = {_canonical_path(p, cwd): p for p in policy.allowed_roots}
    first = next(iter(roots), cwd)
    return roots, {_canonical_path(p, first): p for p in policy.denied_paths}


def diff_policies(base: FirewallPolicy, candidate: FirewallPolicy) -> PolicyDiff:
    """Compare permissions in the same working directory used to create the firewall."""
    groups: dict[bool, list[PolicyChange]] = {True: [], False: []}
    rank = {Decision.DENY: 0, Decision.ASK: 1, Decision.ALLOW: 2}

    def record(
        wider: bool,
        field: str,
        value: str,
        operation: str,
        tool: str | None = None,
        covered_paths: tuple[str, ...] = (),
        rule: ToolPolicyRule | None = None,
    ) -> None:
        groups[wider].append(
            PolicyChange(
                field=field,
                value=value,
                operation=operation,
                tool=tool,
                covered_paths=covered_paths,
                rule=rule,
            )
        )

    def sets(
        field: str, old: set[str], new: set[str], adding_widens: bool, tool: str | None = None
    ) -> None:
        for item in new - old:
            record(adding_widens, field, item, "add", tool)
        for item in old - new:
            record(not adding_widens, field, item, "remove", tool)

    def decision(field: str, before: Decision, after: Decision, tool: str | None = None) -> None:
        if before != after:
            record(rank[after] > rank[before], field, f"{before} -> {after}", "change", tool)

    decision("default_decision", base.default_decision, candidate.default_decision)
    old_rules = {r.tool: r for r in base.rules}
    new_rules = {r.tool: r for r in candidate.rules}
    for name in old_rules.keys() | new_rules.keys():
        old, new = old_rules.get(name), new_rules.get(name)
        if old is None:
            record(True, "rules", name, "add", rule=new)
        elif new is None:
            # Removing a rule can expose an ASK fallback and drop required-field checks.
            fallback = candidate.default_decision
            wider = fallback == Decision.ASK and (
                old.decision == Decision.DENY
                or bool(old.path_fields or old.url_fields or old.shell_fields)
            )
            record(wider, "rules", name, "remove", rule=old)
        else:
            decision("decision", old.decision, new.decision, name)
            for field in ("path_fields", "url_fields", "shell_fields"):
                sets(field, set(getattr(old, field)), set(getattr(new, field)), False, name)

    def hosts(policy: FirewallPolicy) -> set[str]:
        return {host.lower().removesuffix(".") for host in policy.allowed_hosts}

    sets("allowed_hosts", hosts(base), hosts(candidate), True)
    sets("allowed_schemes", set(base.allowed_schemes), set(candidate.allowed_schemes), True)
    old_roots, old_denies = _paths(base)
    new_roots, new_denies = _paths(candidate)
    for field, before, after, adding_widens in (
        ("allowed_roots", old_roots, new_roots, True),
        ("denied_paths", old_denies, new_denies, False),
    ):
        for path in after.keys() - before.keys():
            if not any(path.is_relative_to(p) for p in before):
                covered = tuple(sorted(raw for p, raw in before.items() if p.is_relative_to(path)))
                record(adding_widens, field, after[path], "add", covered_paths=covered)
        for path in before.keys() - after.keys():
            if not any(path.is_relative_to(p) for p in after):
                # An inherited relative denial can move with a tightened first root.
                if (
                    field == "denied_paths"
                    and before[path] in candidate.denied_paths
                    and not any(path.is_relative_to(p) or p.is_relative_to(path) for p in new_roots)
                ):
                    continue
                covered = tuple(sorted(raw for p, raw in after.items() if p.is_relative_to(path)))
                record(not adding_widens, field, before[path], "remove", covered_paths=covered)

    for cap in (
        "max_argument_bytes",
        "max_calls_per_minute",
        "max_total_tokens",
        "max_total_cost",
        "max_delegation_depth",
    ):
        left, right = getattr(base, cap), getattr(candidate, cap)
        if left != right:
            record(
                right is None or (left is not None and right > left),
                cap,
                f"{left} -> {right}",
                "change",
            )

    def ordered(changes: list[PolicyChange]) -> tuple[PolicyChange, ...]:
        return tuple(sorted(changes, key=lambda c: (c.field, c.tool or "", c.operation, c.value)))

    return PolicyDiff(escalations=ordered(groups[True]), restrictions=ordered(groups[False]))


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON policy key")
    return result


def load_policy(
    path: str | Path, *, allow_privilege_expansion: bool = False, max_depth: int = 8
) -> FirewallPolicy:
    """Resolve extends inside the entry document's directory. Depth counts parent links."""
    entry = Path(path).resolve(strict=True)
    if not 0 <= max_depth <= 8:
        raise ValueError("Policy inheritance depth must be between 0 and 8")

    def load(current: Path, seen: tuple[Path, ...]) -> FirewallPolicy:
        if current in seen:
            raise ValueError("Policy inheritance cycle")
        if len(seen) > max_depth:
            raise ValueError("Policy inheritance depth exceeded")
        if not current.is_relative_to(entry.parent) or not current.is_file():
            raise ValueError("Policy file outside policy directory or not a regular file")
        if current.suffix.lower() == ".toml":
            with current.open("rb") as stream:
                data = tomllib.load(stream, parse_float=Decimal)
        elif current.suffix.lower() == ".json":
            data = json.loads(current.read_bytes(), parse_float=Decimal, object_pairs_hook=_unique)
        else:
            raise ValueError("Expected a .toml or .json policy file")
        if not isinstance(data, dict):
            raise ValueError("Policy must be an object")  # noqa: TRY004 - invalid file content
        if "extends" not in data:
            return FirewallPolicy.model_validate(data)
        reference = data.pop("extends")
        if not isinstance(reference, str) or not reference or PureWindowsPath(reference).anchor:
            raise ValueError("Expected a relative extends path")
        parent = load(_canonical_path(reference, current.parent), (*seen, current))
        child = FirewallPolicy.model_validate({**parent.model_dump(), **data})
        diff = diff_policies(parent, child)
        if diff.is_escalation and not allow_privilege_expansion:
            raise PolicyEscalationError(diff)
        return child

    return load(entry, ())
