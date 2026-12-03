"""Seeded, offline invariant checks on synthetic inputs. No generated code is executed."""

import random
import shlex
import string
from collections.abc import Callable
from decimal import Decimal
from time import process_time

from pydantic import computed_field

from ._core import Decision, GuardModel, canonical_json, sha256_canonical
from .policy_firewall import FirewallPolicy, MCPPolicyFirewall, ToolCallRequest, ToolPolicyRule
from .redactor import FailClosedRedactor
from .shell_analyzer import ShellAnalyzer


class FuzzFailure(GuardModel):
    iteration: int
    invariant: str


class FuzzReport(GuardModel):
    seed: int
    iterations: int
    checks_run: int
    failures: tuple[FuzzFailure, ...]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def passed(self) -> bool:
        return not self.failures

    @computed_field  # type: ignore[prop-decorator]
    @property
    def sha256(self) -> str:
        return sha256_canonical(
            {
                "seed": self.seed,
                "iterations": self.iterations,
                "checks_run": self.checks_run,
                "failures": [f.model_dump() for f in self.failures],
                "passed": self.passed,
            }
        )


def run_security_fuzz(seed: int = 2026, iterations: int = 150) -> FuzzReport:
    if iterations < 1:
        raise ValueError("Expected a positive iteration count")
    rng = random.Random(seed)
    analyzer = ShellAnalyzer()
    redactor = FailClosedRedactor()
    failures: list[FuzzFailure] = []
    checks_run = 0

    def shell() -> bool:
        pieces = ("x", "'a b'", '"quoted"', "$'\\x61'", "\\", "# comment\n", "\\\n", "\\\r\n")
        cmd = rng.choice(("printf ", "echo ", "true ")) + " ".join(
            rng.choices(pieces, k=rng.randrange(1, 24))
        )
        if rng.randrange(2):
            cmd = "python -c " + shlex.quote("print(" + repr(cmd) + ")")
        for _ in range(rng.randrange(4)):
            cmd = "bash -c " + shlex.quote(cmd)
        start = process_time()
        one = analyzer.scan(cmd).model_dump(exclude={"elapsed_ms"})
        two = analyzer.scan(cmd).model_dump(exclude={"elapsed_ms"})
        return one == two and process_time() - start < 2

    def redaction() -> bool:
        body = "".join(rng.choices(string.ascii_letters, k=rng.randrange(16, 48)))
        quote = rng.choice(("'", '"'))
        sample = rng.choice(
            (
                "ghp_" + body,
                f"Bearer {body}",
                "token=" + quote + body,
                f"https://user:{body}@example.org",
                "-----BEGIN "
                + "PRIVATE KEY-----\n"
                + body
                + "\n"
                + rng.choice(("", "-----END " + "PRIVATE KEY-----")),
                canonical_json({"api_key": body}),
            )
        )
        for _ in range(rng.randrange(4)):
            sample = canonical_json({"fixture": sample})
        clean = redactor.redact_value(sample)
        return (
            isinstance(clean, str)
            and body not in clean
            and clean == redactor.redact_value(clean)
            and redactor.find_secret_markers(clean) == ()
        )

    def firewall() -> bool:
        budget = rng.randint(1, 64)
        cost = Decimal(rng.randint(1, 100)).scaleb(-2)
        host = rng.choice(("127.0.0.1", "10.0.0.1", "[::1]", "[fd00::1]"))
        guard = MCPPolicyFirewall(
            FirewallPolicy(
                rules=(
                    ToolPolicyRule(tool="read"),
                    ToolPolicyRule(tool="review", decision=Decision.ASK),
                ),
                allowed_roots=("fixtures",),
                denied_paths=("private",),
                allowed_hosts=(host.strip("[]"),),
                max_argument_bytes=128,
                max_calls_per_minute=1,
                max_total_tokens=budget,
                max_total_cost=cost,
            ),
            clock=lambda: 0.0,
            analyzer=analyzer,
            redactor=redactor,
        )
        valid = ToolCallRequest(tool="read", tokens=budget, cost=cost)
        path = rng.choice(("../outside", "private", "private/sub", "x\x00y", "a:relative"))
        rejected = [
            (valid.model_copy(update={"tool": "unknown"}), Decision.DENY),
            (valid.model_copy(update={"tool": "review"}), Decision.ASK),
            (valid.model_copy(update={"arguments": {"path": path}}), Decision.DENY),
            (valid.model_copy(update={"arguments": {"url": f"https://{host}/"}}), Decision.DENY),
            (
                valid.model_copy(update={"arguments": {"text": "x" * rng.randint(129, 512)}}),
                Decision.DENY,
            ),
            (valid.model_copy(update={"tokens": budget + 1}), Decision.DENY),
            (valid.model_copy(update={"cost": cost + 1}), Decision.DENY),
        ]
        rng.shuffle(rejected)
        return (
            all(guard.check_call(req).decision == expected for req, expected in rejected)
            and guard.check_call(valid).decision == Decision.ALLOW
            and guard.check_call(valid).decision == Decision.DENY
        )

    checks: tuple[tuple[str, Callable[[], bool]], ...] = (
        ("shell", shell),
        ("redaction", redaction),
        ("firewall", firewall),
    )
    for iteration in range(iterations):
        for name, check in checks:
            checks_run += 1
            try:
                passed = check()
            except Exception:  # noqa: BLE001 - any exception is a failed invariant
                passed = False
            if not passed:
                failures.append(FuzzFailure(iteration=iteration, invariant=name))
    return FuzzReport(
        seed=seed, iterations=iterations, checks_run=checks_run, failures=tuple(failures)
    )
