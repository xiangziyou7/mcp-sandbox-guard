"""Wall-clock and byte bounds for trusted local executables and importable callables."""

import json
import os
import signal
import subprocess
import sys
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from time import monotonic
from types import ModuleType
from typing import BinaryIO

from pydantic import Field, JsonValue

from ._core import Decision, GuardModel, canonical_json
from .policy_firewall import FirewallPolicy, MCPPolicyFirewall, ToolCallRequest, ToolPolicyRule
from .redactor import OMITTED, FailClosedRedactor, RedactionPolicy

if sys.platform == "win32":
    from ._windows import WindowsJob


class SandboxConfig(GuardModel):
    timeout_seconds: float = Field(default=5, gt=0)
    max_stdout_bytes: int = Field(default=65536, ge=0)
    max_stderr_bytes: int = Field(default=65536, ge=0)
    env_allowlist: tuple[str, ...] = ()
    scrub_outputs: bool = True
    extra_secrets: tuple[str, ...] = Field(default=(), repr=False)


class SandboxExecutionResult(GuardModel):
    exit_code: int
    timed_out: bool
    truncated_stdout: bool
    truncated_stderr: bool
    stdout: str
    stderr: str
    elapsed_ms: float
    redaction_applied: bool


@dataclass
class _Capture:
    limit: int
    data: bytearray = field(default_factory=bytearray)
    truncated: bool = False
    failed: bool = False

    def drain(self, pipe: BinaryIO) -> None:
        try:
            with pipe:
                while block := pipe.read(32768):
                    remaining = self.limit - len(self.data)
                    self.data.extend(block[:remaining])
                    self.truncated |= len(block) > remaining
        except OSError:
            self.failed = True

    def render(self, redactor: FailClosedRedactor | None) -> str:
        if self.failed:
            raise OSError("capture failed")
        if self.truncated and redactor:
            return OMITTED[: self.limit]
        text = self.data.decode("utf-8", "replace")
        if redactor:
            clean = redactor.redact_value(text)
            text = str(clean)
            redactor.assert_redacted(text)
        encoded = text.encode("utf-8")
        if len(encoded) > self.limit and redactor:
            return OMITTED[: self.limit]
        return encoded[: self.limit].decode("utf-8", "ignore")


def _feed(pipe: BinaryIO, payload: bytes) -> None:
    try:
        with pipe:
            pipe.write(payload)
    except (BrokenPipeError, OSError):
        pass


_WORKER = """
import contextlib, importlib, json, sys
locations, module, name, args, kwargs = json.load(sys.stdin)
sys.path.extend(locations)
with contextlib.redirect_stdout(sys.stderr):
    fn = importlib.import_module(module)
    for part in name.split('.'):
        fn = getattr(fn, part)
    value = fn(*args, **kwargs)
json.dump(value, sys.stdout, allow_nan=False, ensure_ascii=True)
"""


class SandboxRunner:
    def __init__(
        self, config: SandboxConfig | None = None, *, firewall: MCPPolicyFirewall | None = None
    ):
        self.config = config or SandboxConfig()
        self.redactor = FailClosedRedactor(RedactionPolicy(extra_secrets=self.config.extra_secrets))
        self.firewall = firewall

    def _execute(
        self, argv: Sequence[str], cwd: Path | None, payload: bytes | None, scrub: bool
    ) -> SandboxExecutionResult:
        if isinstance(argv, (bytes, str)) or not argv:
            raise ValueError("expected a nonempty argv sequence")
        cfg = self.config
        env = {k: os.environ[k] for k in cfg.env_allowlist if k in os.environ}
        begin = monotonic()
        win = sys.platform == "win32"
        process = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL if payload is None else subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=not win,
            creationflags=4 if win else 0,
        )
        stdout = _Capture(cfg.max_stdout_bytes)
        stderr = _Capture(cfg.max_stderr_bytes)
        workers: list[threading.Thread] = []
        timed_out = False
        stop_job: Callable[[], None] | None = None
        try:
            if sys.platform == "win32":
                stop_job = WindowsJob(process.pid).stop
            assert process.stdout and process.stderr
            for capture, stream in ((stdout, process.stdout), (stderr, process.stderr)):
                thread = threading.Thread(target=capture.drain, args=(stream,), daemon=True)
                thread.start()
                workers.append(thread)
            if payload is not None and process.stdin:
                thread = threading.Thread(target=_feed, args=(process.stdin, payload), daemon=True)
                thread.start()
                workers.append(thread)
            try:
                process.wait(timeout=max(0, cfg.timeout_seconds - (monotonic() - begin)))
            except subprocess.TimeoutExpired:
                timed_out = True
        finally:
            try:
                if sys.platform == "win32":
                    if stop_job is not None:
                        stop_job()
                    else:
                        process.kill()
                else:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            finally:
                process.wait()
                for thread in workers:
                    thread.join(timeout=0.5)
                if any(t.is_alive() for t in workers):
                    raise RuntimeError("child stream did not close")
                for pipe in (process.stdout, process.stderr, process.stdin):
                    if pipe:
                        pipe.close()
        redactor = self.redactor if scrub else None
        return SandboxExecutionResult(
            exit_code=process.returncode,
            timed_out=timed_out,
            truncated_stdout=stdout.truncated,
            truncated_stderr=stderr.truncated,
            stdout=stdout.render(redactor),
            stderr=stderr.render(redactor),
            elapsed_ms=(monotonic() - begin) * 1000,
            redaction_applied=scrub,
        )

    def run_command(
        self, argv: Sequence[str], *, cwd: Path | None = None
    ) -> SandboxExecutionResult:
        return self._execute(argv, cwd, None, self.config.scrub_outputs)

    def run_callable(
        self, fn: Callable[..., object], *args: JsonValue, **kwargs: JsonValue
    ) -> JsonValue:
        module = fn.__module__
        name = fn.__qualname__
        if module == "__main__" or any(not p.isidentifier() for p in name.split(".")):
            raise ValueError("expected an importable module-level callable")
        owner = getattr(fn, "__self__", None)
        if owner is not None and not isinstance(owner, (type, ModuleType)):
            raise ValueError("instance-bound callables are unsupported")
        tool = f"{module}.{name}"
        firewall = self.firewall or MCPPolicyFirewall(
            FirewallPolicy(rules=(ToolPolicyRule(tool=tool),)), redactor=self.redactor
        )
        request = ToolCallRequest(tool=tool, arguments={"args": list(args), "kwargs": dict(kwargs)})
        if firewall.check_call(request).decision != Decision.ALLOW:
            raise PermissionError("callable denied by policy")
        locations = [str(Path(p).resolve()) for p in sys.path if p]
        payload = canonical_json([locations, module, name, args, kwargs]).encode("ascii")
        result = self._execute([sys.executable, "-I", "-B", "-c", _WORKER], None, payload, False)
        if result.timed_out:
            raise TimeoutError("callable deadline exceeded")
        if result.exit_code or result.truncated_stdout:
            raise RuntimeError("callable result unavailable")
        try:
            output = json.loads(result.stdout)
        except (ValueError, RecursionError):
            raise RuntimeError("invalid callable result") from None
        clean = self.redactor.redact_value(firewall.inspect_output(output))
        self.redactor.assert_redacted(clean)
        return clean
