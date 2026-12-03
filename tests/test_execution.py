import json
import sys
from pathlib import Path

import pytest

from mcp_sandbox_guard import FirewallPolicy, MCPPolicyFirewall, SandboxConfig, SandboxRunner
from mcp_sandbox_guard.redactor import MASK, OMITTED


def execute(code, **config):
    return SandboxRunner(SandboxConfig(**config)).run_command(
        [sys.executable, "-I", "-B", "-c", code]
    )


def test_allowlist(monkeypatch):
    monkeypatch.setenv("GUARD_PUBLIC", "present")
    monkeypatch.setenv("GUARD_HIDDEN", "sealed")
    code = "import os;print(os.getenv('GUARD_PUBLIC'),os.getenv('GUARD_HIDDEN'))"
    assert execute(code, env_allowlist=("GUARD_PUBLIC",)).stdout.strip() == "present None"


@pytest.mark.parametrize("limit", [0, 1, 8, 4096])
def test_bounded_dual_stream(limit):
    result = execute(
        "import sys;sys.stdout.write('x'*100000);sys.stderr.write('y'*100000)",
        max_stdout_bytes=limit,
        max_stderr_bytes=limit,
        scrub_outputs=False,
    )
    assert result.truncated_stdout and result.truncated_stderr
    assert result.stdout == "x" * limit and result.stderr == "y" * limit


def test_truncated_credentials_omitted():
    result = execute("print('Bearer fixturevalue')", max_stdout_bytes=10)
    assert result.truncated_stdout and result.stdout == OMITTED


def test_redact_both_streams():
    result = execute(
        "import sys;print('test-value');print('Bearer abc',file=sys.stderr)",
        extra_secrets=("test-value",),
    )
    assert result.stdout.strip() == MASK
    assert result.stderr.strip() == "Bearer " + MASK
    assert result.redaction_applied and not result.truncated_stderr


def test_process_tree_deadline():
    code = (
        "import sys,time,subprocess;"
        "subprocess.Popen([sys.executable,'-c','import time;time.sleep(10)']);"
        "print('ready',flush=True);time.sleep(10)"
    )
    result = execute(code, timeout_seconds=0.5)
    assert result.timed_out and result.exit_code != 0 and result.elapsed_ms < 3000
    assert result.stdout.strip() == "ready"


def test_command_cwd_and_exit_code(tmp_path):
    result = SandboxRunner().run_command(
        [sys.executable, "-c", "import os,sys;print(os.getcwd());sys.exit(3)"], cwd=tmp_path
    )
    assert result.exit_code == 3 and Path(result.stdout.strip()) == tmp_path


def test_command_rejects_string():
    with pytest.raises(ValueError):
        SandboxRunner().run_command("invalid")


def return_fixture():
    return {"token": "fixture", "nested": json.dumps({"password": "abc"})}


def test_callable_output():
    result = SandboxRunner().run_callable(return_fixture)
    assert result == {"token": MASK, "nested": '{"password":"[REDACTED]"}'}


def test_callable_input_and_policy():
    runner = SandboxRunner()
    assert runner.run_callable(sorted, [3, 1], reverse=True) == [3, 1]
    with pytest.raises(PermissionError):
        runner.run_callable(dict, password="fixture")
    with pytest.raises(PermissionError):
        SandboxRunner(firewall=MCPPolicyFirewall(FirewallPolicy())).run_callable(len, [])


def test_callable_timeout_and_result_bound():
    import time

    with pytest.raises(TimeoutError):
        SandboxRunner(SandboxConfig(timeout_seconds=0.2)).run_callable(time.sleep, 5)
    with pytest.raises(RuntimeError, match="unavailable"):
        SandboxRunner(SandboxConfig(max_stdout_bytes=8)).run_callable(sorted, list(range(32)))


def test_callable_error_sanitized():
    with pytest.raises(RuntimeError, match="unavailable") as exc:
        SandboxRunner().run_callable(int, "fixture-value")
    assert "fixture" not in str(exc.value)


def test_local_callable_rejected():
    with pytest.raises(ValueError):
        SandboxRunner().run_callable(lambda: 1)
