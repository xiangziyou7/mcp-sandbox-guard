import json
from pathlib import Path

import pytest

from mcp_sandbox_guard._benchmark import run_benchmark
from mcp_sandbox_guard.cli import main
from mcp_sandbox_guard.html_report import render_report


@pytest.mark.parametrize("command,code", [("git status", 0), ("sudo", 1)])
def test_scan_json(capsys, command, code):
    assert main(["scan-shell", "--code", command, "--json"]) == code
    verdict = json.loads(capsys.readouterr().out)
    assert verdict["decision"] == ("deny" if code else "allow")


def test_redact_cli(tmp_path, capsys):
    src, out = tmp_path / "raw", tmp_path / "clean"
    src.write_text('{"password":"fixture"}', encoding="utf-8")
    assert main(["redact", "--input", str(src), "--out", str(out), "--check"]) == 1
    assert main(["redact", "--input", str(out), "--check"]) == 0
    assert json.loads(out.read_text()) == {"password": "[REDACTED]"}
    assert not capsys.readouterr().out


def test_call_cli_and_error(capsys, tmp_path):
    args = [
        "check-call",
        "--policy",
        "examples/policy.json",
        "--request",
        "examples/request.json",
        "--json",
    ]
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "allow"
    bad = tmp_path / "bad"
    bad.write_text('{"token":"fixture"}')
    args[2] = str(bad)
    assert main(args) == 2
    assert "fixture" not in capsys.readouterr().err


def test_inline_call_json(capsys):
    assert main(["check-call", "--policy", "{}", "--request", '{"tool":"read"}']) == 1
    assert capsys.readouterr().out.strip() == "deny"


def test_benchmark_lock_and_report(tmp_path):
    suite = run_benchmark()
    assert suite.passed, suite.summary()
    root = Path(__file__).resolve().parents[1]
    for name in ("README.md", "README_zh.md"):
        assert suite.summary() in (root / name).read_text(encoding="utf-8")
    page = tmp_path / "report.html"
    assert main(["report", "--from-benchmark", "--out", str(page)]) == 0
    assert page.read_bytes() == render_report(suite).encode("utf-8")
    assert suite.sha256 in page.read_text(encoding="utf-8")
