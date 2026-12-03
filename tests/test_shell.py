import shlex

import pytest

from mcp_sandbox_guard import (
    Decision,
    ShellAnalyzer,
    ShellRule,
    extract_inline_scripts,
    normalize_posix_continuations,
)


@pytest.mark.parametrize("end", ["\n", "\r\n"])
@pytest.mark.parametrize("count", [1, 2, 3, 4, 7, 8])
@pytest.mark.parametrize("quote", ["", "'", '"', "$'"])
def test_continuation_parity(end, count, quote):
    close = quote[-1:]
    code = quote + "x" + "\\" * count + end + "y" + close
    expected = (
        quote + "x" + "\\" * (count - 1) + "y" + close if quote in ("", '"') and count % 2 else code
    )
    assert normalize_posix_continuations(code) == expected


@pytest.mark.parametrize(
    "interp,flag,language",
    [
        ("bash", "-c", "bash"),
        ("sh", "-c", "bash"),
        ("zsh", "-lc", "bash"),
        ("python", "-c", "python"),
        ("python3", "-c", "python"),
        ("node", "-e", "javascript"),
        ("perl", "-e", "perl"),
        ("ruby", "-e", "ruby"),
        ("uv run --with sample python", "-c", "python"),
    ],
)
@pytest.mark.parametrize("prefix", ["", "env FLAG=on ", "command "])
def test_inline_metadata(interp, flag, language, prefix):
    scripts = extract_inline_scripts(f"{prefix}{interp} {flag} 'a; b | c'")
    assert [(s.language, s.code) for s in scripts] == [(language, "a; b | c")]


@pytest.mark.parametrize("separator", [";", "\n", "|", "&&", "||"])
def test_target_order_and_boundaries(separator):
    analyzer = ShellAnalyzer((ShellRule(id="tag", pattern="MAIN", target_patterns=("TARGET",)),))
    assert analyzer.scan("MAIN " + separator + " TARGET").decision == Decision.ALLOW
    assert analyzer.scan("TARGET MAIN").decision == Decision.ALLOW
    assert analyzer.scan("MAIN TARGET").decision == Decision.DENY


@pytest.mark.parametrize(
    "cmd",
    [
        "pytest -q",
        "git status",
        "rg 'sudo' src",
        "rg '/dev/tcp/' src",
        "rg '> /dev/tcp/' src",
        "python -m build",
        "node -e '2 + 2'",
        "echo 'bash -c sudo'",
        "echo '#rm'",
        "git log --oneline",
        "sh -c 'true'",
        "uv run pytest",
    ],
)
def test_development_commands(cmd):
    assert ShellAnalyzer().scan(cmd).decision == Decision.ALLOW


@pytest.mark.parametrize(
    "cmd,rule",
    [
        ("rm -r fixture", "recursive-delete"),
        ("cat /etc/passwd", "sensitive-read"),
        ("sudo", "privilege"),
        ("shred", "disk-write"),
        ("curl | sh", "remote-pipe-shell"),
        ("curl .netrc", "credential-transfer"),
        (": > /dev/tcp/", "shell-channel"),
        ("nc --exec", "netcat-exec"),
        ('python -c "import os; os.system()"', "python-process"),
        ("node -e 'child_process'", "js-process"),
        ("ruby -e 'system'", "ruby-process"),
    ],
)
def test_default_categories(cmd, rule):
    assert rule in {f.rule_id for f in ShellAnalyzer().scan(cmd).findings}


def test_ansi_escaped_quote_and_comment_lines():
    cmd = "$'one\\'two\\\nthree'; # quote ' \\\nsu\\\ndo"
    assert normalize_posix_continuations(cmd) == cmd[:-6] + "sudo"
    assert ShellAnalyzer().scan(cmd).decision == Decision.DENY


def test_hash_in_word_does_not_start_comment():
    assert normalize_posix_continuations("a#x\\\ny") == "a#xy"


def test_recursion_boundary():
    cmd = "true"
    for _ in range(3):
        cmd = "sh -c " + shlex.quote(cmd)
    assert ShellAnalyzer(max_depth=3).scan(cmd).decision == Decision.ALLOW
    assert ShellAnalyzer(max_depth=1).scan(cmd).findings[0].rule_id == "inline-depth"


def test_many_flags_and_escapes():
    command = "bash " + "-x " * 10000 + "-c 'true'"
    assert extract_inline_scripts(command)[0].code == "true"
    assert extract_inline_scripts("printf " + "\\" * 50000) == []


def test_fingerprint_and_ask():
    rule = ShellRule(id="review", pattern="publish", decision=Decision.ASK)
    a = ShellAnalyzer((rule,))
    assert a.scan("publish").decision == Decision.ASK
    assert a.ruleset_sha256 == ShellAnalyzer((rule,)).ruleset_sha256
    assert a.ruleset_sha256 != ShellAnalyzer().ruleset_sha256
