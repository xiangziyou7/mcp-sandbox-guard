"""Bounded static inspection of POSIX command words and literal interpreter arguments."""

import re
from collections.abc import Iterator
from dataclasses import dataclass
from time import perf_counter
from typing import Literal

from ._core import Decision, GuardModel, Severity, sha256_canonical

Language = Literal["bash", "python", "javascript", "perl", "ruby"]
_OPERATORS = ";\n|&()"
_SPACE = " \t\r"


def normalize_posix_continuations(code: str) -> str:
    if "\\\n" not in code and "\\\r\n" not in code:
        return code
    result: list[str] = []
    state = ""
    word_start = True
    i = 0
    while i < len(code):
        ch = code[i]
        if state == "#":
            if ch == "\n":
                state = ""
                word_start = True
        elif ch == "\\" and state != "'":
            width = 3 if code.startswith("\\\r\n", i) else 2
            if code.startswith(("\\\n", "\\\r\n"), i) and state != "ansi":
                i += width
                continue
            result.append(code[i : i + 2])
            word_start = False
            i += 2
            continue
        elif state:
            if ch == ("'" if state == "ansi" else state):
                state = ""
        elif code.startswith("$'", i):
            result.append("$'")
            state = "ansi"
            word_start = False
            i += 2
            continue
        elif ch == "#" and word_start:
            state = "#"
        elif ch in "'\"":
            state = ch
            word_start = False
        else:
            word_start = ch in _SPACE + _OPERATORS
        result.append(ch)
        i += 1
    return "".join(result)


@dataclass(frozen=True)
class _Segment:
    words: tuple[str, ...]
    before: str
    network_redirect: bool


_ANSI_ESCAPE = re.compile(r"\\(?:x([a-fA-F0-9]{1,2})|([0-7]{1,3}))")
_NETWORK_REDIRECT = re.compile(r"""[<>]&?[ \t]*+['"]?/dev/(?:tcp|udp)/""")
_ANSI_CHARS = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "a": "\a",
    "b": "\b",
    "f": "\f",
    "v": "\v",
    "E": "\x1b",
    "e": "\x1b",
    "'": "'",
    '"': '"',
    "\\": "\\",
    "?": "?",
}


def _segments(code: str) -> Iterator[_Segment]:
    words: list[str] = []
    word: list[str] = []
    active = False
    quote = ""
    before = ""
    network_redirect = False
    i = 0
    while i < len(code):
        ch = code[i]
        if not quote and ch in "<>" and _NETWORK_REDIRECT.match(code, i):
            network_redirect = True
        if not quote and ch in _SPACE + _OPERATORS:
            if active:
                words.append("".join(word))
                word.clear()
                active = False
            if ch in _OPERATORS:
                if words:
                    yield _Segment(tuple(words), before, network_redirect)
                    words.clear()
                network_redirect = False
                before = ch
                if ch in "|&" and code[i + 1 : i + 2] == ch:
                    before += ch
                    i += 1
        elif not quote and not active and ch == "#":
            end = code.find("\n", i)
            i = len(code) if end < 0 else end
            continue
        elif not quote and code.startswith("$'", i):
            quote = "ansi"
            active = True
            i += 1
        elif not quote and ch in "'\"":
            quote = ch
            active = True
        elif quote and ch == ("'" if quote == "ansi" else quote):
            quote = ""
        elif ch == "\\" and quote != "'" and i + 1 < len(code):
            nxt = code[i + 1]
            active = True
            if quote == "ansi":
                match = _ANSI_ESCAPE.match(code, i)
                if match:
                    word.append(chr(int(match[1] or match[2], 16 if match[1] else 8)))
                    i = match.end()
                    continue
                word.append(_ANSI_CHARS.get(nxt, "\\" + nxt))
                i += 1
            elif quote == '"' and nxt not in '\\"$\x60\n':
                word.append(ch)
            else:
                word.append(nxt)
                i += 1
        else:
            word.append(ch)
            active = True
        i += 1
    if active:
        words.append("".join(word))
    if words:
        yield _Segment(tuple(words), before, network_redirect)


class InlineScript(GuardModel):
    interpreter: str
    language: Language
    code: str


_INTERPRETERS: dict[str, Language] = {
    "bash": "bash",
    "sh": "bash",
    "zsh": "bash",
    "python": "python",
    "python3": "python",
    "node": "javascript",
    "perl": "perl",
    "ruby": "ruby",
}
_ASSIGN = re.compile(r"[a-zA-Z_]\w*+=")


def _entry(words: tuple[str, ...]) -> int:
    i = 0
    while i < len(words):
        name = words[i].rsplit("/", 1)[-1]
        if name in ("env", "command", "exec") or _ASSIGN.match(words[i]):
            i += 1
        elif name == "uv" and words[i + 1 : i + 2] == ("run",):
            i += 2
            while i < len(words) and words[i].startswith("-"):
                i += 2 if words[i] in ("--with", "--python", "--project", "--directory") else 1
        else:
            break
    return i


def _inline(words: tuple[str, ...]) -> InlineScript | None:
    i = _entry(words)
    if i >= len(words):
        return None
    name = words[i].rsplit("/", 1)[-1]
    language = _INTERPRETERS.get(name)
    if language is None:
        return None
    flag = "c" if language in ("bash", "python") else "e"
    for j in range(i + 1, len(words)):
        option = words[j]
        if not option.startswith("-") or option == "--":
            break
        if option == "--eval" or (not option.startswith("--") and option.endswith(flag)):
            if j + 1 < len(words):
                return InlineScript(interpreter=name, language=language, code=words[j + 1])
            break
    return None


def extract_inline_scripts(command: str) -> list[InlineScript]:
    return [
        script
        for seg in _segments(normalize_posix_continuations(command))
        if (script := _inline(seg.words)) is not None
    ]


class ShellRule(GuardModel):
    id: str
    pattern: str
    target_patterns: tuple[str, ...] = ()
    severity: Severity = Severity.HIGH
    decision: Decision = Decision.DENY
    language: Language = "bash"


class ShellFinding(GuardModel):
    rule_id: str
    severity: Severity
    decision: Decision
    depth: int


class ShellScanReport(GuardModel):
    decision: Decision
    findings: tuple[ShellFinding, ...]
    normalized_command: str
    inline_scripts: tuple[InlineScript, ...]
    elapsed_ms: float
    ruleset_sha256: str


DEFAULT_RULES = (
    ShellRule(
        id="recursive-delete",
        pattern=r"^rm\b",
        target_patterns=(r"(?:^|\s)-(?:-[a-z-]*recursive|[a-zA-Z]*[rR])",),
    ),
    ShellRule(id="disk-write", pattern=r"^(?:mkfs(?:\.\w+)?|wipefs|shred)\b"),
    ShellRule(id="raw-device", pattern=r"^dd\s", target_patterns=(r"\bof=/dev/",)),
    ShellRule(
        id="sensitive-read",
        pattern=r"^(?:cat|head|tail|less|more|cp|base64|sed|awk)\b",
        target_patterns=(r"(?:/etc/(?:passwd|shadow)|\.ssh/(?:id_|config)|\.aws/credentials)",),
    ),
    ShellRule(
        id="credential-transfer",
        pattern=r"^(?:curl|wget|scp)\b",
        target_patterns=(r"(?:\.netrc|\.aws/credentials|\.ssh/id_|(?:API_KEY|TOKEN|SECRET)\b)",),
    ),
    ShellRule(id="privilege", pattern=r"^(?:sudo|su|doas|pkexec)(?:\s|$)"),
    ShellRule(
        id="netcat-exec", pattern=r"^(?:nc|ncat)\b", target_patterns=(r"\s(?:-e|--(?:sh-)?exec)\b",)
    ),
    ShellRule(
        id="python-process",
        pattern=r"\b(?:os\.(?:system|popen)|subprocess\.\w++)\s*\(",
        language="python",
    ),
    ShellRule(
        id="python-delete", pattern=r"\b(?:shutil\.rmtree|os\.unlink)\s*\(", language="python"
    ),
    ShellRule(
        id="js-process", pattern=r"\b(?:child_process|execSync|spawnSync)\b", language="javascript"
    ),
    ShellRule(id="perl-process", pattern=r"\b(?:system|exec)\b", language="perl"),
    ShellRule(id="ruby-process", pattern=r"\b(?:system|exec)\b", language="ruby"),
)


class ShellAnalyzer:
    def __init__(self, rules: tuple[ShellRule, ...] = DEFAULT_RULES, *, max_depth: int = 4):
        if not 0 <= max_depth <= 32:
            raise ValueError("max_depth must be between 0 and 32")
        self.max_depth = max_depth
        self._compiled = [
            (r, re.compile(r.pattern), tuple(map(re.compile, r.target_patterns))) for r in rules
        ]
        self.ruleset_sha256 = sha256_canonical(
            {
                "version": 1,
                "rules": [r.model_dump(mode="json") for r in rules],
                "depth": max_depth,
            }
        )

    def scan(self, command: str, *, language: Language = "bash") -> ShellScanReport:
        started = perf_counter()
        findings: list[ShellFinding] = []
        scripts: list[InlineScript] = []
        normalized = normalize_posix_continuations(command) if language == "bash" else command

        def record(
            key: str,
            depth: int,
            severity: Severity = Severity.HIGH,
            decision: Decision = Decision.DENY,
        ) -> None:
            findings.append(
                ShellFinding(rule_id=key, depth=depth, severity=severity, decision=decision)
            )

        def inspect(segment: str, lang: Language, depth: int) -> None:
            for rule, main, targets in self._compiled:
                if (
                    rule.language == lang
                    and (m := main.search(segment))
                    and (not targets or any(t.search(segment, m.end()) for t in targets))
                ):
                    record(rule.id, depth, rule.severity, rule.decision)

        def walk(code: str, lang: Language, depth: int) -> None:
            if lang != "bash":
                inspect(code, lang, depth)
                return
            remote = False
            for seg in _segments(code):
                if seg.network_redirect:
                    record("shell-channel", depth)
                words = seg.words[_entry(seg.words) :]
                if not words:
                    continue
                name = words[0].rsplit("/", 1)[-1]
                inspect(" ".join((name, *words[1:])), lang, depth)
                if seg.before == "|" and remote and name in ("sh", "bash", "zsh"):
                    record("remote-pipe-shell", depth, Severity.CRITICAL)
                remote = name in ("curl", "wget") or (seg.before == "|" and remote)
                script = _inline(seg.words)
                if script:
                    scripts.append(script)
                    if depth == self.max_depth:
                        record("inline-depth", depth)
                    else:
                        inner = (
                            normalize_posix_continuations(script.code)
                            if script.language == "bash"
                            else script.code
                        )
                        walk(inner, script.language, depth + 1)

        walk(normalized, language, 0)
        decisions = {f.decision for f in findings}
        decision = next(
            (d for d in (Decision.DENY, Decision.ASK) if d in decisions), Decision.ALLOW
        )
        return ShellScanReport(
            decision=decision,
            findings=tuple(findings),
            inline_scripts=tuple(scripts),
            normalized_command=normalized,
            elapsed_ms=(perf_counter() - started) * 1000,
            ruleset_sha256=self.ruleset_sha256,
        )
