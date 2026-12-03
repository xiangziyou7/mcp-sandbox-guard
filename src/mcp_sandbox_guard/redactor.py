"""Offline text and JSON redaction. Error messages contain only contract categories."""

import json
import re

from pydantic import Field, JsonValue

from ._core import GuardModel, canonical_json

MASK = "[REDACTED]"
OMITTED = "[OMITTED]"
_KEY = (
    r"(?:[a-z0-9_-]*?(?:password|passwd|secret|token|credential|api[_-]?key|"
    r"private[_-]?key|access[_-]?key|auth[_-]?key)(?:[_-]?(?:id|value|key|token|secret|s))?)"
)
_SENSITIVE = re.compile(
    rf"(?:{_KEY}|authorization|proxy-authorization|cookie|set-cookie)\Z", re.IGNORECASE
)
_FIELDS = re.compile(
    rf"(?P<pem>-----BEGIN (?P<label>(?:[A-Z0-9 ]{{1,48}} )?PRIVATE KEY)-----)"
    r"|(?P<header>(?<![\w-])(?:Proxy-Authorization|Authorization|Set-Cookie|Cookie)[ \t]*+:[ \t]*+)"
    rf"|(?P<assignment>(?<![\w-])(?P<kquote>['\"]?){_KEY}(?P=kquote)[ \t]*+[:=][ \t]*+)"
    r"|(?P<bearer>\bBearer[ \t]++)"
    r"|(?P<url>\b[a-z][a-z0-9+.-]{0,31}://)(?=[^/@\s?#]++@)"
    r"|(?P<shape>(?:sk-(?:ant-)?[A-Za-z0-9_-]{12,}+|(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{12,}+"
    r"|(?:AKIA|ASIA)[A-Z0-9]{16}|(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]++\.[A-Za-z0-9_-]++\.[A-Za-z0-9_-]++))"
    r"|(?P<email>(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})++)",
    re.IGNORECASE,
)
_LINE = re.compile(r"[^\r\n]*+")
_FOLD = re.compile(r"\r?\n[ \t]++[^\r\n]*+")
_QUOTED = {q: re.compile(rf"(?:[^{q}\\\r\n]++|\\[^\r\n]?+)*+") for q in ("'", '"')}
_VALUE = re.compile(r"""[^\s,;}&|<>"']++""")
_REFERENCE = re.compile(
    r"""(?:os\.environ\[['"][\w-]++['"]\]|\$\{?\w++\}?|(?:config|settings)(?:\.\w++)++)(?=$|[\s,;})])"""
)
_NEW_FIELD = re.compile(r"""[ \t]*+["']?[\w.-]++["']?[ \t]*+[:=][ \t]*+['"]""")
_USERINFO = re.compile(r"[^/@\s?#]++@")


class RedactionContractError(ValueError):
    pass


class RedactionPolicy(GuardModel):
    extra_secrets: tuple[str, ...] = Field(default=(), repr=False)
    max_depth: int = Field(default=24, ge=1, le=128)
    max_encoded_bytes: int = Field(default=262144, ge=1)


def _quote_end(text: str, start: int) -> tuple[int, bool]:
    q = text[start]
    pos = start + 1
    first_end = -1
    while True:
        body = _QUOTED[q].match(text, pos)
        assert body is not None
        end = body.end()
        if text[end : end + 1] == q:
            if first_end >= 0 and end > pos and text[end - 1] in "(=[":
                return first_end, False
            return end + 1, True
        if first_end < 0:
            first_end = end
        if end == len(text):
            return first_end, False
        pos = end + (2 if text.startswith("\r\n", end) else 1)
        if _NEW_FIELD.match(text, pos):
            return first_end, False


class FailClosedRedactor:
    def __init__(self, policy: RedactionPolicy | None = None):
        self.policy = policy or RedactionPolicy()
        secrets = sorted(set(filter(None, self.policy.extra_secrets)), key=lambda s: (-len(s), s))
        literals = sorted({MASK, OMITTED, *secrets}, key=lambda s: (-len(s), s))
        self._exact = re.compile("|".join(map(re.escape, literals))) if secrets else None

    def redact_text(self, text: str) -> str:
        return self._redact_text(text, None)

    def redacted_spans(self, text: str) -> list[tuple[int, int, str]]:
        """Character ranges of recognized credentials and email addresses in source text."""
        spans: list[tuple[int, int, str]] = []
        self._redact_text(text, spans)
        return spans

    def _redact_text(self, text: str, spans: list[tuple[int, int, str]] | None) -> str:
        out: list[str] = []
        pos = 0
        literals = (
            (m for m in self._exact.finditer(text) if m[0] not in (MASK, OMITTED))
            if self._exact
            else iter(())
        )
        literal = next(literals, None)
        if spans is not None and self._exact:
            spans.extend(
                (m.start(), m.end(), "SECRET")
                for m in self._exact.finditer(text)
                if m[0] not in (MASK, OMITTED)
            )
        while m := _FIELDS.search(text, pos):
            out.append(text[pos : m.start()])
            end = m.end()
            replacement = MASK
            start = m.start()
            trim = 0
            if m["pem"]:
                footer = "-----END " + m["label"] + "-----"
                at = text.find(footer, end)
                end = len(text) if at < 0 else at + len(footer)
            elif m["header"]:
                start = end
                line = _LINE.match(text, end)
                assert line is not None
                end = line.end()
                while fold := _FOLD.match(text, end):
                    end = fold.end()
                if spans is not None:
                    bearer = re.match(r"Bearer[ \t]+([^\s,;]+)", text[start:end], re.IGNORECASE)
                    if bearer:
                        spans.append((start + bearer.start(1), start + bearer.end(1), "SECRET"))
                replacement = m[0] + MASK
            elif m["url"]:
                start = end
                authority = _USERINFO.match(text, end)
                assert authority is not None
                end = authority.end()
                replacement = m[0] + MASK + "@"
            elif m["assignment"] or m["bearer"]:
                start = end
                q = text[end : end + 1]
                ref = _REFERENCE.match(text, end) if m["assignment"] else None
                if ref:
                    replacement = m[0] + ref[0]
                    end = ref.end()
                    start = end
                elif q in ("'", '"'):
                    end, closed = _quote_end(text, end)
                    start += 1
                    trim = int(closed)
                    replacement = m[0] + q + MASK + (q if closed else "")
                else:
                    value = _VALUE.match(text, end)
                    end = value.end() if value else end
                    replacement = m[0] + MASK
            if spans is not None and start < end - trim and text[start : end - trim] != MASK:
                spans.append((start, end - trim, "PII" if m["email"] else "SECRET"))
            # A shape match can bisect an independently configured literal. Mask
            # the entire ambiguous record before either replacement loses its suffix.
            while literal is not None and literal.start() < end:
                if (
                    literal.start() < m.start() < literal.end()
                    or literal.start() < end < literal.end()
                ):
                    return MASK
                literal = next(literals, None)
            out.append(replacement)
            pos = end
        out.append(text[pos:])
        result = "".join(out)
        if self._exact:
            result = self._exact.sub(lambda m: m[0] if m[0] in (MASK, OMITTED) else MASK, result)
        return result

    def redact_value(self, value: object) -> JsonValue:
        def visit(item: object, depth: int) -> JsonValue:
            if depth >= self.policy.max_depth:
                return OMITTED
            if isinstance(item, str):
                if item in (MASK, OMITTED):
                    return item
                stripped = item.lstrip()
                if stripped.startswith(("{", "[", '"')) and not stripped.startswith(
                    (MASK, OMITTED)
                ):
                    limit = self.policy.max_encoded_bytes
                    if len(item) > limit or len(item.encode("utf-8", "surrogatepass")) > limit:
                        return OMITTED
                    try:
                        decoded = json.loads(item)
                    except (ValueError, RecursionError):
                        # A damaged envelope may conceal escaped credential names.
                        return OMITTED
                    clean = visit(decoded, depth + 1)
                    if clean != decoded:
                        return canonical_json(clean)
                    return item
                return self.redact_text(item)
            if isinstance(item, dict):
                result: dict[str, JsonValue] = {}
                suffix: dict[str, int] = {}
                for key, child in item.items():
                    if not isinstance(key, str):
                        return OMITTED
                    base = self.redact_text(key)
                    name = base
                    if name in result:
                        n = suffix.get(base, 1)
                        while (name := f"{base}#{n}") in result:
                            n += 1
                        suffix[base] = n + 1
                    result[name] = MASK if _SENSITIVE.fullmatch(key) else visit(child, depth + 1)
                return result
            if isinstance(item, (list, tuple)):
                return [visit(child, depth + 1) for child in item]
            if item is None or isinstance(item, (int, float, bool)):
                return item
            return OMITTED

        return visit(value, 0)

    def find_secret_markers(self, text: str) -> tuple[str, ...]:
        return ("credential",) if self.redact_value(text) != text else ()

    def assert_redacted(self, value: object) -> None:
        if self.redact_value(value) != value:
            raise RedactionContractError("redaction contract failed")


def find_secret_markers(text: str) -> tuple[str, ...]:
    return FailClosedRedactor().find_secret_markers(text)


def assert_redacted(value: object) -> None:
    FailClosedRedactor().assert_redacted(value)
