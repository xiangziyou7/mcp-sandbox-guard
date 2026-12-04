"""Bounded incremental redaction of UTF-8 log records."""

import re
from collections.abc import Iterable, Iterator

from .redactor import MASK, OMITTED, FailClosedRedactor

# A bounded suffix also recognizes delimiters inside an already discarded line.
_PEM = re.compile(r"-----BEGIN ((?:[A-Z0-9 ]{1,48} )?PRIVATE KEY)-----$", re.IGNORECASE)
_HEADER = re.compile(
    r"(?<![\w-])(?:Proxy-Authorization|Authorization|Set-Cookie|Cookie)[ \t]*:", re.IGNORECASE
)


class StreamingRedactor:
    def __init__(
        self, redactor: FailClosedRedactor | None = None, *, max_buffer_bytes: int = 65536
    ):
        if type(max_buffer_bytes) is not int or max_buffer_bytes < 1:
            raise ValueError("max_buffer_bytes must be a positive integer")
        self.redactor = redactor or FailClosedRedactor()
        self.max_buffer_bytes = max_buffer_bytes
        # A configured literal can itself cross records. Mask each affected record.
        self._fragments = tuple(
            part
            for secret in self.redactor.policy.extra_secrets
            if "\n" in secret
            for part in secret.split("\n")
            if part
        )
        self._raw = bytearray()
        self._discard = False
        self._suffix = ""
        self._footer = ""
        self._pem_record = False
        self._quote = ""
        self._multiline_quote = False
        self._json_depth = 0
        self._json_string = False
        self._json_escape = False
        self._leading = True
        self._escaped = False
        self._value_start = False
        self._fold = False
        self._first = True

    def _track(self, char: str) -> None:
        if self._leading and not char.isspace():
            self._leading = False
            if char in "{[":
                self._json_depth = 1
                return
        elif self._json_depth:
            if self._json_string:
                if char == '"' and not self._json_escape:
                    self._json_string = False
                self._json_escape = char == "\\" and not self._json_escape
            elif char == '"':
                self._json_string = True
            elif char in "{[":
                self._json_depth += 1
            elif char in "}]":
                self._json_depth -= 1
            # PEM delimiters still need tracking in a malformed JSON record.
        self._suffix = (self._suffix + char)[-80:]
        if self._footer:
            if char == "-" and self._suffix.endswith(self._footer):
                self._footer = ""
            return
        if char == "-" and self._suffix.endswith("-----"):
            match = _PEM.search(self._suffix)
            if match:
                self._footer = "-----END " + match[1] + "-----"
                self._pem_record = True
                return
        if self._json_depth:
            return
        if self._quote:
            self._multiline_quote |= char == "\n"
            if char == self._quote and not self._escaped:
                self._quote = ""
            self._escaped = char == "\\" and not self._escaped
        elif char in "'\"" and self._value_start:
            self._quote, self._escaped, self._value_start = char, False, False
        elif char in " \t":
            self._value_start |= self._suffix[:-1].lower().endswith("bearer")
        else:
            self._value_start = char in ":="

    def _finish(self, newline: bool) -> str:
        raw = self._raw.decode("utf-8", "surrogatepass")
        if self._discard:
            clean = ""  # The omission was emitted as soon as the cap was crossed.
        elif self._pem_record or self._fold and raw.startswith((" ", "\t")):
            clean = MASK
        elif self._multiline_quote or any(part in raw for part in self._fragments):
            clean = OMITTED
        else:
            prefix = ""
            payload = raw
            if raw.startswith("data:") and raw[5:].lstrip().startswith(("{", "[", '"')):
                payload = raw[5:].lstrip(" \t")
                prefix = raw[: len(raw) - len(payload)]
            value = self.redactor.redact_value(payload)
            clean = value if isinstance(value, str) else OMITTED
            clean = prefix + clean
            # Multiple top-level JSON values do not form one JSON document.
            # Give a stream starting with structured records an explicit text frame.
            if (
                self._first
                and newline
                and clean.lstrip().startswith(("{", "[", '"'))
                and not clean.lstrip().startswith((MASK, OMITTED))
            ):
                clean = "data: " + clean
            # A JSON record can be reinterpreted as plain text after concatenation.
            if (
                self.redactor.find_secret_markers(clean)
                or self.redactor.redact_text(clean) != clean
            ):
                clean = OMITTED
        self._fold = (
            self._discard
            or bool(_HEADER.search(raw))
            or (self._fold and raw.startswith((" ", "\t")))
        )
        self._first &= not (self._discard or clean.strip())
        self._raw.clear()
        self._discard = self._value_start = False
        self._pem_record = self._multiline_quote = self._json_string = False
        self._json_escape = False
        self._json_depth = 0
        self._leading = True
        self._suffix = ""
        return clean + ("\n" if newline else "")

    def _pieces(self, chunk: str) -> Iterator[str]:
        for char in chunk:
            self._track(char)
            if char == "\n" and not (self._footer or self._quote or self._json_depth):
                yield self._finish(True)
            elif not self._discard:
                encoded = char.encode("utf-8", "surrogatepass")
                if len(self._raw) + len(encoded) > self.max_buffer_bytes:
                    self._discard = True
                    self._raw.clear()
                    yield OMITTED
                else:
                    self._raw.extend(encoded)

    def feed(self, chunk: str) -> str:
        return "".join(self._pieces(chunk))

    def flush(self) -> str:
        result = self._finish(False)
        self._first = True
        self._fold = self._escaped = False
        self._quote = self._footer = ""
        return result

    def redact_stream(self, chunks: Iterable[str]) -> Iterator[str]:
        for chunk in chunks:
            yield from self._pieces(chunk)
        if final := self.flush():
            yield final
