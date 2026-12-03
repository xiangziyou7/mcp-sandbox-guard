import codecs

import pytest

from mcp_sandbox_guard import (
    FailClosedRedactor,
    RedactionPolicy,
    StreamingRedactor,
    find_secret_markers,
)
from mcp_sandbox_guard.redactor import MASK, OMITTED

BEGIN = "-----BEGIN " + "PRIVATE KEY-----"
END = "-----END " + "PRIVATE KEY-----"
OPAQUE = "fixture-sensitive"
SAMPLES = {
    "bearer": "event: start\nAuthorization: Bearer " + OPAQUE + "\r\n next-" + OPAQUE + "\nok",
    "url": "data: https://example:" + OPAQUE + "@example.invalid/\n",
    "token": "data: " + "sk-" + "A" * 26 + "\nend",
    "pem": "event: begin\n" + BEGIN + "\n" + OPAQUE + "\n" + END + "\nend",
    "quote": "name: demo\ntoken='" + OPAQUE + "\n" + OPAQUE + "'\nend",
    "json": '{\n"password":\n"' + OPAQUE + '",\n"ok":true\n}\n',
    "utf8": "\u00e9\u754c\nBearer " + OPAQUE + "\n",
    "sse": 'data: {"tok\\u0065n":["' + OPAQUE + '"]}\n\n',
    "overflow-pem": "x" * 31 + BEGIN + "\r\n" + OPAQUE + "\r\n" + END + "\nok",
}


@pytest.mark.parametrize(
    "name,offset",
    [
        (name, offset)
        for name, value in SAMPLES.items()
        for offset in range(len(value.encode("utf-8")) + 1)
    ],
)
def test_every_wire_split(name, offset):
    value = SAMPLES[name]
    encoded = value.encode("utf-8")
    decode = codecs.getincrementaldecoder("utf-8")().decode
    chunks = [decode(encoded[:offset]), decode(encoded[offset:], final=True)]
    cap = 28 if name == "overflow-pem" else 256
    stream = StreamingRedactor(max_buffer_bytes=cap)
    actual = stream.feed(chunks[0]) + stream.feed(chunks[1]) + stream.flush()
    assert actual == "".join(StreamingRedactor(max_buffer_bytes=cap).redact_stream(chunks))
    assert actual == "".join(StreamingRedactor(max_buffer_bytes=cap).redact_stream([value]))
    assert actual and not find_secret_markers(actual)
    assert OPAQUE not in actual and "A" * 12 not in actual
    if name == "overflow-pem":
        assert actual == OMITTED + "\nok"


def test_unclosed_block_and_reuse():
    stream = StreamingRedactor(max_buffer_bytes=64)
    assert stream.feed(BEGIN + "\n") == ""
    assert stream.feed("a" * 65536) == OMITTED
    assert stream.feed("\n" + OPAQUE + "\n") == stream.flush() == ""
    assert stream.feed("healthy\n") == "healthy\n"


def test_json_record_embedded_in_plain_log():
    chunks = ["plain\n", '{"note":"Authorization: fixture"}\n', "done"]
    output = "".join(StreamingRedactor().redact_stream(chunks))
    assert "fixture" not in output and find_secret_markers(output) == ()


def test_two_boundaries_all_pairs():
    raw = "Bearer " + OPAQUE
    for first in range(len(raw) + 1):
        for second in range(first, len(raw) + 1):
            chunks = [raw[:first], raw[first:second], raw[second:]]
            assert "".join(StreamingRedactor().redact_stream(chunks)) == "Bearer " + MASK


def test_limit_counts_utf8_and_recovers():
    stream = StreamingRedactor(max_buffer_bytes=3)
    assert stream.feed("\u754c\n\u754c") == "\u754c\n"
    assert stream.feed("x") == OMITTED
    assert stream.feed("tail\nok\n") == "\nok\n"
    assert stream.flush() == ""


def test_custom_literals_cross_records():
    red = FailClosedRedactor(RedactionPolicy(extra_secrets=("opaque\nvalue", OPAQUE)))
    actual = "".join(StreamingRedactor(red).redact_stream(iter("opaque\nvalue\n" + OPAQUE)))
    assert "opaque" not in actual and "value" not in actual and OPAQUE not in actual
    red.assert_redacted(actual)


@pytest.mark.parametrize("limit", [False, 0, -1, 1.5])
def test_invalid_buffer_limit(limit):
    with pytest.raises(ValueError):
        StreamingRedactor(max_buffer_bytes=limit)
