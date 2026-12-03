import json

import pytest

from mcp_sandbox_guard import (
    FailClosedRedactor,
    RedactionContractError,
    RedactionPolicy,
    find_secret_markers,
)
from mcp_sandbox_guard.redactor import MASK, OMITTED


@pytest.fixture
def redactor():
    return FailClosedRedactor()


@pytest.mark.parametrize(
    "key",
    [
        "token",
        "access_token",
        "API_KEY",
        "clientSecret",
        "PASSWORD",
        "db_passwd",
        "private_key",
        "refresh-token",
    ],
)
@pytest.mark.parametrize("quote", ["'", '"'])
@pytest.mark.parametrize("separator", ["=", ": "])
@pytest.mark.parametrize("body", ["abc", "line1\nline2", "literal\\\\end", "a\\{q}b"])
def test_credential_literals(redactor, key, quote, separator, body):
    prefix = key + separator
    value = prefix + quote + body.format(q=quote) + quote + " tail"
    safe = prefix + quote + MASK + quote + " tail"
    assert redactor.redact_text(value) == safe
    assert redactor.redact_text(safe) == safe


@pytest.mark.parametrize("quote", ["'", '"'])
@pytest.mark.parametrize("line_end", ["\n", "\r\n"])
def test_open_quote_preserves_following_line(redactor, quote, line_end):
    text = "password=" + quote + "fixture" + line_end + "git status"
    assert redactor.redact_text(text) == text.replace("fixture", MASK)


@pytest.mark.parametrize("key", ["Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie"])
@pytest.mark.parametrize("value", ["Basic fixture", "Bearer fixture", "a=b; c=d", "line\n folded"])
def test_headers(redactor, key, value):
    assert redactor.redact_text(f"{key}: {value}\nNext: ok") == f"{key}: {MASK}\nNext: ok"


@pytest.mark.parametrize(
    "value",
    [
        "config.token",
        "settings.auth.key",
        "os.environ['TOKEN']",
        'os.environ["TOKEN"]',
        "$TOKEN",
        "\u0024{TOKEN}",
    ],
)
def test_references(redactor, value):
    assert redactor.redact_text("token=" + value) == "token=" + value


@pytest.mark.parametrize(
    "prefix", ["sk-", "sk-ant-", "ghp_", "gho_", "ghs_", "github_pat_", "AKIA", "ASIA"]
)
def test_key_shapes(redactor, prefix):
    assert redactor.redact_text("value " + prefix + "A" * 16) == "value " + MASK


@pytest.mark.parametrize("label", ["PRIVATE KEY", "RSA PRIVATE KEY", "OPENSSH PRIVATE KEY"])
@pytest.mark.parametrize("closed", [False, True])
def test_private_blocks(redactor, label, closed):
    body = "before\n-----BEGIN " + label + "-----\nfixture"
    if closed:
        body += "\n-----END " + label + "-----\nafter"
    assert redactor.redact_text(body) == "before\n" + MASK + ("\nafter" if closed else "")


@pytest.mark.parametrize("depth", [1, 2, 3, 4])
def test_encoded_envelopes(redactor, depth):
    value = {"token": "fixture", "count": 2}
    for _ in range(depth):
        value = json.dumps(value)
    clean = redactor.redact_value(value)
    redactor.assert_redacted(clean)
    for _ in range(depth):
        clean = json.loads(clean)
    assert clean == {"token": MASK, "count": 2}


def test_exact_marker_in_log_is_stable():
    red = FailClosedRedactor(RedactionPolicy(extra_secrets=("fixture-value",)))
    clean = red.redact_value("fixture-value\n")
    assert clean == MASK + "\n"
    red.assert_redacted(clean)


def test_depth_and_byte_limits():
    red = FailClosedRedactor(RedactionPolicy(max_depth=2, max_encoded_bytes=8))
    assert red.redact_value({"a": {"b": 0}}) == {"a": {"b": OMITTED}}
    assert red.redact_value('["' + "\u754c" * 2 + '"]') == OMITTED
    assert red.redact_value("[broken") == OMITTED


def test_collision_lookup_and_original_key():
    red = FailClosedRedactor(RedactionPolicy(extra_secrets=("api_key", "fixture", "fixture-x")))
    raw = {"fixture": 1, MASK + "#1": 2, "fixture-x": 3, "api_key": "unshaped"}
    assert red.redact_value(raw) == {MASK: 1, MASK + "#1": 2, MASK + "#2": 3, MASK + "#3": MASK}
    red.assert_redacted(red.redact_value(raw))


def test_contract_message(redactor):
    with pytest.raises(RedactionContractError) as exc:
        redactor.assert_redacted({"token": "fixture"})
    assert "fixture" not in str(exc.value)
    assert find_secret_markers("Bearer fixture")
    assert not find_secret_markers("Bearer " + MASK)


def test_url_and_jwt(redactor):
    assert (
        redactor.redact_text("https://user:fixture@example.org/a")
        == f"https://{MASK}@example.org/a"
    )
    assert redactor.redact_text("eyJabc.def.ghi") == MASK


def test_long_escape_run(redactor):
    assert redactor.redact_text('token="' + "\\" * 50000) == 'token="' + MASK


def test_unclosed_before_unrelated_quoted_line(redactor):
    raw = 'token="fixture\nprint("hello")'
    assert redactor.redact_text(raw) == raw.replace("fixture", MASK)


def test_exact_secret_crosses_builtin_shape():
    value = "AKIA" + "A" * 16 + "-fixture-tail"
    red = FailClosedRedactor(RedactionPolicy(extra_secrets=(value,)))
    assert "fixture-tail" not in red.redact_text(value)


def test_blank_line_in_closed_literal(redactor):
    assert redactor.redact_text("token='first\n\nlast'") == f"token='{MASK}'"


def test_personal_contact(redactor):
    assert redactor.redact_text("contact fixture@example.invalid") == "contact " + MASK
