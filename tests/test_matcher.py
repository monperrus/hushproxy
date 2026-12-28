"""The matcher: known positives in every form, known negatives, boundaries."""

from __future__ import annotations

import base64
import json
import random
import string
from collections import Counter
from urllib.parse import quote

import pytest

from prompt_secret_proxy._matcher import Matcher, fingerprint

KEY = b"k" * 32
TOKEN = "Zq8vT2mLx9Rw4KpN7sYb"  # made up, looks generated
PASSWORD = "correct-horse"  # made up, made of words
AWKWARD = 'p"a\\ss/w+ö rd=9&x'


def matcher(*secrets: str, **options: object) -> Matcher:
    return Matcher(secrets or (TOKEN,), KEY, **options)  # type: ignore[arg-type]


def clean(m: Matcher, document: object) -> tuple[str, Counter[str]]:
    body, findings = m.body(json.dumps(document).encode())
    return body.decode(), findings.replaced


@pytest.mark.parametrize("secret", [TOKEN, PASSWORD, AWKWARD])
@pytest.mark.parametrize(
    "form",
    [
        lambda s: s,
        lambda s: json.dumps({"k": s}),
        lambda s: json.dumps({"k": s}, ensure_ascii=False),
        lambda s: json.dumps(json.dumps({"k": s})),
        lambda s: "https://h/?q=" + quote(s, safe=""),
        lambda s: s.encode().hex(),
        lambda s: base64.b64encode(s.encode()).decode(),
        lambda s: base64.b64encode(b"user:" + s.encode() + b"\n").decode(),
        lambda s: base64.b64encode(b"ab" + s.encode() + b"tail").decode(),
        lambda s: base64.urlsafe_b64encode(b"x" + s.encode()).decode(),
    ],
)
def test_every_form_is_replaced(secret: str, form: object) -> None:
    m = matcher(secret)
    text = "before " + form(secret) + " after"  # type: ignore[operator]
    out, counts = clean(m, {"messages": [{"role": "user", "content": text}]})
    assert m.marker(secret) in out
    assert counts == {fingerprint(secret): 1}
    assert secret not in out
    json.loads(out)


def test_an_escaped_body_hides_nothing() -> None:
    escaped = "".join(f"\\u{ord(c):04x}" for c in TOKEN)
    body, findings = matcher().body(b'{"a":"' + escaped.encode() + b'"}')
    assert json.loads(body) == {"a": matcher().marker(TOKEN)}
    assert findings.replaced


def test_without_a_secret_the_bytes_are_the_same() -> None:
    body = b'{ "a" : 1.10,  "b": "\\u00e9 \xc3\xa9" }'
    assert matcher().body(body) == (body, matcher().body(b"{}")[1])
    assert matcher().body(body)[0] is body


def test_the_marker_is_stable_and_depends_on_the_key() -> None:
    assert matcher().marker(TOKEN) == matcher().marker(TOKEN)
    assert matcher().marker(TOKEN) != Matcher([TOKEN], b"j" * 32).marker(TOKEN)
    assert fingerprint(TOKEN) not in matcher().marker(TOKEN)


def test_a_cleaned_text_is_not_cleaned_again() -> None:
    once, _ = clean(matcher(), [TOKEN])
    assert matcher().body(once.encode())[0].decode() == once


@pytest.mark.parametrize("text", ["incorrect-horses", "correct-horsepower", "xcorrect-horse"])
def test_a_password_made_of_words_must_stand_alone(text: str) -> None:
    assert clean(matcher(PASSWORD), text)[1] == {}


@pytest.mark.parametrize(
    "text", ["pw=correct-horse", "'correct-horse'", "correct-horse.", "a:correct-horse@h"]
)
def test_a_password_made_of_words_is_found_between_punctuation(text: str) -> None:
    assert clean(matcher(PASSWORD), text)[1] == {fingerprint(PASSWORD): 1}


@pytest.mark.parametrize(
    "before", ["\\n", "\\\\t", "%3D", "\\u0022", "\\x22", "\x1b[0m", "\x1b[01;31m", "\\u001b[32m"]
)
def test_a_password_made_of_words_is_found_after_an_escape(before: str) -> None:
    text = f"x{before}{PASSWORD} y"
    assert clean(matcher(PASSWORD), text)[1] == {fingerprint(PASSWORD): 1}


def test_a_generated_token_is_found_inside_a_longer_word() -> None:
    assert clean(matcher(), f"x{TOKEN}y")[1] == {fingerprint(TOKEN): 1}


def test_length_boundary() -> None:
    m = matcher("a1b2c3d", "a1b2c3d4")
    assert (m.known, m.skipped_short) == (1, 1)
    assert clean(m, "a1b2c3d and a1b2c3d4")[1] == {fingerprint("a1b2c3d4"): 1}


def test_excluded_fingerprints_are_left_alone() -> None:
    assert clean(matcher(excluded=[fingerprint(TOKEN)]), TOKEN)[1] == {}


def test_overlapping_secrets_are_both_covered() -> None:
    out, _ = clean(matcher("abcde-gh12", "gh12-45678"), "abcde-gh12-45678")
    assert "45678" not in out and "abcde" not in out


def test_a_numeric_secret_does_not_break_json_numbers() -> None:
    out, counts = clean(matcher("1234567890"), {"n": 1234567890, "s": "1234567890"})
    assert json.loads(out)["n"] == 1234567890
    assert counts == {fingerprint("1234567890"): 1}


def test_a_secret_used_as_a_key_is_replaced() -> None:
    assert TOKEN not in clean(matcher(), {TOKEN: 1})[0]


def test_signed_blocks_are_untouched_and_reported() -> None:
    block = {"type": "thinking", "thinking": f"I saw {TOKEN}", "signature": "s"}
    body, findings = matcher().body(json.dumps([block, TOKEN]).encode())
    assert json.loads(body)[0] == block
    assert json.loads(body)[1] == matcher().marker(TOKEN)
    assert findings.signed == {fingerprint(TOKEN): 1}
    only, findings = matcher().body(json.dumps([block]).encode())
    assert json.loads(only) == [block] and findings.signed and not findings.replaced


def test_a_tool_schema_may_have_a_property_called_type() -> None:
    schema = {"properties": {"type": {"enum": [TOKEN]}, "signature": {"default": TOKEN}}}
    out, counts = clean(matcher(), schema)
    assert TOKEN not in out and counts == {fingerprint(TOKEN): 2}


def test_lines_of_a_multiline_key_are_found_alone() -> None:
    rng = random.Random(1)
    lines = ["".join(rng.choices(string.ascii_letters + string.digits, k=64)) for _ in range(3)]
    m = matcher("-----BEGIN X-----\n" + "\n".join(lines) + "\n-----END X-----")
    out, _ = clean(m, "partial: " + lines[1])
    assert lines[1] not in out


@pytest.mark.parametrize(
    "token",
    [
        "ghp_" + "Zq8vT2mLx9Rw4KpN7sYbJd3Hf6Gc1VaQe5Ut",
        "sk-ant-" + "api03-Zq8vT2mLx9Rw4KpN7sYbJd3Hf6Gc",
        "AKIA" + "Q7ZX2M4KT6RB3NYC",
        "glpat-" + "Zq8vT2mLx9Rw4KpN7sYb",
    ],
)
def test_unknown_tokens_of_a_known_format(token: str) -> None:
    out, counts = clean(matcher(), f"key: {token}, end")
    assert token not in out and out.endswith(', end"') and sum(counts.values()) == 1


@pytest.mark.parametrize(
    "text",
    [
        "ghp_short",
        "ghp_" + "x" * 36,
        "AIzaSy" + "MOCK" * 8 + "1",
        "the sk-ant- prefix",
        'password = "changeme123"',
        "task-ant-colony",
        "AKIA",
        "-----BEGIN PUBLIC KEY-----",
    ],
)
def test_ordinary_text_is_left_alone(text: str) -> None:
    assert clean(matcher(), text)[1] == {}


@pytest.mark.parametrize(
    "body", [b"a=1&t=" + TOKEN.encode(), b"\xff\xfe" + TOKEN.encode() + b"\x00\x80"]
)
def test_a_body_that_is_not_json(body: bytes) -> None:
    out, findings = matcher().body(body)
    assert out == body.replace(TOKEN.encode(), matcher().marker(TOKEN).encode())
    assert findings.replaced


def test_lone_surrogates_survive() -> None:
    body = b'["\\ud83d", "' + TOKEN.encode() + b'"]'
    assert json.loads(matcher().body(body)[0])[0] == "\ud83d"


def test_known_limit_a_secret_split_over_two_strings_is_missed() -> None:
    assert clean(matcher(), [TOKEN[:10], TOKEN[10:]])[1] == {}


def test_no_secrets_and_a_short_key() -> None:
    assert Matcher([], KEY, formats=False).body(b'"x"')[0] == b'"x"'
    with pytest.raises(ValueError):
        Matcher([TOKEN], b"short")
