"""Replace known secrets, and tokens of a known format, by markers in uploaded bodies.

The matcher is exact: it knows the secret values. It also finds their JSON-escaped, URL-encoded,
hex and base64 forms, and tokens that have an unmistakable prefix (`ghp_`, `sk-ant-`...).
It does not guess: `password = "..."` in a file is left alone unless the value is a known secret.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, quote_plus

import ahocorasick

from hushproxy._recogniser import Recogniser

MIN_LENGTH = 8
MIN_LINE_LENGTH = 16
SEPARATOR = "\x00"

# prefix -> the whole token. The prefix is searched first: a pattern only runs where it can match.
FORMATS: dict[str, re.Pattern[str]] = {
    prefix: re.compile(pattern)
    for prefix, pattern in (
        ("sk-ant-", r"sk-ant-[A-Za-z0-9_-]{20,}"),
        ("sk-or-v1-", r"sk-or-v1-[A-Za-z0-9]{40,}"),
        ("sk-proj-", r"sk-proj-[A-Za-z0-9_-]{20,}"),
        ("sk-svcacct-", r"sk-svcacct-[A-Za-z0-9_-]{20,}"),
        ("sk_live_", r"sk_live_[A-Za-z0-9]{16,}"),
        ("rk_live_", r"rk_live_[A-Za-z0-9]{16,}"),
        ("ghp_", r"ghp_[A-Za-z0-9]{36,}"),
        ("gho_", r"gho_[A-Za-z0-9]{36,}"),
        ("ghu_", r"ghu_[A-Za-z0-9]{36,}"),
        ("ghs_", r"ghs_[A-Za-z0-9]{36,}"),
        ("ghr_", r"ghr_[A-Za-z0-9]{36,}"),
        ("github_pat_", r"github_pat_[A-Za-z0-9_]{40,}"),
        ("glpat-", r"glpat-[A-Za-z0-9_-]{20,}"),
        ("xoxb-", r"xoxb-[A-Za-z0-9-]{20,}"),
        ("xoxp-", r"xoxp-[A-Za-z0-9-]{20,}"),
        ("AKIA", r"AKIA[0-9A-Z]{16}(?![0-9A-Za-z])"),
        ("AIza", r"AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"),
        (
            "-----BEGIN ",
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.{40,}?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        ),
    )
}
FORMATS["-----BEGIN "] = re.compile(FORMATS["-----BEGIN "].pattern, re.DOTALL)

# The provider produced these itself and refuses them when edited; what they hold, it already has.
SIGNED_BLOCKS = frozenset({"thinking", "redacted_thinking"})
OPAQUE_KEYS = frozenset({"signature", "encrypted_content"})


# \n, \u0022, \x22, %3D, and the end of a terminal colour sequence
ESCAPE_BEFORE = re.compile(
    r"(?:\\[nrtbf0]|\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}|%[0-9a-fA-F]{2}"
    r"|(?:\x1b|\\u001b|\\x1b|\\033|\\e)\[[0-9;]*m)$"
)


def fingerprint(value: str) -> str:
    """The identifier used in the local log. Local only: a short secret can be guessed from it."""
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:12]


def looks_random(value: str) -> bool:
    """A generated credential, never ordinary text (the rule of trajectoriz)."""
    return (
        len(value) >= 20
        and not any(c.isspace() for c in value)
        and any(c.isalpha() for c in value)
        and any(c.isdigit() for c in value)
        and len(set(value)) >= min(16, 0.4 * len(value))
    )


def _base64_forms(value: str) -> Iterator[str]:
    """The characters of any base64 text holding the value, whatever comes before and after it."""
    raw = value.encode("utf-8", "surrogatepass")
    for offset in range(3):
        encoded = base64.b64encode(b"\0" * offset + raw).decode()
        # drop the characters that also depend on the neighbouring bytes
        start = (0, 2, 3)[offset]
        end = (offset + len(raw)) * 8 // 6
        inner = encoded[start:end]
        yield inner
        yield inner.replace("+", "-").replace("/", "_")


def _forms(value: str) -> Iterator[str]:
    """The texts under which a value may appear in a body whose own JSON is already decoded."""
    yield value
    for ascii_only in (True, False):
        once = json.dumps(value, ensure_ascii=ascii_only)[1:-1]
        yield once
        yield json.dumps(once, ensure_ascii=ascii_only)[1:-1]
    yield quote(value, safe="")
    yield quote(value)
    yield quote_plus(value)
    raw = value.encode("utf-8", "surrogatepass")
    yield raw.hex()
    yield raw.hex().upper()
    yield from _base64_forms(value)


@dataclass
class Findings:
    """Replacements by ledger fingerprint, or `openbao:` and the id of an item that is not known but
    recognised; and the secrets left alone in signed blocks."""

    replaced: Counter[str] = field(default_factory=Counter)
    signed: Counter[str] = field(default_factory=Counter)


class Matcher:
    """Replaces the given secrets. A value always gets the same marker, made with the local key."""

    def __init__(
        self,
        secrets: Iterable[str],
        key: bytes,
        excluded: Iterable[str] = (),
        formats: bool = True,
    ) -> None:
        if len(key) < 16:
            raise ValueError("the marker key needs at least 16 bytes")
        self._key = key
        self.recogniser: Recogniser | None = None
        skip = frozenset(excluded)
        words: dict[str, tuple[str, bool]] = {}
        self.known = 0
        self.skipped_short = 0
        for value in sorted(set(secrets), key=len, reverse=True):
            value = value.strip()
            if fingerprint(value) in skip:
                continue
            if len(value) < MIN_LENGTH:
                self.skipped_short += 1
                continue
            self.known += 1
            parts = [value]
            if "\n" in value:  # a reflowed or partly printed key: each of its random lines counts
                parts += [
                    line.strip()
                    for line in value.splitlines()
                    if len(line.strip()) >= MIN_LINE_LENGTH and looks_random(line.strip())
                ]
            for part in parts:
                for form in _forms(part):
                    if len(form) >= MIN_LENGTH:
                        # a password made of words must stand alone, not inside a longer word
                        words.setdefault(form, (value, form == part and not looks_random(part)))
        self._automaton = ahocorasick.Automaton()
        for form, (value, alone) in words.items():
            self._automaton.add_word(form, (len(form), value, alone))
        if formats:
            for prefix in FORMATS:
                if prefix not in self._automaton:
                    self._automaton.add_word(prefix, (len(prefix), None, False))
        if len(self._automaton):
            self._automaton.make_automaton()

    def marker(self, value: str) -> str:
        """The text that replaces a value. It says nothing about the value without the local key."""
        digest = hmac.new(self._key, value.encode("utf-8", "surrogatepass"), hashlib.sha256)
        return f"[REDACTED:{digest.hexdigest()[:12]}]"

    def _recognised(self, text: str) -> dict[str, str]:
        """The secrets in the text that are not known but recognised, each with its label."""
        if self.recogniser is None:
            return {}
        return {form: f"openbao:{item}" for form, item in self.recogniser.find(text).items()}

    def known_spans(self, text: str) -> list[tuple[int, int, str]]:
        """Where a secret that is known or recognised is, without the unknown tokens of a format."""
        return self._spans(text, self._recognised(text), formats=False)

    def _spans(
        self, text: str, recognised: dict[str, str], formats: bool = True
    ) -> list[tuple[int, int, str]]:
        """The non-overlapping matches, the longest first where several start together."""
        found: list[tuple[int, int, str]] = []
        for form, label in recognised.items():
            start = text.find(form)
            while start >= 0:
                found.append((start, start + len(form), label))
                start = text.find(form, start + 1)
        known = self._automaton.iter(text) if len(self._automaton) else ()
        for last, (length, value, alone) in known:
            start, end = last - length + 1, last + 1
            if value is None:
                if not formats:
                    continue
                match = FORMATS[text[start:end]].match(text, start)
                before = text[start - 1 : start]
                if match is None or (before.isalnum() and text[start] != "-"):  # a longer word
                    continue
                token = match.group()
                if len(set(token)) < min(16, 0.4 * len(token)):  # a placeholder: ghp_xxxxxxxx
                    continue
                found.append((start, match.end(), token))
            elif alone and not _stands_alone(text, start, end):
                continue
            else:
                found.append((start, end, value))
        found.sort(key=lambda span: (span[0], -span[1]))
        merged: list[tuple[int, int, str]] = []
        for start, end, value in found:
            if merged and start < merged[-1][1]:
                if end > merged[-1][1]:  # overlapping secrets: cover both
                    merged[-1] = (merged[-1][0], end, merged[-1][2])
                continue
            merged.append((start, end, value))
        return merged

    def text(self, text: str, counts: Counter[str], recognised: dict[str, str]) -> str:
        """Replace the secrets of a text and count them."""
        labels = set(recognised.values())
        out: list[str] = []
        position = 0
        for start, end, value in self._spans(text, recognised):
            out += [text[position:start], self.marker(value)]
            counts[value if value in labels else fingerprint(value)] += 1
            position = end
        if not out:
            return text
        return "".join([*out, text[position:]])

    def body(self, body: bytes) -> tuple[bytes, Findings]:
        """Replace the secrets of a body. Without any, the very same bytes are returned.

        A JSON body is decoded, so a match can neither hide behind an escape nor break the JSON.
        """
        findings = Findings()
        try:
            document = json.loads(body)
        except ValueError, RecursionError:
            text = body.decode("utf-8", "surrogateescape")
            cleaned = self.text(text, findings.replaced, self._recognised(text))
            if not findings.replaced:
                return body, findings
            return cleaned.encode("utf-8", "surrogateescape"), findings
        strings: list[str] = []
        _collect(document, strings)
        joined = SEPARATOR.join(strings)
        recognised = self._recognised(joined)
        if not self._spans(joined, recognised):
            return body, findings
        cleaned_document = self._walk(document, findings, recognised)
        if not findings.replaced:
            return body, findings
        return json.dumps(cleaned_document, separators=(",", ":")).encode(), findings

    def _report_signed(self, node: Any, findings: Findings, recognised: dict[str, str]) -> None:
        strings: list[str] = []
        _collect(node, strings)
        self.text(SEPARATOR.join(strings), findings.signed, recognised)

    def _walk(self, node: Any, findings: Findings, recognised: dict[str, str]) -> Any:
        if isinstance(node, str):
            return self.text(node, findings.replaced, recognised)
        if isinstance(node, list):
            return [self._walk(item, findings, recognised) for item in node]
        if isinstance(node, dict):
            if _is_signed(node):
                self._report_signed(node, findings, recognised)
                return node
            cleaned: dict[str, Any] = {}
            for name, value in node.items():
                if name in OPAQUE_KEYS and isinstance(value, str):
                    self._report_signed(value, findings, recognised)
                else:
                    value = self._walk(value, findings, recognised)
                cleaned[self.text(name, findings.replaced, recognised)] = value
            return cleaned
        return node


def _is_signed(node: dict[str, Any]) -> bool:
    """A thinking block. A tool schema can also have a property called "type", holding anything."""
    kind = node.get("type")
    return isinstance(kind, str) and kind in SIGNED_BLOCKS


def _stands_alone(text: str, start: int, end: int) -> bool:
    """Whether text[start:end] is no part of a longer word. A letter ending an escape is no word."""
    if end < len(text) and text[end].isalnum() and text[end - 1].isalnum():
        return False
    if start and text[start - 1].isalnum() and text[start].isalnum():
        return ESCAPE_BEFORE.search(text[max(0, start - 16) : start]) is not None
    return True


def _collect(node: Any, strings: list[str]) -> None:
    if isinstance(node, str):
        strings.append(node)
    elif isinstance(node, list):
        for item in node:
            _collect(item, strings)
    elif isinstance(node, dict):
        for name, value in node.items():
            strings.append(name)
            _collect(value, strings)
