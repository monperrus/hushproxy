"""Secrets that are recognised without being known, and the broker that describes them."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import threading
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest

from hushproxy._loader import Link
from hushproxy._matcher import Matcher
from hushproxy._recogniser import CHUNK, Recogniser
from tests.test_loader import Daemon, eventually, memory_holds, upload

KNOWN, FIRST, SECOND = "Zq8vT2mLx9Rw4KpN7sYb", "Jd3Hf6Gc1/VaQe5+UtWk0P", "Hb6Wn1Xc5Tg0Vk8Ue3Ra"
KEY = b"k" * 32
SCRYPT = {"n": 2**4, "r": 1, "p": 1, "dklen": 16}
SALT, MULTIPLIER = b"s" * 16, 0x9E3779B97F4A7C15


def describe(ident: str, *values: str) -> dict[str, Any]:
    """An item as unambient describes it, in some of the forms; the anchor is in the middle."""
    records = []
    for value in values:
        encoded = base64.b64encode(value.encode()).decode().rstrip("=")[:-1]
        for form in {value, quote(value, safe=""), encoded}:
            raw = form.encode()
            number = int.from_bytes(raw[5:13], "little")
            digest = hashlib.scrypt(raw, salt=SALT, **SCRYPT).hex()
            anchor = (number * MULTIPLIER % 2**64) >> 24
            records.append({"offset": 5, "length": len(raw), "anchor": anchor, "hash": digest})
    return {"id": ident, "records": records}


def answer(*items: dict[str, Any], generation: str = "g0", too_weak: int = 0) -> dict[str, Any]:
    return {
        "generation": generation,
        "salt": SALT.hex(),
        "multiplier": MULTIPLIER,
        "scrypt": SCRYPT,
        "items": list(items),
        "too_weak": too_weak,
    }


@pytest.fixture
def matcher() -> Matcher:
    m = Matcher([KNOWN], KEY)
    m.recogniser = Recogniser(answer(describe("aaa", FIRST), describe("bbb", SECOND)))
    return m


@pytest.mark.parametrize(
    "around",
    ["{}", '"{}"', "`{}`", "KEY={};", "https://u:{}@h/", "abc{}xyz", "123{}456", "é{}🔑", "{0}{0}"],
)
def test_recognised_whatever_is_around(matcher: Matcher, around: str) -> None:
    text = around.format(FIRST)
    cleaned, findings = matcher.body(json.dumps({"k": [text, "é"]}).encode())
    marker = matcher.marker("openbao:aaa")
    assert json.loads(cleaned) == {"k": [around.format(marker), "é"]}
    assert findings.replaced == {"openbao:aaa": text.count(FIRST)}


def test_other_forms_and_plain_bodies(matcher: Matcher) -> None:
    marker = matcher.marker("openbao:aaa")
    assert matcher.body(f"q={quote(FIRST, safe='')}&".encode())[0] == f"q={marker}&".encode()
    encoded = base64.b64encode(FIRST.encode()).decode()
    assert marker.encode() in matcher.body(encoded.encode())[0]
    assert matcher.body(b"\xff" + FIRST.encode())[0] == b"\xff" + marker.encode()


def test_known_and_recognised_together(matcher: Matcher) -> None:
    body = json.dumps({"a": f"{KNOWN} {SECOND}", FIRST: FIRST}).encode()
    cleaned, findings = matcher.body(body)
    assert not any(s.encode() in cleaned for s in (KNOWN, FIRST, SECOND))
    assert sum(findings.replaced.values()) == 4 and findings.replaced["openbao:aaa"] == 2
    signed = {"type": "thinking", "thinking": SECOND, "signature": "x"}
    cleaned, findings = matcher.body(json.dumps([signed, FIRST]).encode())
    assert json.loads(cleaned)[0] == signed and findings.signed == {"openbao:bbb": 1}


@pytest.mark.parametrize("text", ["", "short", FIRST[:-1], FIRST[1:], FIRST.lower(), "a" * 100_000])
def test_a_part_of_a_secret_is_not_the_secret(matcher: Matcher, text: str) -> None:
    body = json.dumps([text]).encode()
    assert matcher.body(body)[0] is body


def test_found_at_every_position(matcher: Matcher) -> None:
    recogniser = matcher.recogniser
    assert recogniser is not None
    edge = CHUNK * 8
    for before in [*range(17), *range(edge - 24, edge + 9)]:
        assert recogniser.find("x" * before + FIRST) == {FIRST: "aaa"}, before


def test_a_broken_answer_is_an_error() -> None:
    for field, value in (("salt", "zz"), ("multiplier", -1), ("items", [{"id": "a"}])):
        with pytest.raises((ValueError, KeyError, OverflowError)):
            Recogniser(answer() | {field: value})
    item = describe("a", FIRST)
    item["records"][0]["offset"] = 1000
    with pytest.raises(ValueError, match="anchor"):
        Recogniser(answer(item))


class Broker:
    """unambient's broker: one Varlink call per connection, served from a thread."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.answer = answer()
        self.error = ""
        self.start()

    def start(self) -> None:
        self.path.unlink(missing_ok=True)
        self.server = socket.socket(socket.AF_UNIX)
        self.server.bind(str(self.path))
        self.server.listen()
        threading.Thread(target=self.serve, args=(self.server,), daemon=True).start()

    def serve(self, server: socket.socket) -> None:
        while True:
            try:
                connection, _ = server.accept()
            except OSError:
                return
            with connection:
                raw = b""
                while not raw.endswith(b"\0"):
                    raw += connection.recv(4096)
                request = json.loads(raw[:-1])
                assert request["method"] == "org.unambient.Trust.RecogniseForService"
                reply: dict[str, Any] = {"parameters": self.answer}
                if self.error:
                    name = f"org.unambient.Trust.{self.error}"
                    reply = {"error": name, "parameters": {"message": "no"}}
                elif request["parameters"]["since"] == self.answer["generation"]:
                    reply = {"parameters": {"generation": self.answer["generation"], "items": None}}
                connection.sendall(json.dumps(reply).encode() + b"\0")

    def stop(self) -> None:
        self.server.shutdown(socket.SHUT_RDWR)
        self.server.close()
        self.path.unlink()


def test_the_matcher_follows_the_broker(tmp_path: Path) -> None:
    broker = Broker(tmp_path / "broker.sock")
    broker.error = "Refused"
    (tmp_path / "CONFIGURATION").mkdir()
    (tmp_path / "CONFIGURATION" / "openbao").touch()
    (tmp_path / "CONFIGURATION" / "hosts").write_text("localhost.test")
    os.environ["HUSHPROXY_BROKER_SOCKET"] = str(broker.path)
    try:
        daemon = Daemon(tmp_path)
    finally:
        del os.environ["HUSHPROXY_BROKER_SOCKET"]
    try:
        daemon.start("serve")
        Link(daemon.socket).ask({"add": [KNOWN], "complete": True})
        status = daemon.status()
        assert status["loaded"] is False and status["keyring"] is True and status["openbao"] is None
        assert upload(daemon, 9, b'{"clean": 1}') != 502  # refused: one source is missing
        broker.answer = answer(describe("aaa", FIRST), generation="g1", too_weak=2)
        broker.error = ""
        assert eventually(lambda: daemon.status()["loaded"], 15)
        assert daemon.status()["openbao"] == {"recognised": 1, "too_weak": 2}
        assert upload(daemon, 9, b'{"clean": 1}') == 502  # checked, and nobody listens there
        pid = daemon.processes["match"].pid
        assert memory_holds(pid, KNOWN.encode()) and not memory_holds(pid, FIRST.encode())
        broker.answer = answer(describe("aaa", FIRST), describe("bbb", SECOND), generation="g2")
        assert eventually(
            lambda: daemon.status()["openbao"] == {"recognised": 2, "too_weak": 0}, 15
        )
        broker.stop()
        assert upload(daemon, 9, b'{"clean": 1}') == 502  # still checked while the broker is away
        assert upload(daemon, 9, json.dumps([FIRST]).encode()) == 502
        log = (tmp_path / "serve-LOGS" / "events.jsonl").read_text()
        assert "openbao:aaa" in log and FIRST not in log
    finally:
        daemon.stop_all()
