"""The find socket, the names, and the passwords of NetworkManager."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from hushproxy import _find, _networkmanager
from hushproxy._check import SIZE
from hushproxy._matcher import fingerprint
from hushproxy._store import SecretStore

KEY = b"k" * 32
TOKEN = "Zq8vT2mLx9Rw4KpN7sYb"  # made up
PADDED = "Jd3Hf6Gc1VaQe5UtWk0P\n"  # stored with a newline


def store() -> SecretStore:
    s = SecretStore(KEY)
    s.add([TOKEN, PADDED], True, {TOKEN: ["OpenRouter", "again"], PADDED: ["b"], "gone": ["x"]})
    return s


def ask(s: SecretStore, tmp: Path, *texts: bytes, uid: int | None = None) -> list[Any]:
    async def go() -> list[Any]:
        server = await _find.listen(s, tmp / "f", os.getuid() if uid is None else uid)
        reader, writer = await asyncio.open_unix_connection(str(tmp / "f"))
        answers = []
        for text in texts:
            writer.write(SIZE.pack(len(text)) + text)
            try:
                line = await reader.readline()
            except ConnectionError:
                line = b""
            answers.append(json.loads(line) if line else None)
        writer.close()
        server.close()
        return answers

    return asyncio.run(go())


def test_places_are_byte_offsets_and_names_are_told(tmp_path: Path) -> None:
    encoded = base64.b64encode(TOKEN.encode())
    text = "é\udcff ".encode("utf-8", "surrogateescape") + TOKEN.encode() + b" \xff " + encoded
    text += b" " + PADDED.strip().encode()
    clean, answer = ask(store(), tmp_path, b"nothing here", text)
    assert clean == {"loaded": True, "known": 2, "found": []}
    token, padded = answer["found"]
    assert (token["fingerprint"], token["names"]) == (fingerprint(TOKEN), ["OpenRouter", "again"])
    first, second = [text[start:end] for start, end in token["at"]]
    assert first == TOKEN.encode() and len(second) > 20 and second in encoded
    # the ledgers of leaks know a secret by the fingerprint of what the keyring holds
    assert (padded["fingerprint"], padded["names"]) == (fingerprint(PADDED), ["b"])
    assert [text[a:b] for a, b in padded["at"]] == [PADDED.strip().encode()]
    assert TOKEN not in json.dumps(answer)


def test_an_unknown_token_of_a_format_is_no_answer(tmp_path: Path) -> None:
    token = b"ghp_" + b"aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dF3gH5"
    s = store()
    assert ask(s, tmp_path, token)[0]["found"] == []
    s.add([token.decode()], True, {token.decode(): ["GitHub"]})
    assert ask(s, tmp_path, token)[0]["found"][0]["names"] == ["GitHub"]


def test_no_answer_without_all_secrets_for_others_and_for_long_texts(tmp_path: Path) -> None:
    assert ask(SecretStore(KEY), tmp_path, TOKEN.encode()) == [{"loaded": False}]
    assert ask(store(), tmp_path, TOKEN.encode(), uid=os.getuid() + 1) == [None]
    assert ask(store(), tmp_path, b"a" * (_find.MAX_TEXT + 1)) == [None]


def test_the_socket_exists_only_when_root_wants_it(tmp_path: Path) -> None:
    from test_loader import Daemon

    daemon = Daemon(tmp_path)
    find = tmp_path / "match-RUNTIME" / "find.sock"
    assert not find.exists() and daemon.status()["find"] is False
    daemon.stop("match")
    (tmp_path / "CONFIGURATION" / "find").touch()
    daemon.start("match")
    assert find.exists() and daemon.status()["find"] is True
    daemon.stop_all()


NMCLI = r"""connection.id:Home\: 5G
802-11-wireless-security.key-mgmt:wpa-psk
802-11-wireless-security.psk:cor\:rect\\horse

connection.id:Work
802-1x.identity:me@example.org
802-1x.password:staple-battery
802-1x.private-key:/etc/key.pem
vpn.secrets:password = one-two, otp = three-four
connection.id:Open
802-11-wireless-security.psk:<hidden>
gsm.password:
"""


def test_networkmanager() -> None:
    assert _networkmanager.parse(NMCLI) == {
        "cor:rect\\horse": {"NetworkManager 'Home: 5G' 802-11-wireless-security.psk"},
        "staple-battery": {"NetworkManager 'Work' 802-1x.password"},
        "one-two": {"NetworkManager 'Work' vpn.secrets.password"},
        "three-four": {"NetworkManager 'Work' vpn.secrets.otp"},
    }


def test_networkmanager_absent_or_broken(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    assert _networkmanager.read() == {}
    (tmp_path / "nmcli").write_text("#!/bin/sh\nexit 8\n")
    (tmp_path / "nmcli").chmod(0o755)
    with pytest.raises(subprocess.SubprocessError):
        _networkmanager.read()
