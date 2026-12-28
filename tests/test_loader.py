"""The loader, the store and its socket, and the daemon that `hushproxy serve` starts."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography import x509

from hushproxy._addon import HOSTS
from hushproxy._ca import ensure_ca
from hushproxy._loader import KeyringError, Proxy, run
from hushproxy._matcher import Matcher, fingerprint
from hushproxy._service import read_excluded
from hushproxy._store import SecretStore, listen

FIRST, SECOND = "Zq8vT2mLx9Rw4KpN7sYb", "Jd3Hf6Gc1VaQe5UtWk0P"
KEY = b"k" * 32


class FakeKeyring:
    def __init__(self) -> None:
        self.values = [FIRST]
        self.locked = False
        self.changed = threading.Event()

    def read(self) -> list[str]:
        if self.locked:
            raise KeyringError("locked")
        return list(self.values)

    def wait(self, seconds: float) -> bool:
        changed = self.changed.wait(0.05)
        self.changed.clear()
        return changed


def eventually(condition: object, seconds: float = 10) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if condition():  # type: ignore[operator]
            return True
        time.sleep(0.05)
    return False


class Daemon:
    """`hushproxy serve` with the directories systemd would make."""

    def __init__(self, tmp: Path, operator: int | None = None, report_only: bool = False) -> None:
        self.tmp = tmp
        self.environment = dict(os.environ)
        for name in ("RUNTIME", "STATE", "LOGS", "CONFIGURATION"):
            (tmp / name).mkdir(exist_ok=True)
            self.environment[f"{name}_DIRECTORY"] = str(tmp / name)
        self.environment["HUSHPROXY_OPERATOR_UID"] = str(
            os.getuid() if operator is None else operator
        )
        if report_only:
            (tmp / "CONFIGURATION" / "report-only").touch()
        self.socket = str(tmp / "RUNTIME" / "secrets.sock")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.start()

    def start(self) -> None:
        command = [sys.executable, "-m", "hushproxy", "serve", "--port", str(self.port)]
        self.process = subprocess.Popen(command, env=self.environment)
        assert eventually(self.answers, 20)

    def answers(self) -> bool:
        try:
            Proxy(self.socket).close()
        except OSError:
            return False
        return True

    def status(self) -> dict[str, object]:
        try:
            proxy = Proxy(self.socket)
            answer = proxy.ask({})
            proxy.close()
        except OSError as error:
            return {"error": str(error)}
        return answer

    def stop(self) -> None:
        self.process.terminate()
        self.process.wait(10)


@pytest.fixture
def daemon(tmp_path: Path) -> Iterator[Daemon]:
    d = Daemon(tmp_path)
    yield d
    d.stop()


def test_the_loader_supplies_changes_and_restarts(daemon: Daemon) -> None:
    assert daemon.status()["loaded"] is False
    keyring = FakeKeyring()
    keyring.locked = True
    threading.Thread(target=run, args=(daemon.socket, lambda: keyring), daemon=True).start()
    time.sleep(0.5)
    assert daemon.status()["loaded"] is False  # a locked keyring is not a complete set
    keyring.locked = False
    assert eventually(lambda: daemon.status().get("known") == 1)
    keyring.values.append(SECOND)
    keyring.changed.set()
    assert eventually(lambda: daemon.status().get("known") == 2)
    keyring.values = [SECOND]
    keyring.changed.set()
    time.sleep(0.3)
    assert daemon.status()["known"] == 2  # a rotated secret stays known
    daemon.stop()
    daemon.start()
    assert eventually(lambda: daemon.status().get("known") == 1)
    assert daemon.status()["loaded"] is True


def test_private_files_and_no_value_on_disk(daemon: Daemon) -> None:
    proxy = Proxy(daemon.socket)
    proxy.ask({"add": [FIRST], "complete": True})
    for name in ("mitmproxy-ca.pem", "marker.key"):
        assert (daemon.tmp / "STATE" / name).stat().st_mode & 0o077 == 0
    for path in daemon.tmp.rglob("*"):
        if path.is_file():
            assert FIRST.encode() not in path.read_bytes()


def test_another_user_is_refused(tmp_path: Path) -> None:
    daemon = Daemon(tmp_path, operator=os.getuid() + 1)
    try:
        assert "only the operator" in str(daemon.status()["error"])
    finally:
        daemon.stop()


def ask_raw(store: SecretStore, tmp: Path, lines: list[bytes]) -> list[dict[str, object]]:
    async def go() -> list[dict[str, object]]:
        server = await listen(store, tmp / "s", os.getuid())
        reader, writer = await asyncio.open_unix_connection(str(tmp / "s"))
        answers = []
        for line in lines:
            writer.write(line + b"\n")
            answers.append(json.loads(await reader.readline()))
        writer.close()
        server.close()
        return answers

    return asyncio.run(go())


def test_bad_requests_change_nothing_and_quote_nothing(tmp_path: Path) -> None:
    store = SecretStore(KEY)
    bad = [b'{"add": ["' + FIRST.encode(), b"[1]", b'{"add": [1]}', b'{"add": 5}', b'"x"']
    answers = ask_raw(store, tmp_path, bad)
    assert all("error" in answer for answer in answers)
    assert FIRST not in json.dumps(answers)
    assert store.matcher() is None


def test_an_empty_complete_set_does_not_open_the_proxy(tmp_path: Path) -> None:
    store = SecretStore(KEY)
    ask_raw(store, tmp_path, [b'{"add": [], "complete": true}'])
    assert store.matcher() is None
    ask_raw(store, tmp_path, [json.dumps({"add": [FIRST]}).encode()])
    assert store.matcher() is None  # not complete
    ask_raw(store, tmp_path, [b'{"complete": true}'])
    assert store.matcher() is not None


def test_nothing_can_be_removed(tmp_path: Path) -> None:
    store = SecretStore(KEY)
    ask_raw(store, tmp_path, [json.dumps({"add": [FIRST], "complete": True}).encode()])
    ask_raw(store, tmp_path, [b'{"add": [], "complete": false, "remove": ["x"], "exclude": ["y"]}'])
    matcher = store.matcher()
    assert matcher is not None
    assert matcher.body(json.dumps([FIRST]).encode())[1].replaced


def test_excluded_values_come_from_the_file(tmp_path: Path) -> None:
    (tmp_path / "exclude").write_text(f"# a user name\n{fingerprint(FIRST)}  # me\n\n")
    store = SecretStore(KEY, read_excluded(tmp_path / "exclude"))
    store.add([FIRST, SECOND], complete=True)
    assert store.status()["known"] == 1
    assert read_excluded(tmp_path / "none") == []


def test_the_ca_is_kept_and_limited_to_the_hosts(tmp_path: Path) -> None:
    first = ensure_ca(tmp_path, HOSTS)
    assert ensure_ca(tmp_path, HOSTS) == first
    assert ensure_ca(tmp_path, HOSTS[:2]) != first
    limits = x509.load_pem_x509_certificate(first).extensions.get_extension_for_class(
        x509.NameConstraints
    )
    assert limits.critical
    assert {name.value for name in limits.value.permitted_subtrees or ()} == set(HOSTS)


def test_the_marker_key_length() -> None:
    assert Matcher([FIRST], KEY).marker(FIRST).startswith("[REDACTED:")
