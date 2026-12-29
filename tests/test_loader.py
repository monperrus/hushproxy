"""The loader, the store and its socket, and the daemon that `hushproxy serve` starts."""

from __future__ import annotations

import asyncio
import http.client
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
from hushproxy._check import Checker, CheckFailed, NotLoaded, answer
from hushproxy._loader import KeyringError, Link, run
from hushproxy._match import read_lines
from hushproxy._matcher import Findings, Matcher, fingerprint
from hushproxy._store import SecretStore, listen

FIRST, SECOND = "Zq8vT2mLx9Rw4KpN7sYb", "Jd3Hf6Gc1VaQe5UtWk0P"
KEY = b"k" * 32


class FakeKeyring:
    def __init__(self) -> None:
        self.values = [FIRST]
        self.locked = False
        self.changed = threading.Event()

    def read(self) -> dict[str, set[str]]:
        if self.locked:
            raise KeyringError("locked")
        return {value: {f"item {i}"} for i, value in enumerate(self.values)}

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
    """`hushproxy match` and `hushproxy serve`, with the directories systemd would make."""

    def __init__(self, tmp: Path, operator: int | None = None) -> None:
        self.tmp = tmp
        me = str(os.getuid())
        common = {**os.environ, "HUSHPROXY_PROXY_UID": me}
        common["HUSHPROXY_OPERATOR_UID"] = me if operator is None else str(operator)
        common["HUSHPROXY_CHECK_SOCKET"] = str(tmp / "match-RUNTIME" / "check.sock")
        common["CONFIGURATION_DIRECTORY"] = str(tmp / "CONFIGURATION")
        (tmp / "CONFIGURATION").mkdir(exist_ok=True)
        self.environment = {}
        for command in ("match", "serve"):
            self.environment[command] = dict(common)
            for name in ("RUNTIME", "STATE", "LOGS"):
                directory = tmp / f"{command}-{name}"
                directory.mkdir(exist_ok=True)
                self.environment[command][f"{name}_DIRECTORY"] = str(directory)
        self.socket = str(tmp / "match-RUNTIME" / "secrets.sock")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.processes: dict[str, subprocess.Popen[bytes]] = {}
        self.start("match")

    def start(self, command: str) -> None:
        line = [sys.executable, "-m", "hushproxy", command]
        if command == "serve":
            line += ["--port", str(self.port)]
        self.processes[command] = subprocess.Popen(line, env=self.environment[command])
        assert eventually(self.listens if command == "serve" else self.answers, 20)

    def listens(self) -> bool:
        with socket.socket() as s:
            return s.connect_ex(("127.0.0.1", self.port)) == 0

    def answers(self) -> bool:
        try:
            Link(self.socket).close()
        except OSError:
            return False
        return True

    def status(self) -> dict[str, object]:
        try:
            link = Link(self.socket)
            answer = link.ask({})
            link.close()
        except OSError as error:
            return {"error": str(error)}
        return answer

    def stop(self, command: str) -> None:
        process = self.processes.pop(command)
        process.terminate()
        process.wait(10)

    def stop_all(self) -> None:
        for command in list(self.processes):
            self.stop(command)


@pytest.fixture
def daemon(tmp_path: Path) -> Iterator[Daemon]:
    d = Daemon(tmp_path)
    yield d
    d.stop_all()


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
    daemon.stop("match")
    daemon.start("match")
    assert eventually(lambda: daemon.status().get("known") == 1)
    assert daemon.status()["loaded"] is True


def upload(daemon: Daemon, port: int, body: bytes) -> int:
    """Send a body through the proxy to a local host name that it checks."""
    connection = http.client.HTTPConnection("127.0.0.1", daemon.port, timeout=20)
    connection.request("POST", f"http://localhost.test:{port}/v1", body)
    return connection.getresponse().status


def memory_holds(pid: int, value: bytes) -> bool:
    """Search the memory of a child process."""
    with open(f"/proc/{pid}/maps") as maps, open(f"/proc/{pid}/mem", "rb", 0) as memory:
        for line in maps:
            span, access = line.split()[:2]
            start, end = (int(x, 16) for x in span.split("-"))
            if "r" not in access or "[v" in line:
                continue
            try:
                memory.seek(start)
                if value in memory.read(end - start):
                    return True
            except OSError:
                continue
    return False


def test_the_proxy_process_never_holds_the_secrets(daemon: Daemon) -> None:
    (daemon.tmp / "CONFIGURATION" / "hosts").write_text("localhost.test")
    daemon.start("serve")
    Link(daemon.socket).ask({"add": [FIRST], "complete": True})
    for _ in range(100):  # nobody listens there: checked, then 502
        assert upload(daemon, 9, b'{"clean": 1}') == 502
    assert memory_holds(daemon.processes["match"].pid, FIRST.encode())  # the search works
    assert not memory_holds(daemon.processes["serve"].pid, FIRST.encode())
    daemon.stop("match")
    assert upload(daemon, 9, b'{"clean": 1}') == 500  # no matcher, no upload
    for name in ("serve-STATE/mitmproxy-ca.pem", "match-STATE/marker.key"):
        assert (daemon.tmp / name).stat().st_mode & 0o077 == 0
    for path in daemon.tmp.rglob("*"):
        if path.is_file():
            assert FIRST.encode() not in path.read_bytes()


def test_the_check_socket(tmp_path: Path) -> None:
    class Broken(Matcher):
        def body(self, body: bytes) -> tuple[bytes, Findings]:
            raise ZeroDivisionError(body)

    async def go() -> None:
        current: Matcher | None = None
        path = tmp_path / "c"
        check = Checker(path)
        with pytest.raises(CheckFailed, match="unreachable"):
            await check(b"x")
        server = await answer(lambda: current, path, os.getuid())
        with pytest.raises(NotLoaded):
            await check(b"x")
        current = Matcher([FIRST], KEY)
        assert await check(b"clean") == (b"clean", Findings())
        big = b'["' + b"a" * 5_000_000 + b'\\n", "' + FIRST.encode() + b'"]'
        cleaned, findings = await check(big)
        assert json.loads(cleaned)[1] == current.marker(FIRST) and len(cleaned) > 5_000_000
        assert findings.replaced == {fingerprint(FIRST): 1}
        current = Broken([FIRST], KEY)
        with pytest.raises(CheckFailed, match=r"the check failed \(ZeroDivisionError\)$"):
            await check(FIRST.encode())
        server.close()
        server = await answer(lambda: current, path, os.getuid() + 1)
        with pytest.raises(CheckFailed):  # another user gets no answer
            await check(b"x")
        server.close()

    asyncio.run(go())


def test_another_user_is_refused(tmp_path: Path) -> None:
    daemon = Daemon(tmp_path, operator=os.getuid() + 1)
    try:
        assert "only the operator" in str(daemon.status()["error"])
    finally:
        daemon.stop_all()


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
    bad += [b'{"names": [1]}', b'{"names": {"a": [1]}}', b'{"names": {"a": 1}}']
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
    store = SecretStore(KEY, read_lines(tmp_path / "exclude"))
    store.add([FIRST, SECOND], complete=True)
    assert store.status()["known"] == 1
    assert read_lines(tmp_path / "none") == []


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
