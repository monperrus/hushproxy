"""The add-on in a real mitmdump, between a client and a fake provider."""

from __future__ import annotations

import asyncio
import gzip
import http.client
import json
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import websockets

from hushproxy._addon import HOSTS, allow_hosts, read_hosts
from hushproxy._matcher import Matcher, fingerprint

TOKEN = "Zq8vT2mLx9Rw4KpN7sYb"
KEY = b"k" * 32
MARKER = Matcher([TOKEN], KEY).marker(TOKEN)

SCRIPT = """
import hushproxy._addon as addon
from hushproxy._check import NotLoaded
from hushproxy._matcher import Matcher
matcher = Matcher([{token!r}], {key!r})
async def check(body):
    if not {loaded}:
        raise NotLoaded
    return 1 / 0 if {broken} else matcher.body(body)
addons = [addon.SecretFilter(check, open({log!r}, "a"),
    report_only={report_only}, hosts=["127.0.0.1"])]
"""


@dataclass
class Provider:
    """Records what it receives and answers in two parts, half a second apart."""

    port: int
    received: list[tuple[str, dict[str, str], bytes]] = field(default_factory=list)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
def provider() -> Iterator[Provider]:
    state = Provider(0)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers.get("content-length", 0)))
            headers = {k.lower(): v for k, v in self.headers.items()}
            state.received.append((self.path, headers, body))
            self.send_response(200)
            self.send_header("transfer-encoding", "chunked")
            self.end_headers()
            for part in (b"first", b"second"):
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
                self.wfile.flush()
                time.sleep(0.5)
            self.wfile.write(b"0\r\n\r\n")

        def log_message(self, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    state.port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield state
    server.shutdown()


class Proxy:
    def __init__(
        self, tmp: Path, loaded: bool = True, report_only: bool = False, broken: bool = False
    ) -> None:
        self.port, self.log = free_port(), tmp / "log.jsonl"
        script = tmp / "addon.py"
        script.write_text(
            SCRIPT.format(
                token=TOKEN,
                key=KEY,
                loaded=loaded,
                broken=broken,
                log=str(self.log),
                report_only=report_only,
            )
        )
        command = [str(Path(sys.executable).with_name("mitmdump")), "-q", "-s", str(script)]
        command += ["--listen-host", "127.0.0.1", "--listen-port", str(self.port)]
        self.process = subprocess.Popen([*command, "--set", f"confdir={tmp}"])
        for _ in range(800):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", self.port)) == 0:
                    return
            time.sleep(0.05)
        raise RuntimeError("mitmdump did not start")

    def post(self, provider: Provider, body: bytes, **headers: str) -> tuple[int, bytes, float]:
        """Status, body, and the seconds until the first part of the answer."""
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        names = {k.replace("_", "-"): v for k, v in headers.items()}
        start = time.monotonic()
        c.request("POST", f"http://127.0.0.1:{provider.port}/v1/any/path?key=q", body, names)
        answer = c.getresponse()
        first = answer.read1()
        elapsed = time.monotonic() - start
        return answer.status, first + answer.read(), elapsed

    def events(self) -> list[dict[str, object]]:
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def stop(self) -> None:
        self.process.terminate()
        self.process.wait(10)


@pytest.fixture
def proxy(tmp_path: Path) -> Iterator[Proxy]:
    p = Proxy(tmp_path)
    yield p
    p.stop()


def test_a_secret_is_replaced_and_the_answer_streams(proxy: Proxy, provider: Provider) -> None:
    status, answer, first = proxy.post(provider, json.dumps({"a": TOKEN}).encode())
    assert (status, answer) == (200, b"firstsecond")
    assert first < 0.45
    _, headers, body = provider.received[0]
    assert json.loads(body) == {"a": MARKER}
    assert int(headers["content-length"]) == len(body)
    assert proxy.events()[0]["fingerprints"] == {fingerprint(TOKEN): 1}
    assert TOKEN not in proxy.log.read_text() and "key=q" not in proxy.log.read_text()


def test_a_body_without_a_secret_is_untouched(proxy: Proxy, provider: Provider) -> None:
    body = b'{ "n": 1.10,  "x": "\\u00e9"}'
    proxy.post(provider, body, x_api_key=TOKEN)
    assert provider.received[0][2] == body
    assert provider.received[0][1]["x-api-key"] == TOKEN  # the agent's own credential
    assert proxy.events() == []


def test_a_compressed_body_is_checked(proxy: Proxy, provider: Provider) -> None:
    proxy.post(provider, gzip.compress(json.dumps([TOKEN]).encode()), content_encoding="gzip")
    assert json.loads(gzip.decompress(provider.received[0][2])) == [MARKER]


def test_a_body_that_cannot_be_decoded_is_refused(proxy: Proxy, provider: Provider) -> None:
    status, answer, _ = proxy.post(provider, b"not gzip " + TOKEN.encode(), content_encoding="gzip")
    assert status == 400 and b"cannot be decoded" in answer
    status, _, _ = proxy.post(provider, TOKEN.encode(), content_encoding="unheard-of")
    assert status == 400
    assert provider.received == []


def test_without_loaded_secrets_nothing_leaves(tmp_path: Path, provider: Provider) -> None:
    proxy = Proxy(tmp_path, loaded=False)
    try:
        status, answer, _ = proxy.post(provider, b"{}")
    finally:
        proxy.stop()
    assert status == 503 and b"no secrets are loaded" in answer
    assert provider.received == []


def test_a_failing_check_refuses_the_request(tmp_path: Path, provider: Provider) -> None:
    proxy = Proxy(tmp_path, broken=True)
    try:
        status, answer, _ = proxy.post(provider, b"{}")
    finally:
        proxy.stop()
    assert status == 500 and b"the check failed (ZeroDivisionError)" in answer
    assert provider.received == []


def test_report_only_changes_nothing_and_logs(tmp_path: Path, provider: Provider) -> None:
    proxy = Proxy(tmp_path, report_only=True)
    try:
        proxy.post(provider, json.dumps([TOKEN]).encode())
    finally:
        proxy.stop()
    assert json.loads(provider.received[0][2]) == [TOKEN]
    assert [e["event"] for e in proxy.events()] == ["would_replace"]


def test_websocket_messages_are_checked(proxy: Proxy) -> None:
    received: list[str | bytes] = []

    async def run() -> str | bytes:
        async def echo(connection: websockets.ServerConnection) -> None:
            async for message in connection:
                received.append(message)
                await connection.send(json.dumps({"from": "provider", "echo": TOKEN}))

        async with websockets.serve(echo, "127.0.0.1", 0) as server:
            port = server.sockets[0].getsockname()[1]
            via = f"http://127.0.0.1:{proxy.port}"
            async with websockets.connect(f"ws://127.0.0.1:{port}/r", proxy=via) as client:
                await client.send(json.dumps({"input": TOKEN}))
                return await client.recv()

    answer = asyncio.run(run())
    assert json.loads(received[0]) == {"input": MARKER}
    assert json.loads(answer)["echo"] == TOKEN  # only uploads are changed


def test_hosts_of_the_file_are_added_and_checked(tmp_path: Path) -> None:
    file = tmp_path / "hosts"
    assert read_hosts(file) == HOSTS
    file.write_text("# mine\nLLM.example.org  # home\n\napi.openai.com\n")
    assert read_hosts(file) == (*HOSTS, "llm.example.org")
    for bad in ("https://llm.example.org", "*.example.org", "llm.example.org:8080", "a b"):
        file.write_text(bad)
        with pytest.raises(ValueError, match="not a host name"):
            read_hosts(file)


def test_only_the_listed_hosts_are_decrypted() -> None:
    import re

    for host in HOSTS:
        assert re.search(allow_hosts(HOSTS), f"{host}:443")
    for host in ("github.com:443", "evil-api.openai.com:443", "api.openai.com.evil.org:443"):
        assert not re.search(allow_hosts(HOSTS), host)


def test_report_only_lets_unchecked_requests_through(tmp_path: Path, provider: Provider) -> None:
    proxy = Proxy(tmp_path, loaded=False, report_only=True)
    try:
        status, _, _ = proxy.post(provider, b"{}")
    finally:
        proxy.stop()
    assert status == 200 and len(provider.received) == 1
    assert [e["event"] for e in proxy.events()] == ["would_refuse"]
