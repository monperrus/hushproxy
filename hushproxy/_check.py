"""The question the proxy asks the matcher: this upload, cleaned, please.

The proxy talks to the network and never holds the secrets. The matcher holds them, and has no
network.
One connection per upload: its size (8 bytes) and its bytes; then a line of JSON, and the cleaned
upload if something was replaced.
"""

from __future__ import annotations

import asyncio
import json
import struct
from collections import Counter
from collections.abc import Callable
from pathlib import Path

from hushproxy._matcher import Findings, Matcher
from hushproxy._store import peer_uid

SIZE = struct.Struct("!Q")
MAX_UPLOAD = 1 << 30
TIMEOUT = 60.0


class NotLoaded(Exception):
    """The matcher does not know all secrets yet."""


class CheckFailed(Exception):
    """The upload could not be checked."""


async def answer(
    matcher: Callable[[], Matcher | None], path: Path, proxy_uid: int
) -> asyncio.Server:
    """The matcher's side."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if peer_uid(writer) != proxy_uid:
                return
            (size,) = SIZE.unpack(await reader.readexactly(SIZE.size))
            if size > MAX_UPLOAD:
                return
            body = await reader.readexactly(size)
            cleaned = b""
            current = matcher()
            if current is None:
                head: dict[str, object] = {"loaded": False}
            else:
                try:
                    result, findings = current.body(body)
                except Exception as error:  # its text could quote the upload
                    head = {"error": type(error).__name__}
                else:
                    head = {"replaced": findings.replaced, "signed": findings.signed}
                    cleaned = result if findings.replaced else b""
            writer.write(json.dumps(head).encode() + b"\n" + cleaned)
            await writer.drain()
        except ConnectionError, asyncio.IncompleteReadError:
            pass
        finally:
            writer.close()

    path.unlink(missing_ok=True)
    server = await asyncio.start_unix_server(handle, path)
    path.chmod(0o666)  # the peer's uid decides, not the mode
    return server


class Checker:
    """The proxy's side."""

    def __init__(self, path: Path) -> None:
        self._path = path

    async def __call__(self, body: bytes) -> tuple[bytes, Findings]:
        """The cleaned upload and what was found. Raises when it could not be checked."""
        try:
            async with asyncio.timeout(TIMEOUT):
                line, rest = await self._ask(body)
        except (OSError, TimeoutError) as error:
            raise CheckFailed(f"the matcher is unreachable: {type(error).__name__}") from None
        try:
            head = json.loads(line)
        except ValueError:
            raise CheckFailed("the matcher closed the connection") from None
        if head.get("loaded") is False:
            raise NotLoaded
        if "error" in head:
            raise CheckFailed(f"the check failed ({head['error']})")
        findings = Findings(Counter(head["replaced"]), Counter(head["signed"]))
        if findings.replaced and not rest:
            raise CheckFailed("the matcher sent no cleaned upload")
        return (rest if findings.replaced else body), findings

    async def _ask(self, body: bytes) -> tuple[bytes, bytes]:
        reader, writer = await asyncio.open_unix_connection(self._path)
        try:
            writer.write(SIZE.pack(len(body)) + body)
            await writer.drain()
            line, _, rest = (await reader.read()).partition(b"\n")
            return line, rest
        finally:
            writer.close()
