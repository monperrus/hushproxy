"""The question a leak scanner asks the matcher: which known secrets are in this text, and where?

For the operator only, and only while root's file /etc/hushproxy/find exists. The answer names a
secret and its places in the text that was sent, so it reveals nothing that the asker did not
already have. It does let the asker test guesses: a sandbox must not give agents this socket.
A connection takes any number of questions, each the size of a text (8 bytes) and its bytes; each
answer is a line of JSON. Places are byte offsets.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from hushproxy._check import SIZE
from hushproxy._store import SecretStore, peer_uid

MAX_TEXT = 4 << 20  # one process serves the proxy too: a longer text would make uploads wait


def find(store: SecretStore, data: bytes) -> dict[str, object]:
    """The answer to one question."""
    matcher = store.matcher()
    if matcher is None:
        return {"loaded": False}
    text = data.decode("utf-8", "surrogateescape")
    found: dict[str, list[tuple[int, int]]] = {}
    position = offset = 0
    for start, end, value in matcher.known_spans(text):
        offset += len(text[position:start].encode("utf-8", "surrogateescape"))
        after = offset + len(text[start:end].encode("utf-8", "surrogateescape"))
        found.setdefault(value, []).append((offset, after))
        position, offset = end, after
    described = [
        {"fingerprint": fingerprint, "names": names, "at": found[value]}
        for value in found
        for fingerprint, names in [store.describe(value)]
    ]
    return {"loaded": True, "known": matcher.known, "found": described}


async def listen(store: SecretStore, path: Path, operator: int) -> asyncio.Server:
    """Answer the operator's questions."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if peer_uid(writer) != operator:
                return
            while True:
                (size,) = SIZE.unpack(await reader.readexactly(SIZE.size))
                if size > MAX_TEXT:
                    return
                data = await reader.readexactly(size)
                try:
                    answer = find(store, data)
                except Exception as error:  # its text could quote the question
                    answer = {"error": type(error).__name__}
                writer.write(json.dumps(answer).encode() + b"\n")
                await writer.drain()
                await asyncio.sleep(0)  # an upload that waits goes first
        except ConnectionError, asyncio.IncompleteReadError:
            pass
        finally:
            writer.close()

    path.unlink(missing_ok=True)
    server = await asyncio.start_unix_server(handle, path)
    path.chmod(0o666)  # the peer's uid decides, not the mode
    return server
