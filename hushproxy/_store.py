"""The secrets the matcher holds, in memory only, and the socket that receives them.

The socket only adds: no request returns, removes or replaces a value. So a program of the
operator's account can neither read the secrets here nor switch the protection off. A rotated secret
stays known until the matcher restarts, which is wanted: old transcripts still hold it.
"""

from __future__ import annotations

import asyncio
import json
import socket
import struct
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from hushproxy._loader import check_values
from hushproxy._matcher import Matcher

MAX_REQUEST = 32 << 20
MAX_SECRETS = 20_000
SOURCES = ("keyring", "openbao")


class SecretStore:
    """Builds a new matcher when a value is added. No matcher until all sources are complete."""

    def __init__(
        self, key: bytes, excluded: Iterable[str] = (), sources: Iterable[str] = ("keyring",)
    ) -> None:
        self._key = key
        self._excluded = frozenset(excluded)
        self._values: set[str] = set()
        self._sent: dict[str, set[str]] = {source: set() for source in sources}
        self._complete: set[str] = set()
        self._matcher = Matcher([], key)

    def add(self, values: list[str], complete: bool, source: str = "keyring") -> None:
        """Learn new values. `complete`: this source has sent all it has (never nothing)."""
        merged = self._values.union(values)
        if len(merged) > MAX_SECRETS:
            raise ValueError(f"more than {MAX_SECRETS} secrets")
        if len(merged) > len(self._values):
            self._matcher = Matcher(merged, self._key, self._excluded)
            self._values = merged
        if source in self._sent:
            self._sent[source].update(values)
            if complete and self._sent[source]:
                self._complete.add(source)

    def matcher(self) -> Matcher | None:
        """The matcher of the moment, or None while nothing can be checked."""
        return self._matcher if self._loaded() else None

    def _loaded(self) -> bool:
        return self._complete == set(self._sent)

    def status(self) -> dict[str, Any]:
        """Counts only."""
        return {
            "loaded": self._loaded(),
            "sources": {
                source: len(values) if source in self._complete else None
                for source, values in self._sent.items()
            },
            "known": self._matcher.known,
            "too_short": self._matcher.skipped_short,
        }


def peer_uid(writer: asyncio.StreamWriter) -> int:
    """The user at the other end of a Unix socket, as the kernel says."""
    peer = writer.get_extra_info("socket")
    size = struct.calcsize("3i")
    _, uid, _ = struct.unpack("3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, size))
    return int(uid)


async def listen(
    store: SecretStore, path: Path, operator: int, extra: dict[str, Any] | None = None
) -> asyncio.Server:
    """Accept the operator's requests, one JSON object per line."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if peer_uid(writer) != operator:
                writer.write(b'{"error": "only the operator may connect"}\n')
                return
            while line := await reader.readline():
                try:
                    request = json.loads(line)
                    added = check_values(request.get("add", []))
                    store.add(added, request.get("complete") is True)
                    answer = store.status() | (extra or {})
                except (ValueError, AttributeError, TypeError) as error:
                    # the message of a JSON error does not quote the text
                    answer = {"error": f"{type(error).__name__}: refused"}
                writer.write(json.dumps(answer).encode() + b"\n")
                await writer.drain()
        except ConnectionError, ValueError:  # gone, or a line over the limit
            pass
        finally:
            writer.close()

    path.unlink(missing_ok=True)
    server = await asyncio.start_unix_server(handle, path, limit=MAX_REQUEST)
    path.chmod(0o666)  # the peer's uid decides, not the mode
    return server
