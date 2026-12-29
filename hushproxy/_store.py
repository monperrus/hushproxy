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

from hushproxy._loader import check_names, check_values
from hushproxy._matcher import Matcher, fingerprint
from hushproxy._recogniser import Recogniser

MAX_REQUEST = 32 << 20
MAX_SECRETS = 20_000


class SecretStore:
    """Builds a new matcher when a value is added. No matcher until a loader sent a complete set,
    and, with `openbao`, the broker told how to recognise its items."""

    def __init__(self, key: bytes, excluded: Iterable[str] = (), openbao: bool = False) -> None:
        self._key = key
        self._excluded = frozenset(excluded)
        self._values: set[str] = set()
        self._names: dict[str, set[str]] = {}
        self._complete = False
        self._openbao = openbao
        self._recogniser: Recogniser | None = None
        self._matcher = Matcher([], key)

    def add(
        self, values: list[str], complete: bool, names: dict[str, list[str]] | None = None
    ) -> None:
        """Learn new values. `complete`: the whole keyring has now been sent. `names`: what the
        keyring calls a value."""
        merged = self._values.union(values)
        if len(merged) > MAX_SECRETS:
            raise ValueError(f"more than {MAX_SECRETS} secrets")
        if len(merged) > len(self._values):
            self._matcher = Matcher(merged, self._key, self._excluded)
            self._matcher.recogniser = self._recogniser
            self._values = merged
        for value, called in (names or {}).items():
            if value in self._values:
                self._names.setdefault(value.strip(), set()).update(called)
        if complete and self._matcher.known:
            self._complete = True

    def describe(self, found: str) -> tuple[str, list[str]]:
        """The fingerprint and the names of what the matcher found: a value, or the label of an
        item it recognised. The matcher strips a value, its fingerprint is that of the original."""
        if found.startswith("openbao:") and found not in self._values:
            return found, [found]
        original = found
        if found not in self._values:
            original = next((v for v in self._values if v.strip() == found), found)
        return fingerprint(original), sorted(self._names.get(found, ()))

    def recognise(self, recogniser: Recogniser) -> None:
        """Replace what is known of the broker's items."""
        self._recogniser = self._matcher.recogniser = recogniser

    def _loaded(self) -> bool:
        return self._complete and not (self._openbao and self._recogniser is None)

    def matcher(self) -> Matcher | None:
        """The matcher of the moment, or None while nothing can be checked."""
        return self._matcher if self._loaded() else None

    def status(self) -> dict[str, Any]:
        """Counts only."""
        recogniser = self._recogniser
        openbao = recogniser and {"recognised": recogniser.items, "too_weak": recogniser.too_weak}
        return {
            "loaded": self._loaded(),
            "keyring": self._complete,
            **({"openbao": openbao} if self._openbao else {}),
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
                    names = check_names(request.get("names", {}))
                    store.add(added, request.get("complete") is True, names)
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
