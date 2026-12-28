"""The secrets of OpenBao, from unambient's broker (https://github.com/monperrus/unambient).

The broker recognises this service by its systemd unit, so there is no token here. The operator
approves it once, for all items: `unambient grant-all hushproxy-matcher.service`.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from hushproxy._store import SecretStore

SOCKET = Path("/run/unambient/trust.sock")
METHOD = "org.unambient.Trust.GetAllForService"
MAX_REPLY = 64 << 20


class BrokerError(Exception):
    """The broker refused, or answered something else."""


async def fetch(path: Path, since: str | None) -> tuple[str, list[str] | None]:
    """The generation and every value, or None for the values when nothing changed since."""
    reader, writer = await asyncio.open_unix_connection(path, limit=MAX_REPLY)
    try:
        request = {"method": METHOD, "parameters": {"since": since}}
        writer.write(json.dumps(request).encode() + b"\0")
        raw = await reader.readuntil(b"\0")
    finally:
        writer.close()
    message: dict[str, Any] = json.loads(raw[:-1])
    if "error" in message:
        detail = message.get("parameters", {}).get("message", "")
        raise BrokerError(f"{message['error'].rsplit('.', 1)[-1]}: {detail}")
    answer = message["parameters"]
    if answer["items"] is None:
        return answer["generation"], None
    return answer["generation"], [value for item in answer["items"] for value in item["values"]]


async def follow(store: SecretStore, path: Path = SOCKET, every: float = 5.0) -> None:
    """Keep the store supplied for ever. What it knows stays known while the broker is away."""
    since: str | None = None
    last = ""
    while True:
        try:
            async with asyncio.timeout(30):
                since, values = await fetch(path, since)
            if values is not None:
                store.add(values, complete=True, source="openbao")
            problem = ""
        except (
            OSError,
            TimeoutError,
            ValueError,
            KeyError,
            TypeError,
            EOFError,
            asyncio.LimitOverrunError,
            BrokerError,
        ) as error:
            quotable = isinstance(error, (OSError, BrokerError))  # others may quote the answer
            problem = f"{type(error).__name__}: {error}" if quotable else type(error).__name__
        if problem != last:
            print(f"openbao: {problem or 'supplied'}", file=sys.stderr, flush=True)
        last = problem
        await asyncio.sleep(every)
