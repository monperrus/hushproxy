"""Recognise the secrets of OpenBao, through unambient (https://github.com/monperrus/unambient).

Its broker knows this service by its systemd unit, which root names in unambient.toml:

    [recogniser]
    unit = "hushproxy-matcher.service"

It answers with what `Recogniser` needs, and never with a secret or the name of an item.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from hushproxy._recogniser import Recogniser
from hushproxy._store import SecretStore

SOCKET = Path("/run/unambient/trust.sock")
METHOD = "org.unambient.Trust.RecogniseForService"
MAX_REPLY = 64 << 20
TIMEOUT = 300.0  # the broker computes a slow hash for each form of each secret


class BrokerError(Exception):
    """The broker refused."""


async def fetch(path: Path, since: str | None) -> dict[str, Any]:
    """The broker's answer. Its `items` is None when nothing changed since that generation."""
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
    answer: dict[str, Any] = message["parameters"]
    return answer


async def follow(store: SecretStore, path: Path = SOCKET, every: float = 5.0) -> None:
    """Keep the store supplied for ever. What it recognises stays while the broker is away."""
    since: str | None = None
    last = ""
    while True:
        try:
            async with asyncio.timeout(TIMEOUT):
                answer = await fetch(path, since)
            if answer["items"] is not None:
                store.recognise(Recogniser(answer))
            since = str(answer["generation"])
            state = "supplied"
        except (
            OSError,
            TimeoutError,
            ValueError,
            KeyError,
            TypeError,
            OverflowError,
            EOFError,
            asyncio.LimitOverrunError,
            BrokerError,
        ) as error:
            state = f"{type(error).__name__}: {error}"
        if state != last:
            print(f"openbao: {state}", file=sys.stderr, flush=True)
        last = state
        await asyncio.sleep(every)
