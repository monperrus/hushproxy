"""The matcher service (`hushproxy match`): holds the secrets, in memory, and has no network."""

from __future__ import annotations

import asyncio
import os
import secrets
from pathlib import Path

from hushproxy._ca import write_private
from hushproxy._check import answer
from hushproxy._openbao import SOCKET, follow
from hushproxy._store import SOURCES, SecretStore, listen


def read_lines(path: Path) -> list[str]:
    """The lines of a settings file; `#` starts a comment. Empty when there is no file."""
    if not path.exists():
        return []
    lines = (line.split("#")[0].strip() for line in path.read_text().splitlines())
    return [line for line in lines if line]


def read_sources(path: Path) -> list[str]:
    """Where the secrets come from. Nothing passes before each has handed over all it has."""
    sources = read_lines(path) or ["keyring"]
    unknown = set(sources) - set(SOURCES)
    if unknown:
        raise ValueError(f"{path}: not a source: {', '.join(sorted(unknown))}")
    return sources


async def run() -> None:
    """Serve for ever, with the directories that systemd made."""
    state = Path(os.environ["STATE_DIRECTORY"])
    config = Path(os.environ["CONFIGURATION_DIRECTORY"])
    runtime = Path(os.environ["RUNTIME_DIRECTORY"])
    key_file = state / "marker.key"
    if not key_file.exists():
        write_private(key_file, secrets.token_bytes(32))
    sources = read_sources(config / "sources")
    store = SecretStore(key_file.read_bytes(), read_lines(config / "exclude"), sources)
    extra = {"report_only": (config / "report-only").exists()}
    operator = int(os.environ["HUSHPROXY_OPERATOR_UID"])
    proxy = int(os.environ["HUSHPROXY_PROXY_UID"])
    servers = [
        await listen(store, runtime / "secrets.sock", operator, extra),
        await answer(store.matcher, runtime / "check.sock", proxy),
    ]
    async with asyncio.TaskGroup() as group:
        for server in servers:
            group.create_task(server.serve_forever())
        if "openbao" in sources:
            broker = Path(os.environ.get("HUSHPROXY_BROKER_SOCKET", SOCKET))
            group.create_task(follow(store, broker))
