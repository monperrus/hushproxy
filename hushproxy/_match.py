"""The matcher service (`hushproxy match`): holds the secrets, in memory, and has no network."""

from __future__ import annotations

import asyncio
import os
import secrets
from pathlib import Path

from hushproxy import _find
from hushproxy._ca import write_private
from hushproxy._check import answer
from hushproxy._openbao import SOCKET, follow
from hushproxy._store import SecretStore, listen


def read_lines(path: Path) -> list[str]:
    """The lines of a settings file; `#` starts a comment. Empty when there is no file."""
    if not path.exists():
        return []
    lines = (line.split("#")[0].strip() for line in path.read_text().splitlines())
    return [line for line in lines if line]


async def run() -> None:
    """Serve for ever, with the directories that systemd made."""
    state = Path(os.environ["STATE_DIRECTORY"])
    config = Path(os.environ["CONFIGURATION_DIRECTORY"])
    runtime = Path(os.environ["RUNTIME_DIRECTORY"])
    key_file = state / "marker.key"
    if not key_file.exists():
        write_private(key_file, secrets.token_bytes(32))
    openbao = (config / "openbao").exists()
    store = SecretStore(key_file.read_bytes(), read_lines(config / "exclude"), openbao)
    finds = (config / "find").exists()
    extra = {"report_only": (config / "report-only").exists(), "find": finds}
    operator = int(os.environ["HUSHPROXY_OPERATOR_UID"])
    proxy = int(os.environ["HUSHPROXY_PROXY_UID"])
    servers = [
        await listen(store, runtime / "secrets.sock", operator, extra),
        await answer(store.matcher, runtime / "check.sock", proxy),
    ]
    if finds:
        servers.append(await _find.listen(store, runtime / "find.sock", operator))
    async with asyncio.TaskGroup() as group:
        if openbao:
            broker = Path(os.environ.get("HUSHPROXY_BROKER_SOCKET", SOCKET))
            group.create_task(follow(store, broker))
        for server in servers:
            group.create_task(server.serve_forever())
