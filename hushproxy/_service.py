"""The script that mitmdump runs (`hushproxy serve` starts it). Settings come from systemd."""

from __future__ import annotations

import asyncio
import os
import secrets
from pathlib import Path

from hushproxy._addon import SecretFilter, read_hosts
from hushproxy._ca import write_private
from hushproxy._store import SecretStore, listen


def read_excluded(path: Path) -> list[str]:
    """Fingerprints of keyring values that are no secrets: one per line, `#` starts a comment."""
    if not path.exists():
        return []
    lines = (line.split("#")[0].strip() for line in path.read_text().splitlines())
    return [line for line in lines if line]


class Socket:
    """Opens the socket of the loader once mitmproxy runs."""

    def __init__(self, store: SecretStore, path: Path, operator: int, report_only: bool) -> None:
        self._store = store
        self._path = path
        self._operator = operator
        self._extra = {"report_only": report_only}
        self._server: asyncio.Server | None = None

    async def running(self) -> None:
        """mitmproxy's hook."""
        self._server = await listen(self._store, self._path, self._operator, self._extra)


def _addons() -> list[object]:
    """The add-ons, from the directories that systemd made."""
    state = Path(os.environ["STATE_DIRECTORY"])
    config = Path(os.environ["CONFIGURATION_DIRECTORY"])
    key_file = state / "marker.key"
    if not key_file.exists():
        write_private(key_file, secrets.token_bytes(32))
    report_only = (config / "report-only").exists()
    store = SecretStore(key_file.read_bytes(), read_excluded(config / "exclude"))
    log = open(Path(os.environ["LOGS_DIRECTORY"]) / "events.jsonl", "a", encoding="utf-8")  # noqa: SIM115
    operator = int(os.environ["HUSHPROXY_OPERATOR_UID"])
    path = Path(os.environ["RUNTIME_DIRECTORY"]) / "secrets.sock"
    return [
        SecretFilter(store.matcher, log, report_only, read_hosts(config / "hosts")),
        Socket(store, path, operator, report_only),
    ]


if "RUNTIME_DIRECTORY" in os.environ:
    addons = _addons()
