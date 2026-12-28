"""The script that mitmdump runs (`hushproxy serve` starts it). Settings come from systemd."""

from __future__ import annotations

import os
from pathlib import Path

from hushproxy._addon import SecretFilter, read_hosts
from hushproxy._check import Checker

CHECK_SOCKET = "/run/hushproxy-matcher/check.sock"


def _addons() -> list[object]:
    """The add-on, from the directories that systemd made."""
    config = Path(os.environ["CONFIGURATION_DIRECTORY"])
    log = open(Path(os.environ["LOGS_DIRECTORY"]) / "events.jsonl", "a", encoding="utf-8")  # noqa: SIM115
    checker = Checker(Path(os.environ.get("HUSHPROXY_CHECK_SOCKET", CHECK_SOCKET)))
    report_only = (config / "report-only").exists()
    return [SecretFilter(checker, log, report_only, read_hosts(config / "hosts"))]


if "RUNTIME_DIRECTORY" in os.environ:
    addons = _addons()
