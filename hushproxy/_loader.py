"""Hand the secrets of the desktop keyring to the matcher, at once and at every change.

Runs in the operator's session, the only place that can read the keyring. It keeps no copy on disk.
The matcher forgets everything when it stops: the loader notices a restart and starts again.
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
from collections.abc import Callable, Iterable
from typing import Any, Protocol

from jeepney import DBusAddress, MatchRule, MessageType, Properties, message_bus, new_method_call
from jeepney.io.blocking import DBusConnection, open_dbus_connection

from hushproxy import _networkmanager

NAME = "org.freedesktop.secrets"
SERVICE = DBusAddress("/org/freedesktop/secrets", NAME, "org.freedesktop.Secret.Service")
COLLECTION = "org.freedesktop.Secret.Collection"
ITEM = "org.freedesktop.Secret.Item"
# An item with this attribute is a placeholder, not a credential.
NOT_SECRET = [{"not-secret": value} for value in ("true", "1", "yes")]
HEARTBEAT = 5.0
FULL_READ = 300.0
NETWORKMANAGER_READ = 3600.0

Secrets = dict[str, set[str]]  # each value, with what the keyring calls it


class KeyringError(Exception):
    """The keyring cannot be read now."""


class Keyring(Protocol):
    """Where the secrets come from."""

    def read(self) -> Secrets: ...

    def wait(self, seconds: float) -> bool: ...


class SecretService:
    """The Secret Service (gnome-keyring, oo7, KeePassXC) on the session bus."""

    def __init__(self) -> None:
        self._bus: DBusConnection = open_dbus_connection("SESSION")
        rule = MatchRule(type="signal", interface=COLLECTION)
        self._bus.send_and_get_reply(message_bus.AddMatch(rule))
        self._changes = self._bus.filter(rule, bufsize=1000)
        self._queue = self._changes.__enter__()
        self._labels: dict[str, str] = {}
        self._network: Secrets = {}
        self._network_due = 0.0
        self._session = self._call("OpenSession", "sv", ("plain", ("s", "")))[1]

    def _reply(self, message: Any) -> Any:
        reply = self._bus.send_and_get_reply(message, timeout=30)
        if reply.header.message_type == MessageType.error:
            raise KeyringError(str(reply.header.fields))
        return reply.body

    def _call(self, method: str, signature: str, body: tuple[Any, ...]) -> Any:
        return self._reply(new_method_call(SERVICE, method, signature, body))

    def _property(self, path: str, interface: str, name: str) -> Any:
        return self._reply(Properties(DBusAddress(path, NAME, interface)).get(name))[0][1]

    def _label(self, path: str) -> str:
        """The item's name, asked once: a new name of an old item is of no use."""
        if path not in self._labels:
            try:
                self._labels[path] = str(self._property(path, ITEM, "Label"))
            except KeyringError:  # deleted since
                return ""
        return self._labels[path]

    def _networkmanager(self) -> Secrets:
        """Those of the last hour. Without an answer, those known before: uploads do not wait."""
        if time.monotonic() >= self._network_due:
            try:
                self._network = _networkmanager.read()
            except (OSError, subprocess.SubprocessError) as error:
                _log(f"NetworkManager: {type(error).__name__}")
            self._network_due = time.monotonic() + NETWORKMANAGER_READ
        return self._network

    def read(self) -> Secrets:
        """Every text secret of the unlocked collections, in one call whatever their number, and
        those of NetworkManager."""
        self._queue.clear()  # what changed until now is read below
        default = self._call("ReadAlias", "s", ("default",))[0]
        if default == "/" or self._property(default, COLLECTION, "Locked"):
            raise KeyringError("the default collection is locked")
        items: set[str] = set()
        for path in self._property(SERVICE.object_path, SERVICE.interface, "Collections"):
            if not self._property(path, COLLECTION, "Locked"):
                items.update(self._property(path, COLLECTION, "Items"))
        for attributes in NOT_SECRET:
            items.difference_update(self._call("SearchItems", "a{ss}", (attributes,))[0])
        found = self._call("GetSecrets", "aoo", (sorted(items), self._session))[0]
        values: Secrets = {value: set(names) for value, names in self._networkmanager().items()}
        for path, (_, _, raw, _) in found.items():
            try:
                value = bytes(raw).decode()
            except UnicodeDecodeError:
                continue
            values.setdefault(value, set()).update({self._label(path)} - {""})
        return values

    def wait(self, seconds: float) -> bool:
        """Wait for a change of the keyring. False when none came."""
        try:
            self._bus.recv_until_filtered(self._queue, timeout=seconds)
        except TimeoutError:
            return False
        return True


class Link:
    """The operator's end of the matcher's socket. It answers with counts, never with a value."""

    def __init__(self, path: str) -> None:
        self._socket = socket.socket(socket.AF_UNIX)
        self._socket.settimeout(30)
        self._socket.connect(path)
        self._file = self._socket.makefile("rwb")

    def ask(self, request: dict[str, Any]) -> dict[str, Any]:
        """Send one request and return the answer."""
        self._file.write(json.dumps(request).encode() + b"\n")
        self._file.flush()
        line = self._file.readline()
        if not line:
            raise ConnectionError("the matcher closed the connection")
        answer: dict[str, Any] = json.loads(line)
        if "error" in answer:
            raise ConnectionError(answer["error"])
        return answer

    def close(self) -> None:
        self._file.close()
        self._socket.close()


def _log(text: str) -> None:
    print(text, file=sys.stderr, flush=True)


def serve_once(keyring: Keyring, matcher: Link, log: Callable[[str], None] = _log) -> None:
    """Keep one connection supplied. Returns only by an exception."""
    sent: Secrets = {}
    known = -1
    while True:
        values = keyring.read()
        new = {value: sorted(names) for value, names in values.items() if sent.get(value) != names}
        answer = matcher.ask({"add": sorted(new), "names": new, "complete": True})
        sent |= values
        if answer["known"] != known:
            known = answer["known"]
            log(f"the matcher knows {known} secrets")
        read_at = time.monotonic()
        while not keyring.wait(HEARTBEAT):
            matcher.ask({"add": []})  # notices a restarted matcher
            if time.monotonic() - read_at > FULL_READ:
                break


def run(path: str, connect: Callable[[], Keyring] = SecretService) -> None:
    """Supply the matcher for ever, through its restarts and those of the keyring."""
    last = ""
    while True:
        try:
            matcher = Link(path)
            try:
                serve_once(connect(), matcher)
            finally:
                matcher.close()
        except (OSError, KeyringError, ValueError) as error:
            text = f"{type(error).__name__}: {error}"
            if text != last:  # one line per problem, not one per attempt
                _log(text)
            last = text
            time.sleep(1)


def check_values(values: Iterable[Any]) -> list[str]:
    """The values of a request, refused as a whole when one is not a text."""
    checked = list(values)
    if not all(isinstance(value, str) for value in checked):
        raise ValueError("a value is not a text")
    return checked


def check_names(names: Any) -> dict[str, list[str]]:
    """The names of a request, refused as a whole when one is not a text."""
    if not isinstance(names, dict):
        raise TypeError("the names are not an object")
    return {value: check_values(called) for value, called in names.items()}
