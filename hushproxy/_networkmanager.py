"""The Wi-Fi, 802.1X and VPN passwords that NetworkManager keeps outside of the keyring."""

from __future__ import annotations

import re
import subprocess

SETTINGS = "802-11-wireless-security,802-1x,vpn,gsm,pppoe,wireguard,cdma,adsl"
# 802-1x.private-key is the path of a file, not a secret
FIELD = re.compile(
    r"^wireguard\.private-key$"
    r"|\.(password|psk|pin|private-key-password|leap-password|wep-key[0-3]|preshared-key)$"
)


def parse(text: str) -> dict[str, set[str]]:
    """The secrets of `nmcli --show-secrets --terse connection show`, each with its names."""
    secrets: dict[str, set[str]] = {}
    connection = "?"
    for line in text.splitlines():
        key, _, raw = line.partition(":")
        value = re.sub(r"\\(.)", r"\1", raw)
        found: list[tuple[str, str]] = []
        if key == "connection.id":
            connection = value
        elif key == "vpn.secrets":  # `name = value` pairs
            pairs = (pair.partition(" = ") for pair in value.split(", "))
            found = [(f"{key}.{name}", secret) for name, _, secret in pairs]
        elif FIELD.search(key):
            found = [(key, value)]
        for name, secret in found:
            if secret not in ("", "--", "<hidden>"):
                secrets.setdefault(secret, set()).add(f"NetworkManager '{connection}' {name}")
    return secrets


def read() -> dict[str, set[str]]:
    """Every secret this user may read; none without NetworkManager. OSError or
    subprocess.SubprocessError when it does not answer."""
    show = ["nmcli", "--terse", "--fields"]
    try:
        listed = subprocess.run(
            [*show, "UUID", "connection", "show"],
            capture_output=True, text=True, timeout=30, check=True,
        )  # fmt: skip
    except FileNotFoundError:
        return {}
    which = [word for uuid in listed.stdout.split() for word in ("uuid", uuid)]
    if not which:
        return {}
    # it fails as a whole when one connection has gone, and still prints the others
    shown = subprocess.run(
        [*show, f"connection.id,{SETTINGS}", "--show-secrets", "connection", "show", *which],
        capture_output=True, text=True, timeout=60, check=False,
    )  # fmt: skip
    return parse(shown.stdout)
