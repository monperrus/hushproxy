"""Command line: what the proxy decrypts. The service itself is started by mitmdump."""

from __future__ import annotations

import argparse
import json

from prompt_secret_proxy._addon import HOSTS, allow_hosts


def main(argv: list[str] | None = None) -> int:
    """Run the command line."""
    parser = argparse.ArgumentParser(prog="prompt-secret-proxy", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    hosts = commands.add_parser("hosts", help="the decrypted hosts, as mitmproxy's --allow-hosts")
    hosts.add_argument("--json", action="store_true", help="a JSON array of names")
    args = parser.parse_args(argv)
    print(json.dumps(HOSTS) if args.json else allow_hosts())
    return 0
