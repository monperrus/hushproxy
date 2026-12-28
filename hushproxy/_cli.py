"""Command line of hushproxy."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import sys
from pathlib import Path

RUNTIME = Path("/run/hushproxy")
CONFIGURATION = Path("/etc/hushproxy")
SYSTEM_CERTIFICATES = Path("/etc/ssl/certs/ca-certificates.crt")
PORT = 18900


def environment(runtime: Path = RUNTIME, port: int = PORT) -> dict[str, str]:
    """What an agent needs in its environment to go through the proxy."""
    proxy, bundle = f"http://127.0.0.1:{port}", str(runtime / "bundle.pem")
    local = "localhost,127.0.0.1,::1"
    return {
        "HTTPS_PROXY": proxy,
        "https_proxy": proxy,
        "NO_PROXY": local,
        "no_proxy": local,
        "NODE_EXTRA_CA_CERTS": str(runtime / "ca.pem"),
        "CODEX_CA_CERTIFICATE": bundle,
        "SSL_CERT_FILE": bundle,
        "REQUESTS_CA_BUNDLE": bundle,
    }


def serve(port: int) -> None:
    """Prepare the certificates, then become mitmdump."""
    from hushproxy import _service
    from hushproxy._addon import allow_hosts, read_hosts
    from hushproxy._ca import ensure_ca

    runtime, state = (Path(os.environ[name]) for name in ("RUNTIME_DIRECTORY", "STATE_DIRECTORY"))
    provider_hosts = read_hosts(Path(os.environ["CONFIGURATION_DIRECTORY"]) / "hosts")
    certificate = ensure_ca(state, provider_hosts)
    for name, content in (
        ("ca.pem", certificate),
        ("bundle.pem", SYSTEM_CERTIFICATES.read_bytes() + b"\n" + certificate),
    ):
        new = runtime / f"{name}.new"
        new.write_bytes(content)
        new.chmod(0o644)
        new.replace(runtime / name)
    options = {
        "confdir": state,
        "flow_detail": 0,
        "termlog_verbosity": "warn",
        # names of the real certificate would break the name constraints of ours
        "upstream_cert": "false",
    }
    command = [str(Path(sys.executable).with_name("mitmdump")), "-s", _service.__file__]
    command += ["--listen-host", "127.0.0.1", "--listen-port", str(port)]
    command += ["--allow-hosts", allow_hosts(provider_hosts)]
    for option, value in options.items():
        command += ["--set", f"{option}={value}"]
    os.execv(command[0], command)


def main(argv: list[str] | None = None) -> int:
    """Run the command line."""
    parser = argparse.ArgumentParser(prog="hushproxy", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    serving = commands.add_parser("serve", help="run the proxy (the system service does)")
    serving.add_argument("--port", type=int, default=PORT)
    loading = commands.add_parser("load", help="supply it from the keyring (the user service does)")
    status = commands.add_parser("status", help="whether it is up, and how many secrets it knows")
    for command in (loading, status):
        command.add_argument("--socket", default=str(RUNTIME / "secrets.sock"))
    env = commands.add_parser("env", help="the environment of an agent, as shell exports")
    hosts = commands.add_parser("hosts", help="the decrypted hosts")
    for command in (status, env, hosts):
        command.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.command == "serve":
        serve(args.port)
    elif args.command == "load":
        from hushproxy._loader import run

        run(args.socket)
    elif args.command == "status":
        return _status(args.socket, args.json)
    elif args.command == "env":
        variables = environment()
        if args.json:
            print(json.dumps(variables))
        else:
            for name, value in variables.items():
                print(f"export {name}={shlex.quote(value)}")
    else:
        from hushproxy._addon import read_hosts

        names = read_hosts(CONFIGURATION / "hosts")
        print(json.dumps(names) if args.json else "\n".join(names))
    return 0


def _status(path: str, as_json: bool) -> int:
    """0: requests are checked. 1: the proxy is down, or has no secrets yet."""
    from hushproxy._loader import Proxy

    try:
        proxy = Proxy(path)
        answer = proxy.ask({})
        proxy.close()
    except OSError as error:
        answer = {"loaded": False, "error": str(error)}
    if as_json:
        print(json.dumps(answer))
    elif "error" in answer:
        print(f"down: {answer['error']}")
    else:
        mode = "report only" if answer.get("report_only") else "replacing"
        state = "loaded" if answer["loaded"] else "waiting for the loader"
        print(f"{state}, {mode}: {answer['known']} secrets, {answer['too_short']} too short")
    return 0 if answer["loaded"] else 1
