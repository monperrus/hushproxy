# hushproxy

A local HTTPS proxy that replaces known secrets in what coding agents upload to model providers.

An agent that runs `grep` or reads a configuration file sends the output to a model provider, with the secrets in
it. This proxy sits on the same machine, knows the secret values, and replaces each one with a marker such as
`[REDACTED:3f9c1b7a2e4d]` before the request leaves.

**Status: young.** It has run with Claude Code (Remote Control included) and Codex on one Linux machine. Start in
report-only mode.

## How it works

```
keyring ──> loader (your session) ──add only──┐
OpenBao ──> unambient ────────────hashes only─┴─> matcher (secrets, no network)
                                                     ^ │
                                              upload │ v cleaned upload
agent, with HTTPS_PROXY ────────────────────────> proxy (network, no secrets) ──> model provider
```

- **The proxy** is mitmproxy with an add-on, running as system user `hushproxy`. Agents trust its certificate, so
  the key must be out of their reach. That certificate is limited to the listed hosts. It never holds the set of
  secrets: a bug in its TLS or HTTP code exposes the uploads that pass, not all your passwords.
- **The matcher**, another system user, holds the secrets and has no network. The proxy sends it each upload and gets
  it back cleaned. No answer, no upload.
- **The loader** runs in your session, the only place that can read the keyring (Secret Service: GNOME Keyring, oo7,
  KeePassXC). It hands over all values at once, then again at each change of the keyring, within a second.
- **The loader's socket only adds.** No request there returns, removes or excludes a value, so an agent can neither read the
  secrets there nor switch the protection off. Exclusions are in `/etc/hushproxy/exclude`, which only root writes.
- **Names and Wi-Fi.** With each value goes what the keyring calls it. The loader also reads the Wi-Fi and VPN passwords of
  NetworkManager, once an hour.
- **OpenBao** is optional, through [unambient](https://github.com/monperrus/unambient). The matcher never gets those
  secrets, only salted hashes that let it recognise them in a text. See below.
- **Nothing is written to disk**: the matcher holds the values in memory, without swap or core dump. After a restart,
  uploads are refused until the loader has handed over a complete set. A locked keyring is not a complete set.

## Install

Needs systemd and Python 3.14. As root, from a commit you have read:

```
sudo bash -c "$(git show SHA:deploy/install.sh)" hushproxy install --checkout "$PWD" --commit SHA --operator "$USER"
```

Add `--dry-run` to see what it would do. A first install is report-only: it logs to `/var/log/hushproxy/events.jsonl`
and changes nothing. To start replacing, remove `/etc/hushproxy/report-only` and restart `hushproxy.service`.

```
hushproxy status            # loaded, report only: 330 secrets, 16 too short
eval "$(hushproxy env)"     # this shell's agents now go through the proxy
```

`uninstall` instead of `install` removes everything.

## The secrets of OpenBao

Root names the one service that may ask, then switches it on here:

```
printf '\n[recogniser]\nunit = "hushproxy-matcher.service"\n' | sudo tee -a /etc/unambient/unambient.toml
sudo chmod 644 /etc/unambient/unambient.toml   # unambientd is not root, and your umask may be strict
sudo systemctl restart unambientd
sudo touch /etc/hushproxy/openbao && sudo systemctl restart hushproxy
hushproxy status            # openbao: 7 recognised, 2 too weak
```

- New items are recognised within seconds, and so are the old versions that OpenBao keeps.
- For each form of a secret (plain, URL-encoded, base64...), the matcher holds its length, a fast hash of 8 bytes, which
  finds candidates, and scrypt of the whole, which confirms them.
- Whoever breaks into the matcher learns in effect 8 characters of each of these secrets and can test guesses of the
  rest. That is useless against a generated value and fatal to a password someone chose, so values under 20
  characters, or that do not look generated, are left out: they are **too weak, and not protected**.
- The log names such a secret `openbao:` and 12 hex digits: `printf %s SERVICE/NAME | sha256sum`.

## Ask what is in a text

For a program that scans old transcripts for leaks, without giving it your keyring. Root switches it on:

```
sudo touch /etc/hushproxy/find && sudo systemctl restart hushproxy
```

`/run/hushproxy-matcher/find.sock` then answers the operator: send the size of a text (8 bytes, big-endian, 4 MiB at
most) and the text; get a line of JSON, as often as you like on one connection:

```
{"loaded": true, "known": 471, "found": [{"fingerprint": "3f9c1b7a2e4d", "names": ["OpenRouter"], "at": [[120, 193]]}]}
```

`at` holds byte offsets: the asker learns nothing that was not in its text. `fingerprint` is the start of the SHA-256 of
the secret. **It lets the asker test guesses**, which matters for a password someone chose: a sandbox must keep this
socket from agents.

## What it checks

Every upload to a listed provider (`hushproxy hosts`): request bodies and WebSocket
messages, on every path. Model requests are not the only way out: Claude Code's Remote Control uploads the
conversation separately. Other hosts are tunnelled and
never decrypted, so **a provider missing from the list is not checked**: add yours to `/etc/hushproxy/hosts`, one name
per line, and restart `hushproxy.service`.

- The exact secret values, also JSON-escaped, URL-encoded, in hex and in base64.
- Tokens with an unmistakable prefix (`ghp_`, `sk-ant-`, private key blocks...), even unknown ones.

It fails closed: without loaded secrets, or when a body cannot be decompressed, an upload is refused.

## The marker

The same value always gets the same marker, so prompt caching keeps working. It is an HMAC with a key that stays on
the machine: a plain hash of a short password could be guessed by whoever receives it. The local log links it to
the SHA-256 fingerprint of the secret, never to its value.

## What it does not catch

- An agent that ignores `HTTPS_PROXY`, or that transforms a secret on purpose (reversed, split, encrypted).
- A secret split over two strings, or inside a compressed file (a PDF, a zip) or an image.
- Secrets under 8 characters.
- Secrets that are not in the keyring: in a file, or in OpenBao when it is off or they are too weak.
- A secret inside a signed thinking block: the provider wrote that block, and refuses it when edited. It is logged.

## Development

```
uv venv && uv pip install -e '.[dev]'
.venv/bin/python -m pytest
tests/container/run.sh        # the installer, as root in a container (needs docker)
.venv/bin/ruff check . && .venv/bin/ruff format --check . && .venv/bin/mypy hushproxy
```

License: MIT.
