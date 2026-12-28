# prompt-secret-proxy

A local HTTPS proxy that replaces known secrets in what coding agents upload to model providers.

An agent that runs `grep` or reads a configuration file sends the output to a model provider, with the secrets in
it. This proxy sits on the same machine, knows the secret values, and replaces each one with a marker such as
`[REDACTED:3f9c1b7a2e4d]` before the request leaves.

**Status: the matcher and the mitmproxy add-on work and are tested. There is no loader for the secrets and no
installer yet, so it cannot protect real sessions.**

## What it checks

Every upload to a listed provider (`HOSTS` in `prompt_secret_proxy/_addon.py`): request bodies and WebSocket
messages, on every path. Model requests are not the only way out: Claude Code's Remote Control uploads the
conversation separately. Other hosts are tunnelled and never decrypted.

- The exact secret values, also JSON-escaped, URL-encoded, in hex and in base64.
- Tokens with an unmistakable prefix (`ghp_`, `sk-ant-`, private key blocks...), even unknown ones.

It fails closed: without loaded secrets, or when a body cannot be decompressed, the request is refused.

## The marker

The same value always gets the same marker, so prompt caching keeps working. It is an HMAC with a key that stays on
the machine: a plain hash of a short password could be guessed by whoever receives it. The local log links it to
the SHA-256 fingerprint of the secret, never to its value.

## What it does not catch

- An agent that ignores `HTTPS_PROXY`, or that transforms a secret on purpose (reversed, split, encrypted).
- A secret split over two strings, or inside a compressed file (a PDF, a zip) or an image.
- Secrets under 8 characters.
- A secret inside a signed thinking block: the provider wrote that block, and refuses it when edited. It is logged.

## Development

```
uv venv && uv pip install -e '.[dev]'
.venv/bin/python -m pytest
.venv/bin/ruff check . && .venv/bin/ruff format --check . && .venv/bin/mypy prompt_secret_proxy
```

License: MIT.
