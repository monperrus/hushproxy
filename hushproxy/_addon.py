"""The mitmproxy add-on: rewrites uploads to the providers, and refuses what it cannot check.

Hosts outside HOSTS are tunnelled by `--allow-hosts`, never decrypted.
"""

from __future__ import annotations

import json
import re
import time
from collections import Counter
from collections.abc import Callable
from typing import Any, TextIO

from mitmproxy import http

from hushproxy._matcher import Findings, Matcher

# the model providers, and where their harnesses send telemetry
HOSTS = (
    "api.anthropic.com",
    "mcp-proxy.anthropic.com",
    "http-intake.logs.us5.datadoghq.com",
    "chatgpt.com",
    "ab.chatgpt.com",
    "api.openai.com",
    "api.z.ai",
    "api.deepseek.com",
    "api.mistral.ai",
    "api.kimi.com",
    "api.moonshot.ai",
    "openrouter.ai",
    "api.githubcopilot.com",
    "api.individual.githubcopilot.com",
    "opencode.ai",
)
SESSION_HEADERS = ("x-claude-code-session-id", "session_id", "session-id")


def allow_hosts() -> str:
    """The regular expression for mitmproxy's --allow-hosts."""
    return "^(" + "|".join(re.escape(host) for host in HOSTS) + "):443$"


class SecretFilter:
    """Applies the matcher of the moment to every upload.

    `matcher` returns None while no secrets are loaded: then nothing is let through.
    In report-only mode every upload leaves unchanged, and what would have happened is logged.
    """

    def __init__(
        self, matcher: Callable[[], Matcher | None], log: TextIO, report_only: bool = False
    ) -> None:
        self._matcher = matcher
        self._out = log
        self._report_only = report_only

    def _record(self, flow: http.HTTPFlow, event: str, **fields: Any) -> None:
        """One line per event: never a value, a body or a query string."""
        session = next(
            (
                flow.request.headers[name]
                for name in SESSION_HEADERS
                if name in flow.request.headers
            ),
            None,
        )
        entry = {
            "time": round(time.time(), 3),
            "event": event,
            "host": flow.request.pretty_host,
            "path": flow.request.path.split("?")[0],
            "session": session,
            **fields,
        }
        self._out.write(json.dumps(entry) + "\n")
        self._out.flush()

    def _record_findings(self, flow: http.HTTPFlow, findings: Findings) -> None:
        event = "would_replace" if self._report_only else "replaced"
        for name, counts in ((event, findings.replaced), ("in_signed_block", findings.signed)):
            if counts:
                self._record(flow, name, fingerprints=_plain(counts))

    def _refuse(self, flow: http.HTTPFlow, status: int, reason: str) -> None:
        if self._report_only:
            self._record(flow, "would_refuse", reason=reason)
            return
        self._record(flow, "refused", reason=reason)
        error = {"type": "invalid_request_error", "message": f"hushproxy: {reason}"}
        flow.response = http.Response.make(
            status,
            json.dumps({"type": "error", "error": error}),
            {"content-type": "application/json"},
        )

    def _drop(self, flow: http.HTTPFlow, reason: str) -> None:
        self._record(flow, "would_refuse" if self._report_only else "refused", reason=reason)
        if flow.websocket is not None and not self._report_only:
            flow.websocket.messages[-1].drop()  # type: ignore[no-untyped-call]

    def request(self, flow: http.HTTPFlow) -> None:
        """Check a complete request before it leaves."""
        if flow.request.pretty_host not in HOSTS:
            return
        matcher = self._matcher()
        if matcher is None:
            self._refuse(flow, 503, "no secrets are loaded, so nothing can be checked")
            return
        if not flow.request.raw_content:
            return
        try:
            body = flow.request.content
        except ValueError:
            body = None
        if body is None:
            self._refuse(flow, 400, "the body cannot be decoded, so it cannot be checked")
            return
        try:
            cleaned, findings = matcher.body(body)
        except Exception as error:  # mitmproxy would log it and let the request leave unchecked
            self._refuse(flow, 500, f"the check failed ({type(error).__name__})")
            return
        self._record_findings(flow, findings)
        if findings.replaced and not self._report_only:
            flow.request.content = cleaned

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        """Pass answers on as they arrive: only uploads are checked."""
        if flow.response is not None:
            flow.response.stream = True

    def websocket_message(self, flow: http.HTTPFlow) -> None:
        """Check each message to the provider."""
        if flow.websocket is None or flow.request.pretty_host not in HOSTS:
            return
        message = flow.websocket.messages[-1]
        if not message.from_client:
            return
        matcher = self._matcher()
        if matcher is None:
            self._drop(flow, "no secrets are loaded")
            return
        try:
            cleaned, findings = matcher.body(message.content)
        except Exception as error:
            self._drop(flow, f"the check failed ({type(error).__name__})")
            return
        self._record_findings(flow, findings)
        if findings.replaced and not self._report_only:
            message.content = cleaned


def _plain(counts: Counter[str]) -> dict[str, int]:
    return dict(sorted(counts.items()))
