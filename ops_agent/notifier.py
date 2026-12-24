"""Messages about a Kubernetes case: the terminal, or a Slack or Discord webhook (D30)."""

from __future__ import annotations

import json
import os
import sys
import urllib.request
from urllib.parse import urlsplit

from ops_agent.approval import printable
from ops_agent.config import AppConfig
from ops_agent.security import mask_secrets


def reviewer(cfg: AppConfig) -> str:
    return os.environ.get("AGENT_APPROVER") or cfg.raw["people"]["approvers"][0]["username"]


def notify(cfg: AppConfig, kind: str, case_id: int, text: str) -> None:
    """kind is announce, update or close. A message that cannot be sent never stops a case."""
    message = printable(mask_secrets(f"[{kind}] Case {case_id}: {text}"))
    print(message, file=sys.stderr, flush=True)
    url = os.environ.get("AGENT_WEBHOOK_URL")
    if not url:
        return
    if "discord" in (urlsplit(url).hostname or ""):
        body = {"content": message[:1900], "allowed_mentions": {"parse": []}}
    else:
        body = {"text": message[:3000].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")}
    try:
        request = urllib.request.Request(url, json.dumps(body).encode(), {
            "Content-Type": "application/json", "User-Agent": "ops-agent"})
        urllib.request.urlopen(request, timeout=10).close()
    except (OSError, ValueError) as exc:  # the error text can hold the URL, which is a secret
        print(f"WARNING: the webhook message was not sent ({type(exc).__name__})", file=sys.stderr)
