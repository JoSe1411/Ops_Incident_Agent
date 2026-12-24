"""The chain of model providers: retries, switching, circuit breaker, quotas, fitting (§8)."""

from __future__ import annotations

import json
import time
from dataclasses import replace
from typing import Any

from ops_agent.config import AppConfig
from ops_agent.db import get_connection
from ops_agent.providers import (
    ModelReply, Provider, ProviderError, ProviderUnavailable, configured_providers,
)

KEEP_LATEST = 3
CHARS_PER_TOKEN = 3  # cautious: logs and JSON are denser than prose
REPLY_TOKENS = 8000


def why_skip(cfg: AppConfig, name: str) -> str | None:
    """Why this provider may not be asked now: recent failures or a used-up daily quota."""
    quota = next((p["daily_request_quota"] for p in cfg.raw["providers"] if p["name"] == name), None)
    with get_connection(cfg) as conn:
        usage = conn.execute(
            """
            SELECT COALESCE(SUM(requests) FILTER (WHERE day = CURRENT_DATE), 0) AS requests,
                   COALESCE(BOOL_OR(skip_until > NOW()), FALSE) AS resting
            FROM agent.provider_usage WHERE provider = %s AND day >= CURRENT_DATE - 1
            """, (name,)).fetchone()
    if usage["resting"]:
        return "resting after repeated failures"
    if quota is not None and usage["requests"] >= quota:
        return "daily request quota used"
    return None


def record_use(cfg: AppConfig, name: str, ok: bool, tokens: int = 0) -> None:
    """Count a request. Enough failures in a row and the provider rests for a while."""
    f = cfg.raw["fallback"]
    with get_connection(cfg) as conn:
        conn.execute(
            """
            INSERT INTO agent.provider_usage AS u (provider, day, requests, tokens, consecutive_failures,
                                                   skip_until)
            VALUES (%(name)s, CURRENT_DATE, 1, %(tokens)s, %(bad)s,
                    CASE WHEN %(bad)s >= %(limit)s THEN NOW() + make_interval(secs => %(rest)s) END)
            ON CONFLICT (provider, day) DO UPDATE SET
                requests = u.requests + 1, tokens = u.tokens + %(tokens)s,
                consecutive_failures = CASE WHEN %(bad)s = 0 THEN 0 ELSE u.consecutive_failures + 1 END,
                skip_until = CASE WHEN %(bad)s = 0 THEN NULL
                                  WHEN u.consecutive_failures + 1 >= %(limit)s
                                  THEN NOW() + make_interval(secs => %(rest)s)
                                  ELSE u.skip_until END
            """,
            {"name": name, "tokens": tokens, "bad": 0 if ok else 1, "limit": f["breaker_failures"],
             "rest": f["breaker_skip_s"]})


def summarise(name: str, content: dict[str, Any]) -> dict[str, Any]:
    """One line in place of a long tool output. The notebook keeps the full output."""
    text = f"{name}: " + ("ok" if content.get("ok") else "failed")
    for key, items in (content.get("data") or {}).items():
        if isinstance(items, list):
            text = f"{name}: {len(items)} {key}"
            first = items[0] if items and isinstance(items[0], dict) else {}
            if at := next((v for k, v in first.items() if k in ("ts", "first_ts", "first_seen")), None):
                text += f", first at {at}"
            break
    return {"ok": content.get("ok"), "summary": text + ". Shortened to save space; ask again if needed."}


def fit(system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]],
        context_limit: int) -> list[dict[str, Any]] | None:
    """Shorten the oldest tool outputs until the request fits. None if it can't.

    The case facts (first message) and the latest three messages are never touched.
    """
    room = (context_limit - REPLY_TOKENS) * CHARS_PER_TOKEN - len(system) - len(json.dumps(tools))
    size = sum(len(json.dumps(m)) for m in messages)
    fitted = list(messages)
    for i, m in enumerate(messages[1:-KEEP_LATEST], start=1):
        if size <= room:
            break
        if m["role"] == "tool":
            short = {**m, "content": summarise(m["name"], m["content"])}
            saved = len(json.dumps(m)) - len(json.dumps(short))
            if saved > 0:
                fitted[i] = short
                size -= saved
    return fitted if size <= room else None


class ProviderChain:
    """Looks like one provider. Asks each configured one in order until one answers."""

    def __init__(self, cfg: AppConfig, providers: list[Provider]) -> None:
        self.cfg, self.providers = cfg, providers
        self.name = providers[0].name  # whoever answered last
        self.critical = False  # set per case: a critical case must not wait long

    def call(
        self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> ModelReply:
        f = self.cfg.raw["fallback"]
        waits = [min(f["waits_s"][0], f["critical_max_wait_s"])] if self.critical else (
            f["waits_s"][: f["retries"]])
        longest = f["critical_max_wait_s"] if self.critical else max(f["waits_s"])
        limits = {p["name"]: p["context_limit"] for p in self.cfg.raw["providers"]}
        failed: list[dict[str, Any]] = []
        for provider in self.providers:
            if why := why_skip(self.cfg, provider.name):
                failed.append({"provider": provider.name, "error": why})
                continue
            fitted = fit(system, messages, tools, limits[provider.name])
            if fitted is None:
                failed.append({"provider": provider.name, "error": "the case does not fit its context"})
                continue
            for wait in [*waits, None]:
                try:
                    reply = provider.call(system, fitted, tools)
                except ProviderUnavailable as exc:
                    record_use(self.cfg, provider.name, ok=False)
                    failed.append({"provider": provider.name, "error": str(exc)[:300]})
                    asked = exc.retry_after
                    if wait is None or (asked or 0) > longest or why_skip(self.cfg, provider.name):
                        break  # next provider
                    time.sleep(wait if asked is None else asked)
                except ProviderError:
                    record_use(self.cfg, provider.name, ok=False)
                    raise  # a bad key or request: a person has to look at it
                else:
                    record_use(self.cfg, provider.name, ok=True, tokens=reply.tokens_in + reply.tokens_out)
                    self.name = provider.name
                    return replace(reply, provider=provider.name, attempts=failed)
        raise ProviderUnavailable(
            "no model provider is available: " + "; ".join(f"{a['provider']}: {a['error']}" for a in failed))


def get_provider(cfg: AppConfig) -> ProviderChain:
    providers = configured_providers(cfg)
    if not providers:
        raise ProviderError("no model key in .env: set ANTHROPIC_API_KEY, GEMINI_API_KEY, GROQ_API_KEY or OPENROUTER_API_KEY")
    return ProviderChain(cfg, providers)


def resume_waiting(cfg: AppConfig) -> list[int]:
    """Put waiting_for_model cases back in the queue once a provider may be asked again."""
    if all(why_skip(cfg, p.name) for p in configured_providers(cfg)):  # also when there is none
        return []
    with get_connection(cfg) as conn:
        return [r["id"] for r in conn.execute(
            "UPDATE agent.cases SET status = 'queued', updated_at = NOW() WHERE status = "
            "'waiting_for_model' AND updated_at < NOW() - make_interval(secs => %s) RETURNING id",
            (cfg.raw["fallback"]["breaker_skip_s"],)).fetchall()]
