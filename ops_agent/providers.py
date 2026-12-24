"""Model providers. Each adapter translates our neutral format to one API and back (§8.1).

Neutral messages:
  {"role": "user", "text": str}
  {"role": "assistant", "text": str, "tool_calls": [{"id", "name", "arguments", "meta"}]}
  {"role": "tool", "call_id": str, "name": str, "content": dict}

"meta" belongs to the provider that made the call and is returned to it unchanged.
"""

from __future__ import annotations

import http.client
import json
import math
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Protocol

from ops_agent.config import AppConfig

TIMEOUT_S = 45


class ProviderError(Exception):
    """The provider refused the request (bad key, bad request). Retrying won't help."""


class ProviderUnavailable(ProviderError):
    """Rate limit, overload, timeout or no connection. May work later, or at another provider."""

    def __init__(self, message: str, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after  # seconds, if the provider said so; infinity: never


@dataclass(frozen=True)
class ModelReply:
    model: str
    text: str = ""
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    tokens_in: int = 0
    tokens_out: int = 0
    provider: str = ""
    attempts: list[dict[str, Any]] = field(default_factory=list)  # failed ones before this reply


class Provider(Protocol):
    name: str

    def call(
        self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> ModelReply: ...


def _retry_after(headers: Any, detail: str) -> float | None:
    """Seconds to wait, from the Retry-After header or Gemini's retryDelay."""
    try:
        return max(0.0, float(headers.get("Retry-After")))
    except (TypeError, ValueError, AttributeError):  # none, or a date
        found = re.search(r'"retryDelay":\s*"([\d.]+)s"', detail)
        return float(found.group(1)) if found else None


def post_json(name: str, url: str, headers: dict[str, str], body: dict[str, Any], key: str) -> Any:
    """One request. Errors are sorted into 'may work later' and 'will not work'; never show the key."""
    request = urllib.request.Request(
        url, data=json.dumps(body).encode(),
        # Some providers' firewalls refuse urllib's default User-Agent.
        headers={"Content-Type": "application/json", "User-Agent": "ops-agent/0.1", **headers},
    )
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_S) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as exc:
        detail = exc.read(2000).decode("utf-8", "replace").replace(key, "[MASKED]")
        message = f"{name} HTTP {exc.code}: {detail[:500]}"
        # 413: too big for this provider's plan. 404: it dropped the model. Credit balance: a paid account
        # is empty (Anthropic, as a 400). Another provider may still work.
        if exc.code in (404, 413) or "credit balance is too low" in detail:
            raise ProviderUnavailable(message, retry_after=math.inf) from None
        # tool_use_failed: the model wrote a broken tool call, which Groq reports as a 400.
        if exc.code in (408, 429) or exc.code >= 500 or "tool_use_failed" in detail:
            raise ProviderUnavailable(message, _retry_after(exc.headers, detail)) from None
        raise ProviderError(message) from None
    except (OSError, http.client.HTTPException) as exc:  # includes URLError and timeouts
        raise ProviderUnavailable(f"{name}: {type(exc).__name__}: {exc}") from None
    except ValueError as exc:
        raise ProviderUnavailable(f"{name}: unreadable reply ({type(exc).__name__})") from None


class GeminiProvider:
    name = "gemini"

    def __init__(self, model: str, api_key: str) -> None:
        self.model = model
        self._api_key = api_key

    def call(
        self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> ModelReply:
        body = post_json(
            self.name,
            f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent",
            {"x-goog-api-key": self._api_key}, self.build_body(system, messages, tools), self._api_key,
        )
        try:
            return self.parse_reply(body)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise ProviderUnavailable(f"gemini: unreadable reply ({type(exc).__name__})") from None

    @staticmethod
    def build_body(
        system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> dict[str, Any]:
        contents: list[dict[str, Any]] = []
        for m in messages:
            if m["role"] == "assistant":
                parts: list[dict[str, Any]] = [{"text": m["text"]}] if m["text"] else []
                for call in m["tool_calls"]:
                    meta = (call.get("meta") or {}).get("gemini", {})
                    args = call["arguments"] if isinstance(call["arguments"], dict) else {}
                    function_call = {"name": call["name"], "args": args}
                    if "id" in meta:
                        function_call["id"] = meta["id"]
                    part: dict[str, Any] = {"functionCall": function_call}
                    if "thought_signature" in meta:
                        part["thoughtSignature"] = meta["thought_signature"]
                    elif "gemini" not in (call.get("meta") or {}):
                        # Another provider made this call, so there is no signature to return.
                        # This is Google's documented value for that case.
                        part["thoughtSignature"] = "skip_thought_signature_validator"
                    parts.append(part)
                role = "model"
                parts = parts or [{"text": "(empty reply)"}]
            elif m["role"] == "tool":
                response = {"name": m["name"], "response": m["content"]}
                meta = (m.get("meta") or {}).get("gemini", {})
                if "id" in meta:
                    response["id"] = meta["id"]
                role, parts = "user", [{"functionResponse": response}]
            else:
                role, parts = "user", [{"text": m["text"]}]
            # All results of one reply must travel in one turn.
            if contents and contents[-1]["role"] == role:
                contents[-1]["parts"] += parts
            else:
                contents.append({"role": role, "parts": parts})
        body = {"systemInstruction": {"parts": [{"text": system}]}, "contents": contents}
        if tools:
            body |= {
                "tools": [{"functionDeclarations": [
                    {"name": t["name"], "description": t["description"],
                     "parametersJsonSchema": t["parameters"]} for t in tools
                ]}],
                # Every turn is a tool call; the final report is one too.
                "toolConfig": {"functionCallingConfig": {"mode": "ANY"}},
            }
        return body

    def parse_reply(self, body: dict[str, Any]) -> ModelReply:
        candidate = (body.get("candidates") or [{}])[0]
        texts: list[str] = []
        calls: list[dict[str, Any]] = []
        for part in (candidate.get("content") or {}).get("parts") or []:
            if "functionCall" in part:
                function_call = part["functionCall"]
                meta = {}
                if "id" in function_call:
                    meta["id"] = function_call["id"]
                if "thoughtSignature" in part:
                    meta["thought_signature"] = part["thoughtSignature"]
                calls.append({
                    "name": function_call["name"],
                    "arguments": function_call.get("args") or {},
                    "meta": {"gemini": meta},
                })
            elif part.get("text") and not part.get("thought"):
                texts.append(part["text"])
        usage = body.get("usageMetadata") or {}
        return ModelReply(
            model=body.get("modelVersion") or self.model,
            text="".join(texts),
            tool_calls=calls,
            tokens_in=usage.get("promptTokenCount") or 0,
            tokens_out=(usage.get("candidatesTokenCount") or 0)
            + (usage.get("thoughtsTokenCount") or 0),
        )


class OpenAIStyleProvider:
    """Groq and OpenRouter: both accept the OpenAI chat format."""

    def __init__(self, name: str, url: str, model: str, api_key: str) -> None:
        self.name, self.url, self.model, self._api_key = name, url, model, api_key

    def call(
        self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> ModelReply:
        body = post_json(self.name, self.url, {"Authorization": f"Bearer {self._api_key}"},
                         self.build_body(system, messages, tools), self._api_key)
        try:
            return self.parse_reply(body)
        except (ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
            raise ProviderUnavailable(f"{self.name}: unreadable reply ({type(exc).__name__})") from None

    def build_body(
        self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> dict[str, Any]:
        chat: list[dict[str, Any]] = [{"role": "system", "content": system}]
        for m in messages:
            if m["role"] == "assistant":
                turn: dict[str, Any] = {"role": "assistant", "content": m["text"] or "(no text)"}
                if m["tool_calls"]:
                    turn["tool_calls"] = [{
                        "id": c["id"], "type": "function",
                        "function": {"name": c["name"], "arguments": json.dumps(
                            c["arguments"] if isinstance(c["arguments"], dict) else {})},
                    } for c in m["tool_calls"]]
                chat.append(turn)
            elif m["role"] == "tool":
                chat.append({"role": "tool", "tool_call_id": m["call_id"],
                             "content": json.dumps(m["content"])})
            else:
                chat.append({"role": "user", "content": m["text"]})
        body: dict[str, Any] = {"model": self.model, "messages": chat}
        if tools:
            body |= {"tool_choice": "required", "tools": [
                {"type": "function", "function": {
                    "name": t["name"], "description": t["description"], "parameters": t["parameters"]}}
                for t in tools]}
        return body

    def parse_reply(self, body: dict[str, Any]) -> ModelReply:
        message = body["choices"][0]["message"]
        calls = []
        for call in message.get("tool_calls") or []:
            arguments = call["function"].get("arguments") or "{}"
            try:
                arguments = json.loads(arguments)
            except ValueError:
                pass  # kept as text: the argument check refuses it and the model is told
            calls.append({"name": call["function"]["name"], "arguments": arguments,
                          "meta": {self.name: {}}})
        usage = body.get("usage") or {}
        return ModelReply(
            model=body.get("model") or self.model, text=message.get("content") or "", tool_calls=calls,
            tokens_in=usage.get("prompt_tokens") or 0, tokens_out=usage.get("completion_tokens") or 0,
        )


class AnthropicProvider:
    """Claude, through the Messages API."""

    name = "anthropic"

    def __init__(self, model: str, api_key: str) -> None:
        self.model, self._api_key = model, api_key

    def call(
        self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> ModelReply:
        body = post_json(self.name, "https://api.anthropic.com/v1/messages",
                         {"x-api-key": self._api_key, "anthropic-version": "2026-10-21"},
                         self.build_body(system, messages, tools), self._api_key)
        try:
            return self.parse_reply(body)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise ProviderUnavailable(f"anthropic: unreadable reply ({type(exc).__name__})") from None

    def build_body(
        self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> dict[str, Any]:
        chat: list[dict[str, Any]] = []
        for m in messages:
            if m["role"] == "assistant":
                blocks: list[dict[str, Any]] = [{"type": "text", "text": m["text"]}] if m["text"].strip() else []
                blocks += [{
                    "type": "tool_use", "id": c["id"], "name": c["name"],
                    "input": c["arguments"] if isinstance(c["arguments"], dict) else {},
                } for c in m["tool_calls"]]
                chat.append({"role": "assistant", "content": blocks or [{"type": "text", "text": "(no text)"}]})
                continue
            if m["role"] == "tool":
                block = {"type": "tool_result", "tool_use_id": m["call_id"], "content": json.dumps(m["content"])}
            else:
                block = {"type": "text", "text": m["text"]}
            # All answers to one turn's tool calls must be in a single user message.
            if chat and chat[-1]["role"] == "user":
                chat[-1]["content"].append(block)
            else:
                chat.append({"role": "user", "content": [block]})
        body: dict[str, Any] = {
            "model": self.model, "max_tokens": 8000, "system": system, "messages": chat}
        if tools:
            # A forced call has no thinking blocks, so there are none to store and send back.
            body |= {"tool_choice": {"type": "any"}, "tools": [
                {"name": t["name"], "description": t["description"], "input_schema": t["parameters"]}
                for t in tools]}
        return body

    def parse_reply(self, body: dict[str, Any]) -> ModelReply:
        if body.get("stop_reason") == "refusal":  # its safety filter; another provider may answer
            raise ProviderUnavailable("anthropic: the model declined the request", retry_after=math.inf)
        blocks, usage = body["content"], body.get("usage") or {}
        return ModelReply(
            model=body.get("model") or self.model,
            text="".join(b["text"] for b in blocks if b["type"] == "text"),
            tool_calls=[{"name": b["name"], "arguments": b["input"], "meta": {self.name: {}}}
                        for b in blocks if b["type"] == "tool_use"],
            tokens_in=usage.get("input_tokens") or 0, tokens_out=usage.get("output_tokens") or 0,
        )


OPENAI_STYLE_URLS = {
    "groq": "https://api.groq.com/openai/v1/chat/completions",
    "openrouter": "https://openrouter.ai/api/v1/chat/completions",
}


def configured_providers(cfg: AppConfig, model_key: str = "model") -> list[Provider]:
    """The [[providers]] that have a key in .env, in order of preference."""
    found: list[Provider] = []
    for p in cfg.raw["providers"]:
        key = os.environ.get(f"{p['name'].upper()}_API_KEY", "").strip()
        if not key:
            continue
        if p["name"] == "gemini":
            found.append(GeminiProvider(p[model_key], key))
        elif p["name"] == "anthropic":
            found.append(AnthropicProvider(p[model_key], key))
        else:
            found.append(OpenAIStyleProvider(p["name"], OPENAI_STYLE_URLS[p["name"]], p[model_key], key))
    return found
