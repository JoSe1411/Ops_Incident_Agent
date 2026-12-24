"""M7: retries, switching provider in the middle of a case, breaker, quotas and fitting."""

from __future__ import annotations

import io
import json
import math
import os
import urllib.error
from datetime import timedelta

import pytest

from ops_agent import fallback, providers
from ops_agent.agent import investigate
from ops_agent.fallback import ProviderChain, fit, get_provider, resume_waiting, summarise
from ops_agent.providers import (
    AnthropicProvider, GeminiProvider, ModelReply, OpenAIStyleProvider, ProviderError, ProviderUnavailable,
)
from ops_agent.verify_m7 import verify_m7
from test_agent import ScriptedModel, case, cfg, make_run, query, report_for, steps_of  # noqa: F401

pytestmark = pytest.mark.skipif(
    os.environ.get("OPS_AGENT_SKIP_DB_TESTS") == "1", reason="OPS_AGENT_SKIP_DB_TESTS=1"
)

LIMITED = ProviderUnavailable("HTTP 429")
OK = ModelReply("m1", text="hi", tokens_in=70, tokens_out=7)


class Fake:
    def __init__(self, name, *script):
        self.name, self.script, self.seen = name, list(script), []

    def call(self, system, messages, tools):
        self.seen.append(messages)
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


@pytest.fixture()
def slept(cfg, monkeypatch):
    waits: list[float] = []
    monkeypatch.setattr(fallback.time, "sleep", waits.append)
    assert os.environ["AGENT_DB_NAME"] == "ops_agent_test"
    query(cfg, "DELETE FROM agent.provider_usage RETURNING provider")
    yield waits
    query(cfg, "DELETE FROM agent.provider_usage RETURNING provider")


def usage(cfg):
    return {u["provider"]: (u["requests"], u["tokens"], u["consecutive_failures"], u["skip_until"] is not None)
            for u in query(cfg, "SELECT * FROM agent.provider_usage")}


def test_waits_then_switches_and_the_failing_provider_rests(cfg, slept) -> None:
    gemini, groq = Fake("gemini", LIMITED, LIMITED, LIMITED), Fake("groq", OK, OK)
    chain = ProviderChain(cfg, [gemini, groq])
    reply = chain.call("s", [], [])
    assert (reply.provider, [a["provider"] for a in reply.attempts]) == ("groq", ["gemini"] * 3)
    assert slept == [5, 15]
    assert usage(cfg) == {"gemini": (3, 0, 3, True), "groq": (1, 77, 0, False)}
    chain.call("s", [], [])  # Gemini's script is empty: asking it again would fail
    assert slept == [5, 15]
    query(cfg, "UPDATE agent.provider_usage SET skip_until = NOW() - INTERVAL '1 second' "
               "WHERE provider = 'gemini' RETURNING provider")
    gemini.script = [OK]
    assert chain.call("s", [], []).provider == "gemini"
    assert usage(cfg)["gemini"] == (4, 77, 0, False)


@pytest.mark.parametrize("critical, retry_after, expected", [
    (False, 2, [2, 2]), (False, 15, [15, 15]), (False, 16, []), (False, math.inf, []),
    (True, None, [5]), (True, 10, [10]), (True, 11, []),
])
def test_how_long_it_waits(cfg, slept, critical, retry_after, expected) -> None:
    errors = [ProviderUnavailable("HTTP 429", retry_after)] * 3
    chain = ProviderChain(cfg, [Fake("gemini", *errors), Fake("groq", OK)])
    chain.critical = critical
    assert chain.call("s", [], []).provider == "groq"
    assert slept == expected


def test_bad_key_is_not_retried_or_hidden_by_the_next_provider(cfg, slept) -> None:
    groq = Fake("groq", OK)
    with pytest.raises(ProviderError) as caught:
        ProviderChain(cfg, [Fake("gemini", ProviderError("HTTP 403")), groq]).call("s", [], [])
    assert type(caught.value) is ProviderError
    assert (slept, groq.seen) == ([], [])


def test_daily_quota_is_exact(cfg, slept) -> None:
    query(cfg, "INSERT INTO agent.provider_usage (provider, day, requests) VALUES "
               "('gemini', CURRENT_DATE, 249), ('groq', CURRENT_DATE - 1, 99999) RETURNING provider")
    chain = ProviderChain(cfg, [Fake("gemini", OK), Fake("groq", OK)])
    assert [chain.call("s", [], []).provider for _ in range(2)] == ["gemini", "groq"]


def test_case_switches_provider_in_the_middle_and_completes(cfg, case, slept) -> None:
    def calls(model, *items):
        return ModelReply(model, tool_calls=[{"name": n, "arguments": a, "meta": {}} for n, a in items],
                          tokens_in=1, tokens_out=1)
    gemini = Fake("gemini", calls("gem-1", ("find_errors", {"source": "rabbitmq"})), LIMITED, LIMITED, LIMITED)
    groq = Fake("groq", calls("llama-1", ("get_run", {"job_run_id": case["run_id"]})),
                calls("llama-1", ("submit_report", report_for(case))))
    result = investigate(cfg, ProviderChain(cfg, [gemini, groq]), "w")
    assert (result["status"], result["stop_reason"]) == ("awaiting_approval", "completed")
    asked = [s for s in steps_of(cfg, case) if s["kind"] == "llm_call"]
    assert [(s["model"], s["output"]["provider"], len(s["output"]["failed_attempts"])) for s in asked] == [
        ("gem-1", "gemini", 0), ("llama-1", "groq", 3), ("llama-1", "groq", 1)]
    assert [m["role"] for m in groq.seen[0]] == ["user", "assistant", "tool"]  # Gemini's work so far
    assert verify_m7(cfg) == ([], {"cases_that_switched": 1, "requests": {"gemini": 4, "groq": 2}})


def test_all_unavailable_waits_and_is_queued_again_after_the_rest(cfg, case, slept, monkeypatch) -> None:
    for name in ("ANTHROPIC", "GEMINI", "GROQ", "OPENROUTER"):
        monkeypatch.delenv(f"{name}_API_KEY", raising=False)
    chain = ProviderChain(cfg, [Fake("gemini", LIMITED, LIMITED, LIMITED)])
    result = investigate(cfg, chain, "w")
    assert (result["status"], result["lease_owner"]) == ("waiting_for_model", None)

    def age(seconds):
        query(cfg, "UPDATE agent.cases SET updated_at = NOW() - %s WHERE id = %s RETURNING id",
              timedelta(seconds=seconds), case["id"])

    age(301)
    assert resume_waiting(cfg) == []  # no key
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    assert resume_waiting(cfg) == []  # still resting
    query(cfg, "UPDATE agent.provider_usage SET skip_until = NOW() RETURNING provider")
    age(290)
    assert resume_waiting(cfg) == []  # too soon
    age(301)
    assert resume_waiting(cfg) == [case["id"]]
    assert resume_waiting(cfg) == []
    chain.providers[0].script = [ModelReply("m", tool_calls=[
        {"name": "submit_report", "arguments": report_for(case), "meta": {}}])]
    assert investigate(cfg, chain, "w")["status"] == "awaiting_approval"


# ---------------------------------------------------------------- fitting


def tool_message(i, size):
    return {"role": "tool", "call_id": f"c{i}", "name": "find_errors", "meta": {}, "content": {
        "ok": True, "data": {"groups": [{"first_ts": "10:00:30", "text": "x" * size}] * 2}}}


def test_fit_shortens_the_oldest_outputs_first_and_only_as_many_as_needed() -> None:
    messages = [{"role": "user", "text": "f" * 5000}, *(tool_message(i, 3000) for i in range(6))]
    assert fit("", messages, [], 10**6) == messages
    fitted = fit("", messages, [], 8000 + 9500)  # room for 28,500 characters of about 41,500
    assert [m == o for m, o in zip(fitted, messages)] == [True, False, False, False, True, True, True]
    assert fitted[1]["content"] == {"ok": True, "summary": (
        "find_errors: 2 groups, first at 10:00:30. Shortened to save space; ask again if needed.")}
    assert (fitted[1]["call_id"], fitted[1]["name"]) == ("c0", "find_errors")
    assert "x" * 3000 in json.dumps(messages[1])  # the original is untouched
    assert fit("", messages, [], 8000 + 7000) is None  # would need the facts or the latest three


def test_a_provider_the_case_does_not_fit_is_passed_over(cfg, slept) -> None:
    next(p for p in cfg.raw["providers"] if p["name"] == "groq")["context_limit"] = 8001
    groq, openrouter = Fake("groq"), Fake("openrouter", OK)
    reply = ProviderChain(cfg, [groq, openrouter]).call("s", [{"role": "user", "text": "x" * 500}], [])
    assert (reply.provider, groq.seen) == ("openrouter", [])


def test_summarise_a_failed_call() -> None:
    assert summarise("tail", {"ok": False, "error": "x"})["summary"].startswith("tail: failed.")


# ---------------------------------------------------------------- adapters (no network)


def test_anthropic_round_trip() -> None:
    claude = AnthropicProvider("claude-haiku-5-5", "k")
    reply = claude.parse_reply({"model": "claude-haiku-5-5", "stop_reason": "tool_use", "content": [
        {"type": "thinking", "thinking": "", "signature": "x"},
        {"type": "text", "text": "looking"},
        {"type": "tool_use", "id": "toolu_1", "name": "tail", "input": {"host": "h"}},
        {"type": "tool_use", "id": "toolu_2", "name": "get_run", "input": {}}],
        "usage": {"input_tokens": 9, "output_tokens": 4}})
    assert (reply.model, reply.text, reply.tokens_in, reply.tokens_out) == ("claude-haiku-5-5", "looking", 9, 4)
    calls = [{**c, "id": f"s2c{i}"} for i, c in enumerate(reply.tool_calls)]
    calls[1]["arguments"] = "{broken"  # kept as text when another provider wrote it
    body = claude.build_body("sys", [
        {"role": "user", "text": "facts"},
        {"role": "assistant", "text": "", "tool_calls": calls},
        {"role": "tool", "call_id": "s2c0", "name": "tail", "content": {"ok": True}},
        {"role": "tool", "call_id": "s2c1", "name": "get_run", "content": {"ok": False}},
        {"role": "user", "text": "wrap up"},
    ], [{"name": "tail", "description": "d", "parameters": {"type": "object"}}])
    assert body["system"] == "sys" and body["tool_choice"] == {"type": "any"}
    assert body["tools"] == [{"name": "tail", "description": "d", "input_schema": {"type": "object"}}]
    assert body["messages"] == [
        {"role": "user", "content": [{"type": "text", "text": "facts"}]},
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "s2c0", "name": "tail", "input": {"host": "h"}},
            {"type": "tool_use", "id": "s2c1", "name": "get_run", "input": {}}]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "s2c0", "content": '{"ok": true}'},
            {"type": "tool_result", "tool_use_id": "s2c1", "content": '{"ok": false}'},
            {"type": "text", "text": "wrap up"}]}]
    with pytest.raises(ProviderUnavailable, match="declined"):
        claude.parse_reply({"stop_reason": "refusal", "content": []})


def test_openai_style_round_trip() -> None:
    groq = OpenAIStyleProvider("groq", "u", "llama", "k")
    reply = groq.parse_reply({"model": "llama-3", "choices": [{"message": {"content": None, "tool_calls": [
        {"id": "x", "function": {"name": "tail", "arguments": '{"host": "h"}'}},
        {"id": "y", "function": {"name": "get_run", "arguments": "{broken"}}]}}],
        "usage": {"prompt_tokens": 9, "completion_tokens": 4}})
    assert (reply.model, reply.text, reply.tokens_in, reply.tokens_out) == ("llama-3", "", 9, 4)
    assert [c["arguments"] for c in reply.tool_calls] == [{"host": "h"}, "{broken"]
    body = groq.build_body("sys", [
        {"role": "user", "text": "facts"},
        {"role": "assistant", "text": "", "tool_calls": [
            {**c, "id": f"s2c{i}"} for i, c in enumerate(reply.tool_calls)]},
        {"role": "tool", "call_id": "s2c0", "name": "tail", "content": {"ok": True}, "meta": {}},
    ], [{"name": "tail", "description": "d", "parameters": {"type": "object"}}])
    assert body["messages"] == [
        {"role": "system", "content": "sys"}, {"role": "user", "content": "facts"},
        {"role": "assistant", "content": "(no text)", "tool_calls": [
            {"id": "s2c0", "type": "function", "function": {"name": "tail", "arguments": '{"host": "h"}'}},
            {"id": "s2c1", "type": "function", "function": {"name": "get_run", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "s2c0", "content": '{"ok": true}'}]
    assert body["tools"] == [{"type": "function", "function": {
        "name": "tail", "description": "d", "parameters": {"type": "object"}}}]


def test_gemini_accepts_calls_another_provider_made() -> None:
    call = {"id": "s2c0", "name": "tail", "arguments": {}, "meta": {"groq": {}}}
    body = GeminiProvider("m", "k").build_body("s", [{"role": "assistant", "text": "", "tool_calls": [call]}], [])
    assert body["contents"][0]["parts"] == [
        {"functionCall": {"name": "tail", "args": {}}, "thoughtSignature": "skip_thought_signature_validator"}]


@pytest.mark.parametrize("code, headers, text, kind, retry_after", [
    (429, {"Retry-After": "7"}, "", ProviderUnavailable, 7),
    (429, {"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"}, "", ProviderUnavailable, None),
    (429, {}, '{"retryDelay": "34s"}', ProviderUnavailable, 34),
    (413, {}, "", ProviderUnavailable, math.inf),
    (404, {}, "", ProviderUnavailable, math.inf),
    (400, {}, "Your credit balance is too low", ProviderUnavailable, math.inf),
    (400, {}, '{"code": "tool_use_failed"}', ProviderUnavailable, None),
    (400, {}, "bad", ProviderError, None),
    (401, {}, "SECRETKEY", ProviderError, None),
])
def test_http_errors(monkeypatch, code, headers, text, kind, retry_after) -> None:
    def urlopen(request, timeout):
        assert "SECRETKEY" not in request.full_url
        raise urllib.error.HTTPError(request.full_url, code, "x", headers, io.BytesIO(text.encode()))

    monkeypatch.setattr(providers.urllib.request, "urlopen", urlopen)
    with pytest.raises(ProviderError) as caught:
        OpenAIStyleProvider("groq", "https://x", "m", "SECRETKEY").call("s", [], [])
    assert type(caught.value) is kind and "SECRETKEY" not in str(caught.value)
    assert getattr(caught.value, "retry_after", None) == retry_after


def test_only_providers_with_a_key_are_used(cfg, monkeypatch) -> None:
    for name, key in (("ANTHROPIC", ""), ("GEMINI", ""), ("GROQ", "a"), ("OPENROUTER", "b")):
        monkeypatch.setenv(f"{name}_API_KEY", key)
    assert [p.name for p in get_provider(cfg).providers] == ["groq", "openrouter"]
    monkeypatch.setenv("ANTHROPIC_API_KEY", "c")
    first = get_provider(cfg).providers[0]
    assert (first.name, first.model) == ("anthropic", "claude-haiku-5-5")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "")
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setenv("OPENROUTER_API_KEY", " ")
    with pytest.raises(ProviderError, match="no model key"):
        get_provider(cfg)
