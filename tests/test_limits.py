"""M8: budgets, repeated calls, stuck cases, the approval schedule and the ticket flood limits."""

from __future__ import annotations

import json
import os
from datetime import datetime

import pytest

from ops_agent.agent import investigate, requests_without_news
from ops_agent.notebook import load_steps  # noqa: F401
from test_agent import (  # noqa: F401  (fixtures)
    ScriptedModel, case, cfg, make_run, query, report_for, shape, steps_of,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("OPS_AGENT_SKIP_DB_TESTS") == "1", reason="OPS_AGENT_SKIP_DB_TESTS=1"
)

ERRORS = ("find_errors", {"source": "rabbitmq"})


def tails(n: int) -> list[list[tuple]]:
    """n replies with one valid, never repeated request each."""
    return [[("tail", {"source": "nova-api", "host": "controller-01", "lines": i + 1})] for i in range(n)]


class ToolsSeen(ScriptedModel):
    def __init__(self, *script) -> None:
        super().__init__(*script)
        self.tools: list[list[str]] = []

    def call(self, system, messages, tools):
        self.tools.append([t["name"] for t in tools])
        return super().call(system, messages, tools)


def limit(cfg, case, **columns) -> None:
    for column, value in columns.items():
        query(cfg, f"UPDATE agent.cases SET {column} = %s WHERE id = %s RETURNING id", value, case["id"])


def notes(cfg, case) -> list[dict]:
    return [s["output"] for s in steps_of(cfg, case)
            if s["kind"] == "system_note" and "wrap_up" in s["output"]]


def test_wrap_up_at_80_percent_of_the_steps(cfg, case) -> None:
    cfg.raw["limits"]["stuck_no_new_evidence"] = 99
    limit(cfg, case, max_steps=20)
    model = ToolsSeen(*tails(8), [("submit_report", report_for(case))])
    result = investigate(cfg, model, "w")
    assert (result["status"], result["stop_reason"], result["steps_used"]) == (
        "awaiting_approval", "wrap_up_budget", 18)
    assert result["outcome"] == "root_cause_found" and result["report"]["partial"] is False
    assert notes(cfg, case) == [{
        "wrap_up": "wrap_up_budget",
        "instruction": "4 steps left: write your final report now with what you have."}]
    assert model.seen[8][-1] == {
        "role": "user", "text": "4 steps left: write your final report now with what you have."}
    assert "steps left" not in json.dumps(model.seen[7])
    assert model.tools[8] == ["submit_report"] and "tail" in model.tools[7]


@pytest.mark.parametrize("max_tokens, note_after_calls", [(275, 2), (276, 3)])
def test_wrap_up_at_80_percent_of_the_tokens(cfg, case, max_tokens, note_after_calls) -> None:
    """Every reply costs 110 tokens; 80% of 275 is exactly 220."""
    limit(cfg, case, max_tokens=max_tokens)
    model = ToolsSeen(*tails(note_after_calls), [("submit_report", report_for(case))])
    if note_after_calls == 3:  # 330 of 276 is past the hard limit
        result = investigate(cfg, model, "w")
        assert (result["stop_reason"], result["report"]["partial"]) == ("hard_limit", True)
        return
    result = investigate(cfg, model, "w")
    assert result["stop_reason"] == "wrap_up_budget"
    assert len(model.seen) == 3 and model.tools[2] == ["submit_report"]


def test_last_two_steps_are_kept_for_the_report(cfg, case) -> None:
    limit(cfg, case, max_steps=6)
    many = [c for reply in tails(9) for c in reply]
    model = ToolsSeen(many, [("submit_report", report_for(case))])
    result = investigate(cfg, model, "w")
    assert (result["stop_reason"], result["steps_used"], result["outcome"]) == (
        "wrap_up_budget", 6, "root_cause_found")
    assert shape(steps_of(cfg, case))[1:] == [
        ("llm_call", "completed", None),
        ("tool_call", "completed", "tail"), ("tool_call", "completed", "tail"),
        ("tool_call", "completed", "tail"),
        ("system_note", "completed", None),
        ("llm_call", "completed", None), ("tool_call", "completed", "submit_report"),
    ]
    # Providers reject a history in which a tool call has no answer.
    asked = [c["id"] for c in model.seen[1][1]["tool_calls"]]
    answered = [m for m in model.seen[1] if m["role"] == "tool"]
    assert len(asked) == 9 and [m["call_id"] for m in answered] == asked
    assert [m["content"]["ok"] for m in answered] == [True] * 3 + [False] * 6


def test_other_tools_are_refused_after_the_wrap_up(cfg, case) -> None:
    limit(cfg, case, max_steps=10)
    model = ToolsSeen(*tails(4), [ERRORS], [("submit_report", report_for(case))])
    cfg.raw["limits"]["stuck_no_new_evidence"] = 99
    result = investigate(cfg, model, "w")
    assert result["stop_reason"] == "hard_limit"  # it wasted the two steps kept for the report
    last = steps_of(cfg, case)[-1]
    assert (last["kind"], last["tool_name"]) == ("validation_error", "find_errors")
    assert last["output"]["error"] == "Only submit_report can be used now."


def test_repeated_call_returns_the_saved_output(cfg, case, monkeypatch) -> None:
    ran = []
    from ops_agent import agent
    real = agent.execute_tool
    monkeypatch.setattr(agent, "execute_tool", lambda *a, **k: ran.append(a[2]) or real(*a, **k))
    other = ("find_errors", {"source": "ansible"})
    result = investigate(
        cfg, ScriptedModel([ERRORS], [other], [ERRORS], [("submit_report", report_for(case))]), "w")
    steps = steps_of(cfg, case)
    assert ran == ["find_errors", "find_errors"]
    assert steps[6]["output"]["note"] == "you already ran this at step 3"
    assert steps[6]["output"]["line_ids"] == steps[2]["output"]["line_ids"] == [case["line_ids"][1]]
    assert result["steps_used"] == 8  # the repeat counts


def test_failed_call_is_run_again(cfg, case, monkeypatch) -> None:
    from ops_agent import agent
    from ops_agent.tools import ToolResult
    real, ran = agent.execute_tool, []

    def flaky(*args, **kwargs):
        ran.append(1)
        return ToolResult(ok=False, tool_name="find_errors", error="database was busy") \
            if len(ran) == 1 else real(*args, **kwargs)

    monkeypatch.setattr(agent, "execute_tool", flaky)
    investigate(cfg, ScriptedModel([ERRORS], [ERRORS], [("submit_report", report_for(case))]), "w")
    assert len(ran) == 2
    assert steps_of(cfg, case)[4]["output"]["line_ids"] == [case["line_ids"][1]]


def test_stuck_after_six_requests_without_a_new_line(cfg, case) -> None:
    model = ToolsSeen([ERRORS], *[[ERRORS]] * 6, [("submit_report", report_for(case))])
    result = investigate(cfg, model, "w")
    assert (result["stop_reason"], len(model.seen)) == ("stuck", 8)
    assert result["steps_used"] == 16
    assert [n["wrap_up"] for n in notes(cfg, case)] == ["stuck"]
    assert "write your final report now" in model.seen[7][-1]["text"]
    assert "write your final report now" not in json.dumps(model.seen[6])


def test_new_line_resets_the_stuck_count() -> None:
    def step(kind, *lines):
        return {"kind": kind, "output": {"line_ids": list(lines)}}
    error = {"kind": "validation_error", "output": {"ok": False}}
    steps = [step("tool_call", 1), step("tool_call", 1), error, {"kind": "llm_call", "output": {}}]
    assert requests_without_news(steps) == 2
    assert requests_without_news([*steps, step("tool_call", 1, 2)]) == 0
    assert requests_without_news([*steps, step("tool_call", 1, 2), step("tool_call")]) == 1


def test_wrap_up_survives_a_worker_change(cfg, case) -> None:
    from ops_agent.providers import ProviderUnavailable
    limit(cfg, case, max_steps=12)
    cfg.raw["limits"]["stuck_no_new_evidence"] = 99
    first = investigate(cfg, ScriptedModel(*tails(5), ProviderUnavailable("busy")), "a")
    assert first["status"] == "waiting_for_model"
    limit(cfg, case, status="queued", max_steps=14)
    model = ToolsSeen([("submit_report", report_for(case))])
    result = investigate(cfg, model, "b")
    assert (result["stop_reason"], model.tools) == ("wrap_up_budget", [["submit_report"]])
    assert len(notes(cfg, case)) == 1
