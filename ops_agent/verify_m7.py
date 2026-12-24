"""Milestone 7 checks: a case survived a provider switch and shows which model did which step."""

from __future__ import annotations

from typing import Any

from ops_agent.config import AppConfig
from ops_agent.db import get_connection


def verify_m7(cfg: AppConfig) -> tuple[list[str], dict[str, Any]]:
    with get_connection(cfg) as conn:
        steps = conn.execute(
            """
            SELECT s.id, s.case_id, s.model, s.output->>'provider' AS provider,
                   c.report IS NOT NULL AND c.stop_reason IN ('completed', 'wrap_up_budget', 'stuck') AS finished
            FROM agent.steps s JOIN agent.cases c ON c.id = s.case_id
            WHERE s.kind = 'llm_call' AND s.status = 'completed' ORDER BY s.id
            """).fetchall()
        usage = conn.execute("SELECT provider, SUM(requests) AS n FROM agent.provider_usage "
                             "GROUP BY provider").fetchall()
    failures = [f"step {s['id']}: does not say which model answered" for s in steps
                if not s["model"] or not s["provider"]]
    counted = {u["provider"]: u["n"] for u in usage}
    used: dict[int, set[str]] = {}
    answers: dict[str, int] = {}
    for s in steps:
        answers[s["provider"]] = answers.get(s["provider"], 0) + 1
        if s["finished"]:
            used.setdefault(s["case_id"], set()).add(s["provider"])
    for p in cfg.raw["providers"]:
        if answers.get(p["name"], 0) > counted.get(p["name"], 0):
            failures.append(f"{p['name']}: {answers[p['name']]} answers but {counted.get(p['name'], 0)} "
                            "requests counted")
    switched = sorted(c for c, names in used.items() if len(names) > 1)
    if not switched:
        failures.append("no finished case has used two providers yet")
    return failures, {"cases_that_switched": len(switched), "requests": counted}
