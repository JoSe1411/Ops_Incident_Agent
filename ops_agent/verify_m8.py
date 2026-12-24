"""Milestone 8 checks: limits were kept, and no expired case or ticket was lost or doubled."""

from __future__ import annotations

from collections import Counter
from typing import Any

from ops_agent.config import AppConfig
from ops_agent.db import get_connection
from ops_agent.verify_m5 import service_counts


def verify_m8(cfg: AppConfig) -> tuple[list[str], dict[str, Any]]:
    failures: list[str] = []
    sent = service_counts(cfg, "tickets")
    with get_connection(cfg) as conn:
        cases = conn.execute("SELECT * FROM agent.cases ORDER BY id").fetchall()
        tickets = conn.execute(
            "SELECT * FROM agent.steps WHERE kind = 'action' AND tool_name = 'open_ticket' ORDER BY id").fetchall()
        told = {(n["case_id"], n["kind"]) for n in conn.execute(
            "SELECT DISTINCT case_id, kind FROM agent.notifications").fetchall()}
        twice = conn.execute(
            """
            SELECT s.case_id, s.seq FROM agent.steps s JOIN agent.steps e
              ON e.case_id = s.case_id AND e.seq < s.seq AND e.tool_name = s.tool_name
             AND e.input->'arguments' = s.input->'arguments' AND e.status = 'completed'
             AND e.kind = 'tool_call'
            WHERE s.kind = 'tool_call' AND s.status = 'completed' AND NOT s.output ? 'repeat_of'
            """).fetchall()
    for c in cases:
        if c["steps_used"] > c["max_steps"]:
            failures.append(f"case {c['id']}: used {c['steps_used']} of {c['max_steps']} steps")
    failures += [f"case {t['case_id']} step {t['seq']}: ran the same request again" for t in twice]

    done = Counter(t["case_id"] for t in tickets if t["status"] == "completed")
    expired = [c for c in cases if c["status"] == "expired"]
    for c in expired:
        if done[c["id"]] != 1:
            failures.append(f"case {c['id']}: expired with {done[c['id']]} tickets instead of one")
        if (c["id"], "expired") not in told:
            failures.append(f"case {c['id']}: expired without telling anyone")
    single = [t for t in tickets if t["input"].get("system") == "single" and not t["input"]["ticket_tag"]]
    cap = cfg.raw["tickets"]["max_auto_per_hour"]
    for t in single:
        hour = [s for s in single if 0 <= (s["created_at"] - t["created_at"]).total_seconds() < 3600]
        if len(hour) > cap:
            failures.append(f"{len(hour)} system tickets within an hour; the limit is {cap}")
            break
    failures += [f"{tag}: {n} tickets for one tag" for tag, n in sent.items() if n > 1]
    stopped = Counter(c["stop_reason"] for c in cases if c["stop_reason"])
    if not expired:
        failures.append("no case has expired yet")
    return failures, {"stopped": dict(stopped), "expired": len(expired), "system_tickets": len(single)}
