"""Milestone 5 checks: every action was approved, and happened exactly once.

Counts come from the fake services' own record files, not from the agent's notebook (§17.2).
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from ops_agent.config import AppConfig
from ops_agent.db import get_connection


def service_counts(cfg: AppConfig, section: str) -> Counter[str]:
    """Tag -> how many runs or tickets the service really created."""
    path = cfg.root_dir / cfg.raw[section]["records"]
    if not path.exists():
        return Counter()
    entries = [json.loads(line) for line in path.read_text().splitlines()]
    return Counter(e["tag"] for e in entries if "tag" in e)


def verify_m5(cfg: AppConfig) -> tuple[list[str], dict[str, Any]]:
    failures: list[str] = []
    counts = {"rerun_job": service_counts(cfg, "ci"), "open_ticket": service_counts(cfg, "tickets")}
    with get_connection(cfg) as conn:
        steps = conn.execute("SELECT * FROM agent.steps WHERE kind = 'action' ORDER BY id").fetchall()
        approvals = {a["id"]: a for a in conn.execute("SELECT * FROM agent.approvals").fetchall()}
        status = {c["id"]: c["status"] for c in conn.execute("SELECT id, status FROM agent.cases").fetchall()}
        databases = conn.execute("SELECT tag FROM ops.job_runs WHERE tag IS NOT NULL").fetchall()

    done: Counter[tuple[int, str]] = Counter()
    for step in steps:
        tag, name = step["idempotency_key"], step["tool_name"]
        if tag != f"case-{step['case_id']}-step-{step['seq']}":
            failures.append(f"step {step['id']}: wrong tag {tag}")
        if system := step["input"].get("system"):  # the ticket of an expired case (§12.2)
            tag = step["input"]["ticket_tag"] or tag
            if name != "open_ticket" or status[step["case_id"]] != "expired":
                failures.append(f"{tag}: the system may only open tickets for expired cases")
        approval = approvals.get(step["input"].get("approval_id"))
        if not system and (approval is None or approval["case_id"] != step["case_id"] or name not in {
            a["action"] for a in approval["approved_actions"]
        }):
            failures.append(f"{tag}: {name} was never approved")
        happened = counts[name][tag]
        if happened > 1 or (step["status"] != "started" and happened != (step["status"] == "completed")):
            failures.append(f"{tag}: notebook says {step['status']}, the service did it {happened} times")
        if step["status"] == "completed":
            done[step["case_id"], name] += 1
    for (case_id, name), n in done.items():
        if n > 1:
            failures.append(f"case {case_id}: {name} done {n} times")
    known = {s["idempotency_key"] for s in steps}
    for tag in {r["tag"] for r in databases} - known:
        failures.append(f"a job run has tag {tag}, which no case asked for")

    recovered = sum(1 for s in steps if (s["output"] or {}).get("found_by_tag"))
    if not recovered:
        failures.append("no action was recovered by its tag yet: kill -9 a worker during a slow re-run")
    return failures, {"actions_done": sum(done.values()), "recovered_by_tag": recovered,
                      "approvals": len(approvals)}
