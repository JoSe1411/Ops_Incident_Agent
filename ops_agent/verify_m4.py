"""Milestone 4 checks against the database: claiming, leases, fencing, resume."""

from __future__ import annotations

from typing import Any

from ops_agent.config import AppConfig
from ops_agent.db import get_connection
from ops_agent.notebook import is_interrupted, load_steps


def verify_m4(cfg: AppConfig) -> tuple[list[str], dict[str, Any]]:
    failures: list[str] = []
    resumed = quarantined = 0
    limit = cfg.raw["limits"]["quarantine_after"]
    with get_connection(cfg) as conn:
        cases = conn.execute("SELECT * FROM agent.cases ORDER BY id").fetchall()
        for case in cases:
            name = f"case {case['id']}"
            steps = load_steps(conn, case["id"])
            attempts = [s["attempt"] for s in steps]
            if attempts != sorted(attempts):
                failures.append(f"{name}: an older attempt wrote after a newer one")
            if attempts and attempts[-1] > case["attempt"]:
                failures.append(f"{name}: a step has a higher attempt than the case")
            has_lease = case["lease_owner"] is not None and case["lease_expires_at"] is not None
            # An approved case waits in 'acting' without a lease until a worker picks it up.
            if case["status"] != "acting" and has_lease != (case["status"] == "running"):
                failures.append(f"{name}: status {case['status']} does not match its lease")
            if (case["silent_takeovers"] >= limit) != (case["status"] == "quarantined"):
                failures.append(
                    f"{name}: {case['silent_takeovers']} silent takeovers but {case['status']}"
                )
            if case["status"] == "quarantined":
                quarantined += 1
                if not conn.execute(
                    "SELECT 1 FROM agent.notifications WHERE case_id = %s AND kind = 'quarantined'",
                    (case["id"],),
                ).fetchone():
                    failures.append(f"{name}: quarantined without telling the approvers")
            # Work done before and after a takeover, ending in a report.
            worked = {s["attempt"] for s in steps if s["kind"] != "system_note" and not is_interrupted(s)}
            if case["silent_takeovers"] and case["report"] and len(worked) > 1:
                resumed += 1
    if not resumed:
        failures.append("no case was finished after a takeover yet: kill -9 a worker mid-case")
    return failures, {
        "cases_checked": len(cases), "resumed_after_takeover": resumed, "quarantined": quarantined,
    }
