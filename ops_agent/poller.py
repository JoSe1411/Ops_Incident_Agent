"""Background process: opens a case for each newly failed run and does the timed work (§3)."""

from __future__ import annotations

import sys
import time
from typing import Any, Callable

from ops_agent.config import AppConfig
from ops_agent.db import get_connection
from ops_agent.fallback import resume_waiting
from ops_agent.intake import create_case
from ops_agent.memory import mark_verified_fixes
from ops_agent.schedule import chase_approvals, file_tickets

INTERVAL_S = 10.0


def open_cases(cfg: AppConfig, since_hours: float) -> list[int]:
    """A case for every run that failed in the last `since_hours` and has none. The limit keeps
    the first start from opening cases for the whole history; older runs need `intake`."""
    with get_connection(cfg) as conn:
        runs = conn.execute(
            """
            SELECT r.id FROM ops.job_runs r
            WHERE r.status = 'failed' AND r.finished_at BETWEEN NOW() - %s * INTERVAL '1 hour' AND NOW()
              AND NOT EXISTS (SELECT 1 FROM agent.cases c WHERE c.job_run_id = r.id)
            ORDER BY r.finished_at, r.id
            """, (since_hours,)).fetchall()
    opened = []
    for run in runs:
        try:
            case_id, created = create_case(cfg, run["id"])
        except Exception as exc:  # one bad run must not stop the others; it is retried next time
            print(f"poller: no case for run {run['id']}: {type(exc).__name__}", file=sys.stderr, flush=True)
        else:
            if created:
                opened.append(case_id)
    return opened


def mark_fixes(cfg: AppConfig) -> list[int]:
    with get_connection(cfg) as conn:
        return mark_verified_fixes(conn)


def tick(cfg: AppConfig, since_hours: float) -> dict[str, Any]:
    """One round. Each job runs even if another one fails."""
    jobs: dict[str, Callable[[], Any]] = {
        "opened": lambda: open_cases(cfg, since_hours),
        "fix verified": lambda: mark_fixes(cfg),
        "queued again": lambda: resume_waiting(cfg),
        "waiting for a decision": lambda: chase_approvals(cfg),
        "tickets filed": lambda: file_tickets(cfg),
    }
    done = {}
    for name, job in jobs.items():
        try:
            done[name] = job()
        except Exception as exc:
            print(f"poller: {name} failed: {type(exc).__name__}", file=sys.stderr, flush=True)
            done[name] = None
    return done


def run_poller(cfg: AppConfig, since_hours: float, once: bool = False) -> bool:
    """Run until stopped. With once=True: one round; False if any job in it failed."""
    while True:
        done = tick(cfg, since_hours)
        for name, cases in done.items():
            if cases:
                print(f"poller: {name}: {cases}", flush=True)
        if once:
            return None not in done.values()
        time.sleep(INTERVAL_S)
