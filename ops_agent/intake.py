"""Intake: turn a failed job run into a queued case, without any model (§6)."""

from __future__ import annotations

import json
from datetime import timedelta, timezone
from functools import partial
from typing import Any

import psycopg

from ops_agent.config import AppConfig
from ops_agent.db import get_connection
from ops_agent.memory import embed
from ops_agent.notebook import SEVERITIES, add_step, record_severity
from ops_agent.signatures import build_signature, load_known_hosts
from ops_agent.tools import execute_tool, serialise_tool_result

ERROR_LEVELS = ["ERROR", "CRITICAL", "FATAL"]


def find_first_error(conn: psycopg.Connection, run: dict[str, Any]) -> dict[str, Any]:
    """The earliest error line. A run with none falls back to Ansible's failing task."""
    row = conn.execute(
        "SELECT id, ts, source, host, level, message, suspicious FROM ops.log_lines "
        "WHERE job_run_id = %s AND level = ANY(%s) ORDER BY ts, id LIMIT 1",
        (run["id"], ERROR_LEVELS),
    ).fetchone()
    if row is not None:
        return {
            "line_id": row["id"],
            "ts": row["ts"].astimezone(timezone.utc).isoformat(),
            "source": row["source"],
            "host": row["host"],
            "level": row["level"],
            "message": row["message"],
            "suspicious": row["suspicious"],
        }
    return {
        "line_id": None,
        "source": "ansible",
        "message": run["failed_task"] or "no error line found",
    }


def initial_severity(
    conn: psycopg.Connection, run: dict[str, Any], signature_hash: str
) -> tuple[str, str, str, str]:
    """(severity, changed_by_type, changed_by, reason); first match wins (§10.3)."""
    # Only a severity that a person set: otherwise one wrong rule would copy itself for ever.
    past = conn.execute(
        """
        SELECT i.id, human.new_severity AS severity
        FROM agent.incidents i CROSS JOIN LATERAL (
            SELECT new_severity FROM agent.severity_changes
            WHERE case_id = i.case_id AND changed_by_type = 'human' AND created_at <= %(cut_off)s
            ORDER BY id DESC LIMIT 1) human
        WHERE i.signature_hash = %(hash)s AND i.confirmed_at <= %(cut_off)s
        ORDER BY array_position(%(order)s, human.new_severity) DESC, i.id LIMIT 1
        """,
        {"hash": signature_hash, "cut_off": run["finished_at"] + timedelta(hours=2),
         "order": list(SEVERITIES)},
    ).fetchone()
    if past is not None:
        return (past["severity"], "past_case", f"past case {past['id']}",
                "a person set this severity for the same error signature")
    if run["environment"] == "prod":
        return "high", "rule", "prod", "environment is prod"
    hosts = conn.execute(
        "SELECT COUNT(DISTINCT host) AS n FROM ops.log_lines "
        "WHERE job_run_id = %s AND level = ANY(%s) AND host = ANY(%s)",
        (run["id"], ERROR_LEVELS, run["hosts"]),
    ).fetchone()["n"]
    if hosts >= 10:
        return "high", "rule", "host-count", f"{hosts} hosts logged errors"
    if run["environment"] == "lab":
        return "low", "rule", "lab", "lab test run"
    return "medium", "rule", "default", "no other rule matched"


def create_case(cfg: AppConfig, job_run_id: int) -> tuple[int, bool]:
    """Return (case id, created). A run has at most one case, so calling again is safe (R5)."""
    with get_connection(cfg) as conn:
        run = conn.execute("SELECT * FROM ops.job_runs WHERE id = %s", (job_run_id,)).fetchone()
        if run is None:
            raise ValueError(f"job run {job_run_id} not found")
        if run["status"] != "failed" or run["finished_at"] is None:
            raise ValueError(f"job run {job_run_id} is not a finished, failed run")

        first_error = find_first_error(conn, run)
        signature_text, signature_hash = build_signature(
            first_error["source"], first_error["message"], load_known_hosts(conn)
        )
        severity, by_type, by, reason = initial_severity(conn, run, signature_hash)
        budget = cfg.raw["limits"]["severity"][severity]
        case = conn.execute(
            """
            INSERT INTO agent.cases (job_run_id, status, severity, signature_hash, max_steps, max_tokens)
            VALUES (%s, 'queued', %s, %s, %s, %s)
            ON CONFLICT (job_run_id) DO NOTHING
            RETURNING id, attempt
            """,
            (job_run_id, severity, signature_hash, budget["max_steps"], budget["max_tokens"]),
        ).fetchone()
        if case is None:
            existing = conn.execute(
                "SELECT id FROM agent.cases WHERE job_run_id = %s", (job_run_id,)
            ).fetchone()
            return existing["id"], False

        # Same search, caps and no-hindsight rule as the model's own tool.
        found = execute_tool(
            cfg, job_run_id, "search_incidents",
            {"text": first_error["message"], "source": first_error["source"]},
            embed_fn=partial(embed, cfg),
        )
        if not found.ok:
            raise RuntimeError(f"past-case search failed: {found.error}")
        candidates = json.loads(serialise_tool_result(found))["data"]["candidates"][:3]

        record_severity(conn, case["id"], None, severity, by_type, by, reason)
        add_step(conn, cfg, case, "system_note", output={
            # Named one by one: incident_ref must never reach the model.
            "job_run": {
                "id": run["id"],
                "job_name": run["job_name"],
                "environment": run["environment"],
                "playbook": run["playbook"],
                "commit_sha": run["commit_sha"],
                "hosts": run["hosts"],
                "status": run["status"],
                "failed_task": run["failed_task"],
                "started_at": run["started_at"].astimezone(timezone.utc).isoformat(),
                "finished_at": run["finished_at"].astimezone(timezone.utc).isoformat(),
            },
            "severity": severity,
            "first_error": first_error,
            "signature": signature_text,
            "past_cases": {"label": "candidates to verify, not answers", "candidates": candidates},
        })
        return case["id"], True
