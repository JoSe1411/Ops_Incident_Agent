"""Milestone 6 checks: every past case was confirmed by a person, and matches what they decided."""

from __future__ import annotations

from typing import Any

from ops_agent.config import AppConfig
from ops_agent.db import get_connection


def verify_m6(cfg: AppConfig) -> tuple[list[str], dict[str, Any]]:
    failures: list[str] = []
    approvers = {p["username"] for p in cfg.raw["people"]["approvers"]}
    with get_connection(cfg) as conn:
        past_cases = conn.execute(
            """
            SELECT i.*, a.decision, a.component AS said_component, a.failure_type AS said_type, a.approver
            FROM agent.incidents i LEFT JOIN LATERAL (
                SELECT * FROM agent.approvals WHERE case_id = i.case_id ORDER BY id DESC LIMIT 1) a ON TRUE
            ORDER BY i.id
            """).fetchall()
        verified_wrongly = conn.execute(
            """
            SELECT id FROM agent.incidents i WHERE fix_verified AND NOT EXISTS (
                SELECT 1 FROM agent.steps s JOIN ops.job_runs r ON r.tag = s.idempotency_key
                WHERE s.case_id = i.case_id AND s.kind = 'action' AND r.status = 'succeeded')
            """).fetchall()
        found_again = conn.execute(
            """
            SELECT COUNT(DISTINCT c.id) AS n
            FROM agent.cases c
            JOIN agent.steps s ON s.case_id = c.id AND s.seq = 1
            JOIN agent.incidents i ON i.signature_hash = c.signature_hash AND i.case_id <> c.id
            WHERE s.output->'past_cases'->'candidates' @> jsonb_build_array(jsonb_build_object('incident_id', i.id))
            """).fetchone()["n"]
    for p in past_cases:
        if p["decision"] not in ("approve", "correct"):
            failures.append(f"past case {p['id']}: case {p['case_id']} was not approved by a person")
        elif (p["component"], p["failure_type"]) != (p["said_component"], p["said_type"]):
            failures.append(f"past case {p['id']}: not the diagnosis that was approved")
        elif p["confirmed_by"] != p["approver"] or p["approver"] not in approvers:
            failures.append(f"past case {p['id']}: confirmed by {p['confirmed_by']}, not the approver")
        if p["embedding"] is None:
            failures.append(f"past case {p['id']}: no embedding")
    failures += [f"past case {v['id']}: marked verified without a successful re-run" for v in verified_wrongly]
    if not past_cases:
        failures.append("no past case yet: approve a report")
    if not found_again:
        failures.append("no repeat incident has found an earlier confirmed case yet")
    return failures, {"past_cases": len(past_cases), "repeats_that_found_one": found_again}
