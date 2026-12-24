"""Milestone 3 acceptance checks against what is really in the database (R9)."""

from __future__ import annotations

from typing import Any

from ops_agent.config import AppConfig
from ops_agent.db import get_connection
from ops_agent.notebook import COUNTED_KINDS, load_steps
from ops_agent.report import load_taxonomy, validate_report

APPEND_ONLY = ("approvals", "severity_changes", "steps")


def verify_m3(cfg: AppConfig) -> tuple[list[str], dict[str, Any]]:
    """Return (failures, summary)."""
    failures: list[str] = []
    with get_connection(cfg) as conn:
        triggers = conn.execute(
            """
            SELECT c.relname, t.tgname FROM pg_trigger t
            JOIN pg_class c ON c.oid = t.tgrelid
            WHERE c.relnamespace = 'agent'::regnamespace AND t.tgenabled = 'O'
              AND t.tgname IN ('append_only_rows', 'append_only_truncate')
            """
        ).fetchall()
        have = {(t["relname"], t["tgname"]) for t in triggers}
        for table in APPEND_ONLY:
            for name in ("append_only_rows", "append_only_truncate"):
                if (table, name) not in have:
                    failures.append(f"trigger {name} on agent.{table} is missing or disabled")

        db = conn.execute("SELECT current_database() AS db").fetchone()["db"]
        if db == "ops_agent_test":
            ownership = "not checked: the test database stays owned by agent_rw"
        else:
            ownership = "agent_rw owns nothing and cannot approve"
            owned = conn.execute(
                """
                SELECT 'schema ' || nspname AS what FROM pg_namespace
                WHERE nspname IN ('ops', 'agent')
                  AND pg_has_role(current_user, nspowner, 'MEMBER')
                UNION ALL
                SELECT 'database ' || datname FROM pg_database
                WHERE datname = current_database() AND pg_has_role(current_user, datdba, 'MEMBER')
                UNION ALL
                SELECT 'table ' || oid::regclass::text FROM pg_class
                WHERE relnamespace IN ('ops'::regnamespace, 'agent'::regnamespace)
                  AND relkind = 'r' AND pg_has_role(current_user, relowner, 'MEMBER')
                """
            ).fetchall()
            if owned:
                failures.append(
                    f"agent_rw still controls {len(owned)} object(s), such as {owned[0]['what']}: "
                    "run scripts/harden_db.sh"
                )
            for table, privilege in (
                ("agent.approvals", "INSERT"), ("agent.incidents", "INSERT"),
                ("agent.steps", "DELETE"), ("agent.steps", "TRUNCATE"),
            ):
                if conn.execute(
                    "SELECT has_table_privilege(%s, %s) AS yes", (table, privilege)
                ).fetchone()["yes"]:
                    failures.append(f"agent_rw may {privilege} on {table}")

        taxonomy = load_taxonomy(conn)
        cases = conn.execute(
            "SELECT * FROM agent.cases WHERE status = 'awaiting_approval' ORDER BY id"
        ).fetchall()
        full_reports = 0
        for case in cases:
            name = f"case {case['id']}"
            steps = load_steps(conn, case["id"])
            if [s["seq"] for s in steps] != list(range(1, len(steps) + 1)):
                failures.append(f"{name}: step numbers have gaps")
            if not steps or steps[0]["kind"] != "system_note":
                failures.append(f"{name}: the first step is not the intake note")
            if any(s["status"] == "started" for s in steps):
                failures.append(f"{name}: a step was never finished")
            asked: set[str] = set()
            for s in steps:
                if s["kind"] == "llm_call" and s["status"] == "completed":
                    asked |= {c["id"] for c in s["output"]["tool_calls"]}
                elif s["kind"] == "tool_call" and s["input"]["call_id"] not in asked:
                    failures.append(f"{name}: step {s['seq']} ran before its model reply was saved")
            counted = sum(s["kind"] in COUNTED_KINDS for s in steps)
            if not counted == case["steps_used"] <= case["max_steps"]:
                failures.append(
                    f"{name}: steps_used {case['steps_used']}, counted {counted}, "
                    f"limit {case['max_steps']}"
                )
            if case["lease_owner"] or case["lease_expires_at"]:
                failures.append(f"{name}: lease was not released")
            if not conn.execute(
                "SELECT 1 FROM agent.notifications WHERE case_id = %s AND kind = 'new_report'",
                (case["id"],),
            ).fetchone():
                failures.append(f"{name}: approvers were not notified")

            report = dict(case["report"] or {})
            partial = report.pop("partial", None)
            report.pop("findings", None)
            # 'low': an accepted severity suggestion was already applied to the case.
            _, errors = validate_report(conn, case["job_run_id"], "low", taxonomy, report)
            if errors or report.get("outcome") != case["outcome"]:
                failures.append(f"{name}: stored report is not valid: {' '.join(errors)}")
            full_reports += partial is False
        if not full_reports:
            failures.append(
                "no case has a report submitted by the model yet: run intake and investigate"
            )

        leaks = conn.execute(
            """
            SELECT COUNT(*) AS n FROM (
                SELECT concat(input, output) AS body FROM agent.steps
                UNION ALL SELECT report::text FROM agent.cases
                UNION ALL SELECT content FROM agent.blobs
                UNION ALL SELECT message FROM agent.notifications
            ) t
            WHERE body LIKE '%%incident_ref%%' OR EXISTS (
                SELECT 1 FROM ops.job_runs r
                WHERE r.incident_ref <> '' AND position(r.incident_ref IN t.body) > 0
            )
            """
        ).fetchone()["n"]
        if leaks:
            failures.append(f"incident_ref appears in {leaks} stored text(s)")

    return failures, {
        "database": db,
        "append_only_triggers": len(APPEND_ONLY) * 2,
        "ownership": ownership,
        "cases_checked": len(cases),
        "model_reports": full_reports,
        "incident_ref_leaked": False,
    }
