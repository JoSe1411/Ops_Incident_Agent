"""What a person decides: approve, correct, reject, change severity (§10, §12, D20, D22).

Every function writes through the connection it is given. The CLI passes one logged in as
agent_approver with a typed password: the agent's own login has no right to write approvals.
"""

from __future__ import annotations

import os
import pwd
import re
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from ops_agent.config import AppConfig
from ops_agent.memory import forget_past_case, prepare_past_case, store_past_case
from ops_agent.notebook import add_step, clean, record_severity
from ops_agent.report import load_taxonomy, report_sha256
from ops_agent.security import mask_secrets

ACTION_NAMES = {"rerun": "rerun_job", "ticket": "open_ticket"}
TICKET_MAX_CHARS = 20_000
CHECK_MARK = "[AI-WRITTEN, CHECK BEFORE RUNNING] "
_LINK_OR_COMMAND = re.compile(
    r"://|\bwww\.|`|\$\(|&&|\|\||\s\|\s|\s--?[a-z]"
    r"|\b(sudo|curl|wget|bash|sh|rm|chmod|chown|dd|kill|systemctl|ssh|scp|docker|kubectl|"
    r"openstack|ansible|ansible-playbook|rabbitmqctl|mysql|psql|pip|apt|apt-get|yum|dnf|python3?|git)\b",
    re.IGNORECASE,
)


class DecisionError(Exception):
    """The decision was not recorded; the message says why."""


def current_user() -> str:
    """The real OS account. $USER and $LOGNAME can be set to anything, so they are not used."""
    return pwd.getpwuid(os.getuid()).pw_name


def printable(text: str) -> str:
    """Drop terminal escape codes and invisible characters that could disguise text."""
    return "".join(c if c.isprintable() or c in "\n\t" else "�" for c in text)


def ticket_text(case: dict[str, Any], run: dict[str, Any]) -> dict[str, str]:
    """The exact ticket. Built by code from the report, never by a model call."""
    report = case["report"]

    def ai(text: Any) -> str:
        line = " ".join(printable(mask_secrets(str(text))).split())
        return (CHECK_MARK if _LINK_OR_COMMAND.search(line) else "") + line

    cause = f"{report['component'] or 'unknown'} / {report['failure_type'] or 'unknown'}"
    lines = [
        "Written by an AI from the job's logs. Check it before acting on it.", "",
        f"Job: {run['job_name']} ({run['environment']}), run {run['id']}, case {case['id']}",
        f"Cause: {cause}, confidence {report['confidence']}, outcome {report['outcome']}", 
        *([f"Where: {ai(report['location'])}"] if report.get("location") else []), "", "Findings:",
        *(f"- {ai(c['statement'])} (log lines {', '.join(map(str, c['evidence_line_ids']))})"
          for c in report["claims"]),
        "", "Proposed fix:", *(f"- {ai(step)}" for step in report["proposed_fix"]),
    ]
    body = "\n".join(lines)
    if len(body) > TICKET_MAX_CHARS:
        body = body[:TICKET_MAX_CHARS] + "\n[cut: the rest is in the case report]"
    return {"summary": f"[{case['severity']}] {run['job_name']}: {cause} (run {run['id']})", "body": body}


def build_actions(
    conn: psycopg.Connection, cfg: AppConfig, case: dict[str, Any], names: list[str]
) -> list[dict[str, Any]]:
    """The complete actions an approval will store; a worker does exactly this and nothing else."""
    if case["report"] is None:
        raise DecisionError(f"case {case['id']} has no report")
    run = conn.execute("SELECT * FROM ops.job_runs WHERE id = %s", (case["job_run_id"],)).fetchone()
    actions: list[dict[str, Any]] = []
    for name in dict.fromkeys(names):
        if name not in ACTION_NAMES:
            raise DecisionError(f"unknown action {name!r}; choose from {', '.join(ACTION_NAMES)}")
        action: dict[str, Any] = {"action": ACTION_NAMES[name]}
        if conn.execute(
            "SELECT 1 FROM agent.steps WHERE case_id = %s AND kind = 'action' "
            "AND status = 'completed' AND tool_name = %s", (case["id"], action["action"]),
        ).fetchone():
            raise DecisionError(f"{name} was already done for this case; leave it out")
        if name == "rerun":
            if run["job_name"] not in cfg.raw["ci"]["allowed_jobs"]:
                raise DecisionError(f"{run['job_name']} is not in [ci] allowed_jobs, so it cannot be re-run")
            action |= {"job": run["job_name"], "job_run_id": run["id"]}
        else:
            action |= ticket_text(case, run)
        actions.append(action)
    return actions


def _require_approver(cfg: AppConfig, who: str) -> None:
    if who not in {p["username"] for p in cfg.raw["people"]["approvers"]}:
        raise DecisionError(f"{who} is not in [people] approvers")


def _lock(conn: psycopg.Connection, case_id: int) -> dict[str, Any]:
    case = conn.execute("SELECT * FROM agent.cases WHERE id = %s FOR UPDATE", (case_id,)).fetchone()
    if case is None:
        raise DecisionError(f"there is no case {case_id}")
    return case


def decide(
    conn: psycopg.Connection, cfg: AppConfig, shown: dict[str, Any], approver: str, *,
    actions: list[dict[str, Any]] | None = None, component: str | None = None,
    failure_type: str | None = None, reject_reason: str | None = None, cause: str | None = None,
) -> str:
    """Record one decision about the case row `shown` to the person. Returns the new status.

    An approval or correction with a full diagnosis also becomes a past case (§10.5).
    """
    _require_approver(cfg, approver)
    said = clean(mask_secrets(reject_reason or cause or "")) or None
    if shown["report"] is None:
        raise DecisionError(f"case {shown['id']} has no report")
    report = shown["report"]
    diagnosis = (component or report["component"], failure_type or report["failure_type"])
    corrected = diagnosis != (report["component"], report["failure_type"])
    past = None
    if reject_reason is None and any(diagnosis):
        if not all(diagnosis):
            raise DecisionError("give both --component and --type; half a diagnosis cannot be learned from")
        if corrected and not (cause or "").strip():
            raise DecisionError("a correction needs the real cause in your own words (--cause): "
                                "later cases will be shown it")
        past = prepare_past_case(
            conn, cfg, shown, cause or " ".join(c["statement"] for c in report["claims"]), actions or [])
    case = _lock(conn, shown["id"])
    if case["status"] != "awaiting_approval":
        raise DecisionError(f"case {case['id']} is {case['status']}, not awaiting_approval")
    sha = report_sha256(shown["report"])
    if report_sha256(case["report"]) != sha:
        raise DecisionError("the report changed while you were reading it; look at it again")

    if reject_reason is not None:
        if not reject_reason.strip():
            raise DecisionError("a rejection needs a reason")
        decision, actions, component, failure_type = "reject", [], None, None
        forget_past_case(conn, case["id"])
    else:
        taxonomy = load_taxonomy(conn)
        for name, value in (("component", component), ("failure_type", failure_type)):
            if value is not None and value not in taxonomy[name]:
                raise DecisionError(f"{value!r} is not a known {name}: {', '.join(taxonomy[name])}")
        component, failure_type = diagnosis
        decision = "correct" if corrected else "approve"
        actions = actions or []
        if past is not None:
            store_past_case(conn, {**past, "component": component, "failure_type": failure_type,
                                   "severity": case["severity"], "confirmed_by": approver})

    approval = conn.execute(
        """
        INSERT INTO agent.approvals (case_id, decision, component, failure_type, approved_actions,
                                     reason, approver, report_sha256)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING id
        """,
        (case["id"], decision, component, failure_type, Jsonb(actions),
         said, approver, sha),
    ).fetchone()
    add_step(conn, cfg, case, "approval", output={
        "approval_id": approval["id"], "decision": decision, "approver": approver,
        "actions": [a["action"] for a in actions], "reason": said,
    })
    status = "acting" if actions else "done"
    conn.execute(
        "UPDATE agent.cases SET status = %s, updated_at = NOW() WHERE id = %s", (status, case["id"])
    )
    return status


def change_severity(
    conn: psycopg.Connection, cfg: AppConfig, case_id: int, level: str, approver: str, reason: str
) -> str:
    """Returns the old severity."""
    _require_approver(cfg, approver)
    if not reason.strip():
        raise DecisionError("a severity change needs a reason")
    case = _lock(conn, case_id)
    if case["severity"] == level:
        raise DecisionError(f"case {case_id} is already {level}")
    conn.execute(
        "UPDATE agent.cases SET severity = %s, updated_at = NOW() WHERE id = %s", (level, case_id)
    )
    record_severity(conn, case_id, case["severity"], level, "human", approver, reason)
    return case["severity"]
