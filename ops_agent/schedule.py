"""Reports waiting for a person: reminders, escalation, expiry (§12.2) and the tickets the system
opens for expired cases, with the flood limits (D22). No model call anywhere in here.
"""

from __future__ import annotations

from datetime import datetime, time, timedelta
from typing import Any

import psycopg

from ops_agent.actions import NoAnswer, Refused, _request, find_by_tag
from ops_agent.approval import ticket_text
from ops_agent.config import AppConfig
from ops_agent.db import get_connection
from ops_agent.notebook import add_step, finish_step, notify_approvers, release_case

TICKET_LOCK = 7_300_122  # advisory lock: one process at a time files the system's tickets

# What the approvers last heard about a case they have to decide on; the clock starts there.
CLOCK_START = """
    SELECT MAX(created_at) AS since FROM agent.notifications WHERE case_id = %s
    AND kind IN ('new_report', 'changed_since_report', 'action_uncertain', 'failed')
"""


def due_times(cfg: AppConfig, severity: str, since: datetime) -> dict[str, datetime]:
    """When to remind, escalate and expire. Working days are Monday to Friday, local time."""
    rules = cfg.raw["approval"]
    if severity in ("high", "critical"):
        return {
            "reminder": since + timedelta(minutes=rules["high_critical_remind_min"]),
            "escalation": since + timedelta(minutes=rules["high_critical_escalate_min"]),
            "expired": since + timedelta(hours=rules["high_critical_expire_hours"]),
        }
    start = since.astimezone().replace(tzinfo=None)  # wall-clock time, so 09:00 stays 09:00
    remind = datetime.combine(start.date(), time(rules["low_medium_remind_hour"]))
    while remind <= start or remind.weekday() > 4:
        remind += timedelta(days=1)
    escalate, days = start, rules["low_medium_escalate_working_days"]
    while days:
        escalate += timedelta(days=1)
        days -= escalate.weekday() < 5
    # Three days over a weekend could end before anyone was asked, hence the day after escalating.
    expire = max(start + timedelta(days=rules["low_medium_expire_days"]), escalate + timedelta(days=1))
    return {"reminder": remind.astimezone(), "escalation": escalate.astimezone(),
            "expired": expire.astimezone()}


def chase_approvals(cfg: AppConfig) -> list[str]:
    """Send each due reminder and escalation once; expire what nobody decided on in time."""
    done = []
    with get_connection(cfg) as conn:
        waiting = [c["id"] for c in conn.execute(
            "SELECT id FROM agent.cases WHERE status = 'awaiting_approval' ORDER BY id").fetchall()]
    for case_id in waiting:
        with get_connection(cfg) as conn:
            case = conn.execute(
                "SELECT *, NOW() AS now FROM agent.cases WHERE id = %s AND status = 'awaiting_approval' "
                "FOR UPDATE SKIP LOCKED", (case_id,)).fetchone()
            if case is None:  # being decided on right now
                continue
            since = conn.execute(CLOCK_START, (case_id,)).fetchone()["since"] or case["updated_at"]
            due = due_times(cfg, case["severity"], since)
            sent = {n["kind"] for n in conn.execute(
                "SELECT kind FROM agent.notifications WHERE case_id = %s AND created_at >= %s",
                (case_id, since)).fetchall()}
            about = f"Case {case_id} [{case['severity']}]"
            if case["now"] >= due["expired"]:
                release_case(conn, case_id, "expired")
                notify_approvers(conn, cfg, case_id, "expired", f"{about}: nobody decided in time. The "
                                 "system files a ticket with the report; nothing else runs.", escalate=True)
                done.append(f"{case_id} expired")
            elif case["now"] >= due["escalation"]:
                if "escalation" not in sent:
                    notify_approvers(conn, cfg, case_id, "escalation", f"{about}: still not decided. "
                                     f"Expires {due['expired']:%Y-%m-%d %H:%M}.", escalate=True)
                    done.append(f"{case_id} escalated")
            elif case["now"] >= due["reminder"] and "reminder" not in sent:
                notify_approvers(conn, cfg, case_id, "reminder", f"{about}: the report is waiting for "
                                 f"your decision. Escalates {due['escalation']:%Y-%m-%d %H:%M}.")
                done.append(f"{case_id} reminded")
    return done


def _line(case: dict[str, Any]) -> str:
    report = case["report"]
    return (f"- case {case['id']} [{case['severity']}] {case['job_name']}, run {case['job_run_id']}: "
            f"{report['component'] or 'unknown'} / {report['failure_type'] or 'unknown'} "
            f"({report['outcome']})")


def _plan(
    conn: psycopg.Connection, cfg: AppConfig, kind: str, cases: list[dict[str, Any]],
    ticket: int | None = None,
) -> None:
    """Write down one ticket (or an addition to `ticket`) before it is sent, so that a crash in
    between is found again. All its cases share the tag of the first one."""
    first = cases[0]
    text = ticket_text(first, {"id": first["job_run_id"], "job_name": first["job_name"],
                               "environment": first["environment"]})
    if kind == "summary":
        text = {"summary": f"{len(cases)} more expired cases without a ticket of their own",
                "body": "The hourly ticket limit was reached. These reports still need a person "
                        "(show <case id>):\n" + "\n".join(map(_line, cases))}
    elif len(cases) > 1:
        text["body"] += "\n\nAlso failing with the same error:\n" + "\n".join(map(_line, cases[1:]))
    tag = None
    for case in cases:
        step = add_step(conn, cfg, case, "action", status="started", tool_name="open_ticket", input={
            "system": kind, "ticket_tag": tag, "ticket": ticket, **(text if tag is None else {})})
        tag = tag or step["idempotency_key"]


def plan_tickets(conn: psycopg.Connection, cfg: AppConfig) -> None:
    """Decide which ticket each expired case goes into. Every one ends up in exactly one."""
    cases = conn.execute(
        """
        SELECT c.*, r.job_name, r.environment FROM agent.cases c JOIN ops.job_runs r ON r.id = c.job_run_id
        WHERE c.status = 'expired' AND NOT EXISTS (
            SELECT 1 FROM agent.steps s WHERE s.case_id = c.id AND s.tool_name = 'open_ticket'
            AND s.kind = 'action' AND s.status IN ('started', 'completed'))
        ORDER BY array_position(ARRAY['critical', 'high', 'medium', 'low'], c.severity), c.id
        FOR UPDATE OF c
        """).fetchall()
    groups: dict[str, list[dict[str, Any]]] = {}
    for case in cases:
        if case["severity"] == "critical":  # outside every limit
            _plan(conn, cfg, "critical", [case])
        else:
            groups.setdefault(case["signature_hash"] or f"case {case['id']}", []).append(case)

    room = cfg.raw["tickets"]["max_auto_per_hour"] - conn.execute(
        "SELECT COUNT(*) AS n FROM agent.steps WHERE kind = 'action' AND input->>'system' = 'single' "
        "AND input->>'ticket_tag' IS NULL AND created_at > NOW() - INTERVAL '1 hour'").fetchone()["n"]
    rest: list[dict[str, Any]] = []
    for signature, same in groups.items():
        # A summary ticket is about many errors, so later cases do not join it by signature.
        known = conn.execute(
            """
            SELECT s.output->'id' AS ticket FROM agent.steps s JOIN agent.cases c ON c.id = s.case_id
            WHERE c.signature_hash = %s AND s.kind = 'action' AND s.tool_name = 'open_ticket'
              AND COALESCE(s.input->>'system', '') <> 'summary'
              AND (s.status = 'completed' OR s.status = 'started' AND s.input->>'system' IS NOT NULL)
            ORDER BY s.status = 'completed' DESC, s.id DESC LIMIT 1
            """, (signature,)).fetchone()
        if known and known["ticket"] is None:
            continue  # its ticket has no number yet; next round
        if known:
            _plan(conn, cfg, "added", same, known["ticket"])
        elif room > 0:
            _plan(conn, cfg, "single", same)
            room -= 1
        else:
            rest += same
    if rest:
        # One summary per hour: cases that come later in that hour are added to it.
        summary = conn.execute(
            "SELECT output->'id' AS ticket FROM agent.steps WHERE kind = 'action' "
            "AND input->>'system' = 'summary' AND input->>'ticket' IS NULL AND status <> 'failed' "
            "AND created_at > NOW() - INTERVAL '1 hour' ORDER BY id DESC LIMIT 1").fetchone()
        if summary is None or summary["ticket"] is not None:
            _plan(conn, cfg, "summary", rest, summary["ticket"] if summary else None)


def file_tickets(cfg: AppConfig) -> list[str]:
    """Plan and send. What could not be sent stays planned and is tried again next round."""
    with get_connection(cfg) as conn:
        if not conn.execute("SELECT pg_try_advisory_lock(%s) AS got", (TICKET_LOCK,)).fetchone()["got"]:
            return []
        plan_tickets(conn, cfg)
        conn.commit()
        done, unsent = _send(conn, cfg)
    if unsent:
        raise RuntimeError(f"tickets not sent yet: {', '.join(unsent)}")
    return done


def _send(conn: psycopg.Connection, cfg: AppConfig) -> tuple[list[str], list[str]]:
    """Each ticket on its own: one that the service refuses must not hold up the others."""
    done, unsent = [], []
    steps = conn.execute(
        "SELECT * FROM agent.steps WHERE kind = 'action' AND status = 'started' "
        "AND input->>'system' IS NOT NULL ORDER BY id").fetchall()
    for step in steps:
        if step["input"]["ticket_tag"]:
            continue  # sent together with the first case of its ticket
        tag, request = step["idempotency_key"], step["input"]
        try:
            ticket = find_by_tag(cfg, "open_ticket", tag)  # an earlier try may have arrived
            result = {"id": ticket, "found_by_tag": True}
            if ticket is None:
                result = {"id": _request(cfg, "open_ticket", "POST", body={
                    "summary": request["summary"], "body": request["body"], "tag": tag,
                    "ticket": request["ticket"]})["id"]}
        except (NoAnswer, Refused):
            unsent.append(tag)
            continue
        for member in steps:
            if tag in (member["idempotency_key"], member["input"]["ticket_tag"]):
                finish_step(conn, cfg, member["id"], "completed", result)
        conn.commit()
        done.append(f"ticket {result['id']} ({request['system']})")
    return done, unsent
