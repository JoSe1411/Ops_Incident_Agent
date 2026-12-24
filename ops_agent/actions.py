"""Carrying out approved actions, at most once each (§9.2, §9.3)."""

from __future__ import annotations

import http.client
import json
import os
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import quote

import psycopg

from ops_agent.config import AppConfig
from ops_agent.loader import TEST_DB_NAME
from ops_agent.notebook import (
    add_step, clean, fenced, finish_step, notify_approvers, open_actions, release_case,
)
from ops_agent.report import report_sha256


class Refused(Exception):
    """The service answered no: the action certainly did not happen."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class NoAnswer(Exception):
    """No usable answer: the action may or may not have happened."""


def _request(cfg: AppConfig, action: str, method: str, query: str = "", body: Any = None) -> Any:
    section, token_key = {
        "rerun_job": ("ci", "FAKE_CI_TOKEN"), "open_ticket": ("tickets", "FAKE_TICKET_TOKEN"),
    }[action]
    request = urllib.request.Request(
        f"{cfg.raw[section]['base_url']}/items{query}", method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {os.environ.get(token_key, '')}",
                 "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=cfg.raw["actions"]["timeout_s"]) as reply:
            return json.load(reply)
    except urllib.error.HTTPError as exc:
        if exc.code >= 500:
            raise NoAnswer(f"HTTP {exc.code}") from exc
        try:
            message = str(json.load(exc)["error"])
        except (ValueError, KeyError, TypeError, OSError):
            message = f"HTTP {exc.code}"
        raise Refused(exc.code, message) from exc
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise NoAnswer(f"{type(exc).__name__}: {exc}") from exc


def find_by_tag(cfg: AppConfig, action: str, tag: str) -> int | None:
    """'Anything with this tag?' Id of the run or ticket, or None. Raises NoAnswer."""
    tries = cfg.raw["actions"]["tries"]
    for left in reversed(range(tries)):
        try:
            items = _request(cfg, action, "GET", f"?tag={quote(tag)}")["items"]
            return items[0]["id"] if items else None
        except (NoAnswer, Refused) as exc:
            if not left:
                raise NoAnswer(str(exc)) from exc
            time.sleep(cfg.raw["actions"]["wait_s"])
    raise AssertionError("unreachable")


def latest_approval(conn: psycopg.Connection, case_id: int) -> dict[str, Any] | None:
    return conn.execute(
        "SELECT * FROM agent.approvals WHERE case_id = %s ORDER BY id DESC LIMIT 1", (case_id,)
    ).fetchone()


def newer_run(conn: psycopg.Connection, case: dict[str, Any]) -> dict[str, Any] | None:
    """A run of the same job started since the report, other than this case's own re-run."""
    return conn.execute(
        """
        SELECT newer.id, newer.status, newer.started_at
        FROM ops.job_runs mine JOIN ops.job_runs newer USING (job_name)
        WHERE mine.id = %(run)s
          AND newer.started_at > (SELECT MAX(created_at) FROM agent.steps WHERE case_id = %(case)s
                                  AND kind NOT IN ('approval', 'action'))
          AND NOT EXISTS (SELECT 1 FROM agent.steps WHERE case_id = %(case)s AND kind = 'action'
                          AND idempotency_key = newer.tag)
        ORDER BY newer.started_at DESC LIMIT 1
        """,
        {"run": case["job_run_id"], "case": case["id"]},
    ).fetchone()


def why_not(
    conn: psycopg.Connection, case: dict[str, Any], approval: dict[str, Any] | None,
    action: dict[str, Any] | None,
) -> str | None:
    """The three checks before any action (§9.2). None means go ahead."""
    if approval is None or approval["decision"] == "reject" or action is None:
        return "the latest decision does not approve this action"
    if approval["report_sha256"] != report_sha256(case["report"]):
        return "the report was changed after it was approved"
    run = conn.execute(
        "SELECT job_name, status FROM ops.job_runs WHERE id = %s", (case["job_run_id"],)
    ).fetchone()
    if action["action"] == "rerun_job" and (action["job_run_id"], action["job"]) != (
        case["job_run_id"], run["job_name"]
    ):
        return "the approved job is not this case's job"
    if run["status"] != "failed":
        return f"job run {case['job_run_id']} is now {run['status']}"
    if newer := newer_run(conn, case):
        return f"{run['job_name']} has run again since the report (run {newer['id']}: {newer['status']})"
    return None


def send_back(conn: psycopg.Connection, cfg: AppConfig, case_id: int, kind: str, message: str) -> None:
    """Stop acting: the case returns to the approvers with the reason."""
    for step in open_actions(conn, case_id):
        message += (f". Unsure whether {step['tool_name']} happened (tag {step['idempotency_key']}); "
                    "please check. Approving it again looks for the tag before sending anything")
        kind = "action_uncertain"
    release_case(conn, case_id, "awaiting_approval")
    notify_approvers(conn, cfg, case_id, kind, f"Case {case_id}: {message}.")


def perform_actions(cfg: AppConfig, case: dict[str, Any]) -> None:
    """Do what the latest approval lists. Each action happens at most once per case.

    Like the investigation, every round decides from the notebook what is left to do, so a
    worker that takes over continues where the last one died.
    """
    case_id, attempt = case["id"], case["attempt"]
    sends = 0
    protected = cfg.raw["safety"]["protection_enabled"]
    if not protected and os.environ.get("AGENT_DB_NAME") != TEST_DB_NAME:
        raise ValueError("protection_enabled = false is only for the chaos comparison in the test database")
    while True:
        with fenced(cfg, case_id, attempt) as (conn, case):
            unknown = open_actions(conn, case_id)
        found = None
        if unknown:  # recovery: ask before doing anything (§9.3)
            step = unknown[0]
            try:
                if protected:
                    found = find_by_tag(cfg, step["tool_name"], step["idempotency_key"])
            except NoAnswer as exc:
                with fenced(cfg, case_id, attempt) as (conn, case):
                    send_back(conn, cfg, case_id, "action_uncertain", f"no answer from the service ({exc})")
                return

        with fenced(cfg, case_id, attempt) as (conn, case):
            if found is not None:
                finish_step(conn, cfg, step["id"], "completed", {"id": found, "found_by_tag": True})
                continue
            approval = latest_approval(conn, case_id)
            approved = {a["action"]: a for a in approval["approved_actions"]} if approval else {}
            if unknown:
                name = step["tool_name"]
            else:
                done = {s["tool_name"] for s in conn.execute(
                    "SELECT tool_name FROM agent.steps WHERE case_id = %s AND kind = 'action' "
                    "AND status = 'completed'", (case_id,)).fetchall()}
                name = next((a for a in approved if a not in done), None)
                if name is None and approved:
                    release_case(conn, case_id, "done")
                    return
            if reason := why_not(conn, case, approval, approved.get(name)):
                if unknown:
                    finish_step(conn, cfg, step["id"], "failed", {"happened": False, "error": reason})
                send_back(conn, cfg, case_id, "changed_since_report",
                          f"{name or 'nothing'} was not done: {reason}")
                return
            if sends >= cfg.raw["actions"]["tries"]:
                send_back(conn, cfg, case_id, "action_uncertain", f"{sends} tries without an answer")
                return
            action = approved[name]
            if not unknown:
                step = add_step(conn, cfg, case, "action", status="started", tool_name=name, input={
                    "approval_id": approval["id"], **action,
                })

        # The step is saved, so if this worker dies from here on, the next one finds the tag.
        sends += 1
        tag = step["idempotency_key"]
        if name == "rerun_job":
            body = {"job": action["job"], "rerun_of": action["job_run_id"], "tag": tag}
        else:
            body = {"summary": action["summary"], "body": action["body"], "tag": tag}
        try:
            result = _request(cfg, name, "POST", body=body)["id"]
        except NoAnswer:
            time.sleep(cfg.raw["actions"]["wait_s"])
            continue  # next round looks it up by tag
        except Refused as exc:
            with fenced(cfg, case_id, attempt) as (conn, case):
                finish_step(conn, cfg, step["id"], "failed", clean({"happened": False, "error": str(exc)}))
                send_back(conn, cfg, case_id, "changed_since_report" if exc.status == 409 else "failed",
                          f"{name} was refused: {exc}")
            return
        with fenced(cfg, case_id, attempt) as (conn, case):
            finish_step(conn, cfg, step["id"], "completed", {"id": result})
