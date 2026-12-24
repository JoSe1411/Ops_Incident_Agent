"""What a person reads before deciding (§11.2, §12.1). Reads only."""

from __future__ import annotations

import json
from typing import Any

import psycopg

from ops_agent.approval import printable
from ops_agent.kube_agent import PLAYBOOK, facts, fix_state, request_text
from ops_agent.notebook import load_steps
from ops_agent.second_reader import warnings

_MARKERS = {"human": "[human]", "agent": "[agent]", "rule": "[rule]", "past_case": "[past case]"}


def cases_text(conn: psycopg.Connection, status: str | None) -> str:
    rows = conn.execute(
        """
        SELECT c.*, r.job_name, date_trunc('minute', NOW() - c.created_at) AS age
        FROM agent.cases c JOIN ops.job_runs r ON r.id = c.job_run_id
        WHERE %(status)s::text IS NULL OR c.status = %(status)s
        ORDER BY c.id
        """,
        {"status": status},
    ).fetchall()
    lines = [f"{'CASE':>5}  {'STATUS':<18} {'SEVERITY':<9} {'AGE':<17} {'OUTCOME':<17} JOB"]
    lines += [
        f"{r['id']:>5}  {r['status']:<18} {r['severity']:<9} {str(r['age']):<17} "
        f"{r['outcome'] or '-':<17} {r['job_name']}" for r in rows
    ]
    return "\n".join(lines) if rows else "No cases."


def _kube_text(case: dict[str, Any], steps: list[dict[str, Any]]) -> list[str]:
    about, report = facts(steps), case["report"]
    out = [f"Case {case['id']}: {case['status']}, severity {case['severity']}",
           f"Problem: {about['description']} (namespace {about['namespace']})",
           f"Steps used: {case['steps_used']} of {case['max_steps']}"]
    out += [f"Also failing: {text}" for s in steps if s["kind"] == "system_note"
            for text in s["output"].get("also_failing", {}).values()]
    if (state := fix_state(steps)) == "approved" and report and report["fix"]:
        out.append(f"Approved, waiting for a person to apply the fix. Then run: ops-agent applied {case['id']}")
    elif state == "worked":
        out.append("Closed: the fix was applied and its check passed.")
    if case["status"] == "queued" and any("reopened" in s["output"] for s in steps if s["kind"] == "system_note"):
        out.append(f"Sent back to the agent; the report below is the old one. Run: ops-agent investigate {case['id']}")
    if flagged := [f"step {s['seq']} line {n}" for s in steps if s["tool_name"] == "kubectl"
                   for n in s["output"].get("suspicious", [])]:
        out.append(f"WARNING: cluster output that reads like instructions to the agent: {', '.join(flagged)}")
    if report is None:
        return [*out, "", "No report yet."]
    out += ["", f"Outcome: {report['outcome']}, confidence {report['confidence']}"
                + (" (partial: the investigation was cut short)" if report.get("partial") else "")]
    if report["cause"]:
        guess = "" if report["outcome"] == "root_cause_found" else " (not proven)"
        out += [f"Object: {report['object'] or '-'}", f"Cause{guess}: {report['cause']}"]
    out += ["", "Evidence (the quoted lines are copied from the saved output, not written by the AI):"]
    for claim in report["claims"]:
        out.append(f"- {claim['statement']}")
        out += [f"    step {e['step']} line {e['line']}, read {e['read_at']}, {e['request']}"
                f"\n      > {e['text'].strip()}" for e in claim["evidence"]]
    out += [f"- read at step {f['step']}: {f['request']}" for f in report["findings"]]
    for title, items in (("Ruled out", [f"{r['what']}: {r['why']}" for r in report["ruled_out"]]),
                         ("Missing", report["missing"])):
        out += ["", f"{title}:", *(f"- {i}" for i in items or ["none"])]
    if fix := report["fix"]:
        check = fix["success_check"]
        out += ["", "Proposed fix (AI-written, check before running; the agent never runs it):",
                fix["yaml_diff"], f"Apply:    {fix['patch_command']}", f"Rollback: {fix['rollback_command']}",
                f"It worked if: {check['verb']} {check['kind']} {check.get('name', '')}"
                + (f" shows {check['contains']!r}" if check.get("contains") else "")
                + (f" no longer shows {check['not_contains']!r}" if check.get("not_contains") else "")]
    return out


def case_text(conn: psycopg.Connection, case: dict[str, Any]) -> str:
    run = conn.execute("SELECT * FROM ops.job_runs WHERE id = %s", (case["job_run_id"],)).fetchone()
    out = [f"Case {case['id']}: {case['status']}, severity {case['severity']}",
           f"Job: {run['job_name']} ({run['environment']}), run {run['id']}, "
           f"failed task: {run['failed_task'] or '-'}"]

    suspicious = [r["id"] for r in conn.execute(
        "SELECT id FROM ops.log_lines WHERE job_run_id = %s AND suspicious ORDER BY id", (run["id"],)
    ).fetchall()]
    steps = load_steps(conn, case["id"])
    if run["playbook"] == PLAYBOOK:
        return printable("\n".join(_kube_text(case, steps)))
    if notes := warnings(suspicious, steps):
        out += ["", *notes]

    report = case["report"]
    if report is None:
        out += ["", "No report yet."]
    else:
        out += ["", f"Outcome: {report['outcome']}"
                    + (" (partial: the investigation was cut short)" if report.get("partial") else ""),
                f"Cause: {report['component']} / {report['failure_type']}, confidence {report['confidence']}"]
        if report.get("other_description"):
            out.append(f"Described as: {report['other_description']}")
        if report.get("location"):
            out.append(f"Where: {report['location']}")
        out += ["", "Claims, each with the log lines it cites:"]
        for claim in report["claims"]:
            out.append(f"- {claim['statement']}")
            for line in conn.execute(
                "SELECT * FROM ops.log_lines WHERE id = ANY(%s) AND job_run_id = %s ORDER BY id",
                (claim["evidence_line_ids"], run["id"]),
            ).fetchall():
                out.append(f"    {line['id']} {line['ts']:%H:%M:%S} {line['host']} {line['source']} "
                           f"{line['level']}: {line['message']}")
        for title, items in (
            ("Ruled out", [f"{r['what']}: {r['why']}" for r in report["ruled_out"]]),
            ("Missing", report["missing"]),
            ("Proposed fix (AI-written, check before running)", report["proposed_fix"]),
            ("Proposed actions", report["proposed_actions"]),
        ):
            out += ["", f"{title}:", *(f"- {i}" for i in items or ["none"])]

    out += ["", "Severity history:"]
    for s in conn.execute(
        "SELECT * FROM agent.severity_changes WHERE case_id = %s ORDER BY id", (case["id"],)
    ).fetchall():
        out.append(f"- {_MARKERS[s['changed_by_type']]} {s['old_severity'] or 'new'} -> "
                   f"{s['new_severity']} by {s['changed_by']}: {s['reason']}")
    models = [f"{s['seq']}: {s['model']}" for s in steps if s["model"]]
    out += ["", f"Models used (step: model): {', '.join(models) or 'none'}"]
    actions = [f"- {s['tool_name']} {s['status']} (tag {s['idempotency_key']}): {json.dumps(s['output'])}"
               for s in steps if s["kind"] == "action"]
    if actions:
        out += ["", "Actions taken:", *actions]
    return printable("\n".join(out))


def steps_text(conn: psycopg.Connection, case_id: int) -> str:
    out = []
    for s in load_steps(conn, case_id):
        out.append(f"#{s['seq']} {s['created_at']:%Y-%m-%d %H:%M:%S} attempt {s['attempt']} {s['kind']} "
                   f"{s['tool_name'] or ''} {s['status']}" + (f" [{s['model']}]" if s["model"] else ""))
        for column in ("input", "output"):
            if s[column] is not None:
                out.append(f"  {column}: {json.dumps(s[column], ensure_ascii=False)}")
    return printable("\n".join(out))
