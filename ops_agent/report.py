"""The final report: the submit_report tool, its validation, and the fallback report (§7.4)."""

from __future__ import annotations

import hashlib
import json
from typing import Any

import psycopg

from ops_agent.notebook import SEVERITIES
from ops_agent.tools import suggest_matches

SUBMIT_REPORT = "submit_report"
OUTCOMES = ("root_cause_found", "inconclusive")
CONFIDENCES = ("high", "medium", "low")
ACTIONS = ("rerun_job", "open_ticket")


def load_taxonomy(conn: psycopg.Connection) -> dict[str, list[str]]:
    taxonomy: dict[str, list[str]] = {"component": [], "failure_type": []}
    for row in conn.execute(
        "SELECT list_name, value FROM agent.taxonomy WHERE active ORDER BY list_name, value"
    ).fetchall():
        taxonomy[row["list_name"]].append(row["value"])
    return taxonomy


def report_tool(taxonomy: dict[str, list[str]]) -> dict[str, Any]:
    """Tool definition in the same neutral shape as tools.TOOL_DEFINITIONS."""
    line_ids = {
        "type": "array",
        "items": {"type": "integer"},
        "description": "Log line ids returned by the tools for this job run.",
    }
    text_list = {"type": "array", "items": {"type": "string"}}
    return {
        "name": SUBMIT_REPORT,
        "description": (
            "Submit the final report and end the investigation. Use outcome 'inconclusive' when "
            "the evidence does not prove a root cause; do not guess."
        ),
        "parameters": {
            "type": "object",
            "required": ["outcome", "confidence", "claims"],
            "properties": {
                "outcome": {"type": "string", "enum": list(OUTCOMES)},
                "component": {
                    "type": "string",
                    "enum": taxonomy["component"],
                    "description": "Service or layer where the root cause lives. Required when "
                    "the outcome is root_cause_found.",
                },
                "failure_type": {
                    "type": "string",
                    "enum": taxonomy["failure_type"],
                    "description": "What happened to it. Required when the outcome is "
                    "root_cause_found.",
                },
                "other_description": {
                    "type": "string",
                    "description": "Required when component or failure_type is 'other'.",
                },
                "location": {
                    "type": "string",
                    "description": "The one place that has to be fixed or looked at, when the logs "
                    "name it: a file path with its folders, or the id of a VM. Only that, no other words.",
                },
                "confidence": {"type": "string", "enum": list(CONFIDENCES)},
                "claims": {
                    "type": "array",
                    "description": "Each statement needs at least one log line that shows it.",
                    "items": {
                        "type": "object",
                        "required": ["statement", "evidence_line_ids"],
                        "properties": {
                            "statement": {"type": "string"},
                            "evidence_line_ids": line_ids,
                        },
                    },
                },
                "ruled_out": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["what", "why"],
                        "properties": {
                            "what": {"type": "string"},
                            "why": {"type": "string"},
                            "evidence_line_ids": line_ids,
                        },
                    },
                },
                "missing": {**text_list, "description": "What could not be checked."},
                "proposed_fix": {**text_list, "description": "Steps for a person to carry out."},
                "proposed_actions": {
                    "type": "array",
                    "items": {"type": "string", "enum": list(ACTIONS)},
                    "description": "Actions a person may approve. Nothing runs without approval.",
                },
                "suggested_severity": {
                    "type": "string",
                    "enum": list(SEVERITIES),
                    "description": "Only if it should be higher than the current severity.",
                },
            },
        },
    }


def _is_text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _check_objects(
    report: dict[str, Any], field: str, texts: tuple[str, ...], ids_required: bool,
    errors: list[str],
) -> list[int]:
    """Check a list of {texts..., evidence_line_ids}; return the cited ids."""
    cited: list[int] = []
    if not isinstance(report[field], list):
        errors.append(f"'{field}' must be a list of objects.")
        return cited
    for i, item in enumerate(report[field]):
        where = f"{field}[{i}]"
        if not isinstance(item, dict):
            errors.append(f"{where} must be an object.")
            continue
        if unknown := sorted(set(item) - {*texts, "evidence_line_ids"}):
            errors.append(f"{where} has unknown field(s): {', '.join(unknown)}.")
        errors += [f"{where}.{t} must be a non-empty string." for t in texts if not _is_text(item.get(t))]
        ids = item.get("evidence_line_ids", [])
        if not isinstance(ids, list) or any(type(x) is not int for x in ids):
            errors.append(f"{where}.evidence_line_ids must be a list of integers.")
        elif ids_required and not ids:
            errors.append(f"{where} must cite at least one log line id.")
        else:
            cited += ids
    return cited


def validate_report(
    conn: psycopg.Connection,
    job_run_id: int,
    severity: str,
    taxonomy: dict[str, list[str]],
    args: Any,
) -> tuple[dict[str, Any], list[str]]:
    """Return (report with every field present, errors). Wrong values are never corrected."""
    if not isinstance(args, dict):
        return {}, ["The report must be a JSON object."]
    report: dict[str, Any] = {
        "outcome": None, "component": None, "failure_type": None, "other_description": None,
        "location": None, "confidence": None, "claims": [], "ruled_out": [], "missing": [], "proposed_fix": [],
        "proposed_actions": [], "suggested_severity": None,
    }
    errors: list[str] = []
    for key in sorted(set(args) - set(report)):
        hint = suggest_matches(key, report)
        errors.append(f"Unknown field {key!r}. Suggestions: {', '.join(hint)}")
    report |= {k: v for k, v in args.items() if k in report and v is not None}

    def one_of(field: str, allowed: Any, required: bool) -> None:
        value = report[field]
        if value is None:
            if required:
                errors.append(f"'{field}' is required: one of {', '.join(allowed)}.")
        elif value not in allowed:
            errors.append(
                f"'{field}'={value!r} is not allowed. Suggestions: "
                f"{', '.join(suggest_matches(str(value), allowed) or allowed)}"
            )

    found = report["outcome"] == "root_cause_found"
    one_of("outcome", OUTCOMES, True)
    one_of("confidence", CONFIDENCES, True)
    one_of("component", taxonomy["component"], found)
    one_of("failure_type", taxonomy["failure_type"], found)
    one_of("suggested_severity", SEVERITIES, False)
    if report["other_description"] is not None and not _is_text(report["other_description"]):
        errors.append("'other_description' must be a non-empty string.")
    elif "other" in (report["component"], report["failure_type"]) and not report["other_description"]:
        errors.append("'other' needs 'other_description'.")
    place = report["location"]
    if place is not None and (not _is_text(place) or len(place.split()) != 1 or "," in place):
        errors.append("'location' must be one file path or one id, without other words.")
    if (
        report["suggested_severity"] in SEVERITIES
        and SEVERITIES.index(report["suggested_severity"]) <= SEVERITIES.index(severity)
    ):
        errors.append(f"'suggested_severity' may only be higher than the current one ({severity}).")

    for field in ("missing", "proposed_fix"):
        if not isinstance(report[field], list) or not all(_is_text(x) for x in report[field]):
            errors.append(f"'{field}' must be a list of non-empty strings.")
    actions = report["proposed_actions"]
    if not isinstance(actions, list) or any(a not in ACTIONS for a in actions):
        errors.append(f"'proposed_actions' may only contain: {', '.join(ACTIONS)}.")
    elif len(set(actions)) != len(actions):
        errors.append("'proposed_actions' lists the same action twice.")

    cited = _check_objects(report, "claims", ("statement",), True, errors)
    cited += _check_objects(report, "ruled_out", ("what", "why"), False, errors)
    if found and report["claims"] == []:
        errors.append("outcome 'root_cause_found' needs at least one claim.")
    if cited:
        known = {
            r["id"] for r in conn.execute(
                "SELECT id FROM ops.log_lines WHERE job_run_id = %s AND id = ANY(%s::numeric[])",
                (job_run_id, cited),
            ).fetchall()
        }
        if wrong := sorted(set(cited) - known):
            errors.append(
                f"These line ids are not log lines of this job run: {wrong[:20]}. "
                "Cite only ids returned by the tools."
            )
    return report, errors


def partial_report(steps: list[dict[str, Any]], why: str) -> dict[str, Any]:
    """Report built from the notebook when the model never delivered one (§7.2, §7.3)."""
    return {
        "outcome": "inconclusive", "component": None, "failure_type": None,
        "other_description": None, "location": None, "confidence": "low", "claims": [], "ruled_out": [],
        "missing": [why], "proposed_fix": [], "proposed_actions": [], "suggested_severity": None,
        "partial": True,
        "findings": [
            {
                "step": s["seq"],
                "tool": s["tool_name"],
                "arguments": s["input"]["arguments"],
                "line_ids": s["output"]["line_ids"],
            }
            for s in steps
            if s["kind"] == "tool_call" and s["status"] == "completed"
            and "repeat_of" not in s["output"]
        ],
    }


def report_sha256(report: dict[str, Any]) -> str:
    """Fingerprint of the exact report a person approved (D20)."""
    return hashlib.sha256(json.dumps(report, sort_keys=True).encode()).hexdigest()
