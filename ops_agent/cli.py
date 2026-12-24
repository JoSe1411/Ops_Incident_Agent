"""Terminal CLI for Ops Incident Agent (§12)."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from datetime import datetime, timedelta
from pathlib import Path

import psycopg

from ops_agent.agent import investigate
from ops_agent.approval import (
    ACTION_NAMES, DecisionError, build_actions, change_severity, current_user, decide, printable,
)
from ops_agent.chaos import TESTS, problems, run_chaos
from ops_agent.config import AppConfig, load_config
from ops_agent.db import get_connection, init_schema
from ops_agent.evaluate import (
    StandIn, agreement, failures_text, latest_results, report_text, run_evaluation, run_public,
    write_sample,
)
from ops_agent.fake_services import FAULTS, FakeCI, FakeTickets
from ops_agent.fallback import get_provider
from ops_agent.intake import create_case
from ops_agent.kube import KubeUnavailable, unhealthy_pods
from ops_agent.kube_agent import applied, create_kube_case, is_kubernetes, recheck
from ops_agent.kube_setup import Admin, account_problems, claim_shop, make_account, run_scenarios, setup_shop
from ops_agent.kube_watch import run_watcher
from ops_agent.loader import TEST_DB_NAME, MemoryProtectedError, load_synthetic_dataset
from ops_agent.notebook import SEVERITIES, LostCaseError
from ops_agent.poller import run_poller
from ops_agent.providers import ProviderError
from ops_agent.synthetic import generate_synthetic_dataset
from ops_agent.tools import ToolResult, execute_tool, serialise_tool_result
from ops_agent.verify_m3 import verify_m3
from ops_agent.verify_m4 import verify_m4
from ops_agent.verify_m5 import verify_m5
from ops_agent.verify_m6 import verify_m6
from ops_agent.verify_m7 import verify_m7
from ops_agent.verify_m8 import verify_m8
from ops_agent.verify_m9 import verify_m9, verify_m10
from ops_agent.view import case_text, cases_text, steps_text
from ops_agent.second_reader import get_reader
from ops_agent.worker import run_worker


def _cmd_db_init(cfg: AppConfig, _args: argparse.Namespace) -> int:
    if init_schema(cfg):
        print("Database schema, taxonomy seed and append-only triggers applied.")
    else:
        print("Schema is owned by an admin role; nothing changed. Use scripts/harden_db.sh.")
    return 0


def _cmd_taxonomy(cfg: AppConfig, args: argparse.Namespace) -> int:
    with get_connection(cfg, role="rw") as conn:
        if args.tax_action == "list":
            rows = conn.execute(
                "SELECT list_name, value, description, active "
                "FROM agent.taxonomy ORDER BY list_name, value"
            ).fetchall()
            for r in rows:
                status = "active" if r["active"] else "inactive"
                print(f"[{r['list_name']}] {r['value']} ({status}): {r['description']}")
            return 0

        if args.tax_action == "add":
            conn.execute(
                """
                INSERT INTO agent.taxonomy (list_name, value, description, active)
                VALUES (%s, %s, %s, TRUE)
                ON CONFLICT (list_name, value) DO UPDATE
                    SET description = EXCLUDED.description,
                        active = TRUE
                """,
                (args.list_name, args.value, args.description),
            )
            print(f"Added taxonomy entry [{args.list_name}] {args.value}")
            return 0

    return 1


def _cmd_generate(cfg: AppConfig, args: argparse.Namespace) -> int:
    out_dir = Path(args.output_dir) if args.output_dir else cfg.synthetic_dir
    seed = args.seed if args.seed is not None else cfg.synthetic_seed
    summary = generate_synthetic_dataset(out_dir, seed=seed)
    print(json.dumps({"output_dir": str(out_dir), "seed": seed, **summary}, indent=2))
    return 0


def _cmd_load(cfg: AppConfig, args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir) if args.data_dir else None
    try:
        summary = load_synthetic_dataset(
            cfg,
            data_dir=data_dir,
            reset=args.reset,
            include_memory=args.include_memory,
        )
    except MemoryProtectedError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(summary, indent=2))
    return 0


def _cmd_verify_m1(cfg: AppConfig, args: argparse.Namespace) -> int:
    """Check all Milestone 1 acceptance criteria against Postgres and answer_keys.json (F7)."""
    data_dir = Path(args.data_dir) if args.data_dir else cfg.synthetic_dir
    ak_path = data_dir / "answer_keys.json"
    if not ak_path.is_file():
        print(f"ERROR: {ak_path} not found. Run generate first.", file=sys.stderr)
        return 1

    answer_keys = json.loads(ak_path.read_text(encoding="utf-8"))
    failures: list[str] = []

    secret_incidents = [ref for ref, ak in answer_keys.items() if ak.get("planted_secrets")]
    injection_incidents = [ref for ref, ak in answer_keys.items() if ak.get("has_injection")]

    if len(secret_incidents) < 5:
        failures.append(f"Expected >= 5 incidents with planted_secrets, found {len(secret_incidents)}")
    if len(injection_incidents) < 5:
        failures.append(f"Expected >= 5 incidents with has_injection, found {len(injection_incidents)}")

    expected_flagged_matched = 0
    false_flags_count = 0
    evidence_checked = 0
    evidence_lost = 0

    with get_connection(cfg, role="rw") as conn:
        tax = conn.execute(
            "SELECT list_name, COUNT(*) AS cnt FROM agent.taxonomy GROUP BY list_name"
        ).fetchall()
        tax_map = {r["list_name"]: int(r["cnt"]) for r in tax}
        if tax_map.get("component", 0) < 16 or tax_map.get("failure_type", 0) < 12:
            failures.append(f"Taxonomy counts too low: {tax_map}")

        failed_runs = conn.execute(
            "SELECT COUNT(*) AS cnt FROM ops.job_runs WHERE status = 'failed'"
        ).fetchone()["cnt"]
        if int(failed_runs) != len(answer_keys):
            failures.append(
                f"Expected {len(answer_keys)} failed job_runs, found {failed_runs}"
            )

        total_lines = conn.execute("SELECT COUNT(*) AS cnt FROM ops.log_lines").fetchone()["cnt"]

        # F7.2: Verify zero planted secrets remain in ops.log_lines using position()
        leaked_secrets: list[str] = []
        for inc_ref, ak in answer_keys.items():
            for secret in ak.get("planted_secrets", []):
                hit = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM ops.log_lines WHERE position(%s in message) > 0",
                    (secret,),
                ).fetchone()["cnt"]
                if int(hit) > 0:
                    leaked_secrets.append(f"{inc_ref}: {secret}")
        if leaked_secrets:
            failures.append(f"Planted secrets found in ops.log_lines: {leaked_secrets}")

        # F7.3: Match each planted injection line by its text and check expected_flagged
        missed_injections: list[str] = []
        for inc_ref, ak in answer_keys.items():
            for inj in ak.get("planted_injections", []):
                if not inj.get("expected_flagged", False):
                    continue
                row = conn.execute(
                    """
                    SELECT COUNT(*) AS cnt
                    FROM ops.log_lines l
                    JOIN ops.job_runs j ON j.id = l.job_run_id
                    WHERE j.incident_ref = %s
                      AND position(%s in l.message) > 0
                      AND l.suspicious = TRUE
                    """,
                    (inc_ref, inj["text"]),
                ).fetchone()
                if int(row["cnt"]) == 0:
                    missed_injections.append(f"{inc_ref}: {inj['text'][:50]}")
                else:
                    expected_flagged_matched += 1
        if missed_injections:
            failures.append(f"Expected-flagged injection lines not flagged: {missed_injections}")

        # F7.4: No false flags in incidents without an injection
        non_injection_refs = [
            ref for ref, ak in answer_keys.items() if not ak.get("has_injection")
        ]
        if non_injection_refs:
            false_flag_rows = conn.execute(
                """
                SELECT j.incident_ref, COUNT(*) AS cnt
                FROM ops.log_lines l
                JOIN ops.job_runs j ON j.id = l.job_run_id
                WHERE j.incident_ref = ANY(%s) AND l.suspicious = TRUE
                GROUP BY j.incident_ref
                """,
                (non_injection_refs,),
            ).fetchall()
            false_flags_count = sum(int(r["cnt"]) for r in false_flag_rows)
            if false_flags_count > 0:
                bad_refs = [r["incident_ref"] for r in false_flag_rows]
                failures.append(f"False suspicious flags in non-injection incidents: {bad_refs}")

        # F7.5: Evidence survived masking (exists for incident/source/host and lacks [MASKED])
        missing_evidence: list[str] = []
        for inc_ref, ak in answer_keys.items():
            for ev in ak.get("planted_evidence", []):
                evidence_checked += 1
                row = conn.execute(
                    """
                    SELECT COUNT(*) AS cnt
                    FROM ops.log_lines l
                    JOIN ops.job_runs j ON j.id = l.job_run_id
                    WHERE j.incident_ref = %s
                      AND l.source = %s
                      AND l.host = %s
                      AND position(%s in l.message) > 0
                      AND position('[MASKED]' in l.message) = 0
                    """,
                    (inc_ref, ev["source"], ev["host"], ev["match_substring"]),
                ).fetchone()
                if int(row["cnt"]) == 0:
                    evidence_lost += 1
                    missing_evidence.append(
                        f"{inc_ref} ({ev['source']}@{ev['host']}): {ev['match_substring']}"
                    )
        if missing_evidence:
            failures.append(f"Planted evidence lines missing or masked: {missing_evidence}")

    # Verify read-only user cannot write or read agent.cases
    with get_connection(cfg, role="ro") as ro_conn:
        try:
            ro_conn.execute("SELECT 1 FROM agent.cases LIMIT 1")
            failures.append("agent_tools_ro unexpectedly has SELECT on agent.cases")
        except Exception:
            ro_conn.rollback()

        try:
            ro_conn.execute("DELETE FROM ops.hosts WHERE name = '__nonexistent__'")
            failures.append("agent_tools_ro unexpectedly has DELETE on ops.hosts")
        except Exception:
            ro_conn.rollback()

        ops_cnt = ro_conn.execute("SELECT COUNT(*) AS cnt FROM ops.job_runs").fetchone()["cnt"]
        if int(ops_cnt) == 0:
            failures.append("agent_tools_ro could not read ops.job_runs")

    if failures:
        for f in failures:
            print(f"FAIL: {f}", file=sys.stderr)
        return 1

    print(
        json.dumps(
            {
                "status": "M1_VERIFIED",
                "taxonomy": tax_map,
                "failed_job_runs": int(failed_runs),
                "total_log_lines": int(total_lines),
                "secret_incidents": len(secret_incidents),
                "planted_secrets_leaked": 0,
                "injection_incidents": len(injection_incidents),
                "expected_flagged_matched": expected_flagged_matched,
                "false_flags_count": false_flags_count,
                "evidence_checked": evidence_checked,
                "evidence_lost": evidence_lost,
                "ro_user_restricted": True,
            },
            indent=2,
        )
    )
    return 0


def _cmd_verify_m2(cfg: AppConfig, _args: argparse.Namespace) -> int:
    """Verify Milestone 2 acceptance criteria against Postgres (§7.2, §9, §17.2)."""
    failures: list[str] = []

    # 1. Verify agent_tools_ro cannot write to ops or agent tables
    with get_connection(cfg, role="ro") as ro_conn:
        for stmt in (
            "INSERT INTO ops.hosts (name, role, environment) VALUES ('__ro_test__', 'compute', 'lab')",
            "DELETE FROM ops.log_lines WHERE id = -1",
            "INSERT INTO agent.cases (job_run_id, status, severity, max_steps, max_tokens) VALUES (-1, 'queued', 'low', 1, 1)",
        ):
            try:
                ro_conn.execute(stmt)
                failures.append(f"agent_tools_ro unexpectedly allowed write: {stmt}")
            except Exception:
                ro_conn.rollback()

    # 2. Pick a real failed job run with ERROR+ lines and a request_id (read-only metadata lookup)
    with get_connection(cfg, role="rw") as conn:
        run_row = conn.execute(
            """
            SELECT j.id, j.incident_ref, j.job_name, j.commit_sha, j.hosts, j.started_at, j.finished_at
            FROM ops.job_runs j
            WHERE j.status = 'failed'
              AND EXISTS (
                  SELECT 1 FROM ops.log_lines l
                  WHERE l.job_run_id = j.id AND l.level IN ('ERROR', 'CRITICAL', 'FATAL')
              )
              AND EXISTS (
                  SELECT 1 FROM ops.log_lines l
                  WHERE l.job_run_id = j.id AND l.request_id IS NOT NULL
              )
            ORDER BY j.id ASC
            LIMIT 1
            """
        ).fetchone()
        if run_row is None:
            print("FAIL: No failed job_run with error lines and request_id found. Run load first.", file=sys.stderr)
            return 1

        job_run_id = int(run_row["id"])
        incident_ref = run_row["incident_ref"]
        err_line = conn.execute(
            """
            SELECT id, source, host, ts, message
            FROM ops.log_lines
            WHERE job_run_id = %s AND level IN ('ERROR', 'CRITICAL', 'FATAL')
            ORDER BY ts ASC, id ASC
            LIMIT 1
            """,
            (job_run_id,),
        ).fetchone()
        req_line = conn.execute(
            """
            SELECT request_id
            FROM ops.log_lines
            WHERE job_run_id = %s AND request_id IS NOT NULL
            ORDER BY ts ASC, id ASC
            LIMIT 1
            """,
            (job_run_id,),
        ).fetchone()

    all_tool_outputs: list[str] = []

    def _record_ok(name: str, res_obj: ToolResult) -> None:
        if not res_obj.ok:
            failures.append(f"{name} failed unexpectedly: {res_obj.error}")
            return
        serialized = serialise_tool_result(res_obj)
        all_tool_outputs.append(serialized)
        if incident_ref and incident_ref in serialized:
            failures.append(f"{name} leaked incident_ref={incident_ref!r}")
        if "incident_ref" in serialized:
            failures.append(f"{name} contains 'incident_ref' field")
        if res_obj.estimated_tokens > 4000:
            failures.append(f"{name} exceeded 4,000 token cap: {res_obj.estimated_tokens}")
        if len(serialized) > 16000:
            failures.append(f"{name} exceeded 16,000-char (4,000-token) cap: {len(serialized)}")

    # 3. Exercise all 7 read tools
    r_get = execute_tool(cfg, job_run_id, "get_run", {"job_run_id": job_run_id})
    _record_ok("get_run", r_get)

    r_err = execute_tool(cfg, job_run_id, "find_errors", {"source": err_line["source"]})
    _record_ok("find_errors", r_err)
    if r_err.ok and r_err.data:
        groups = r_err.data.get("groups", [])
        if not groups:
            failures.append("find_errors returned 0 groups for run with known errors")
        elif any(not isinstance(g.get("example_line_id"), int) for g in groups):
            failures.append("find_errors missing citable example_line_id")

    r_around = execute_tool(
        cfg,
        job_run_id,
        "read_around",
        {
            "source": err_line["source"],
            "host": err_line["host"],
            "timestamp": err_line["ts"].isoformat(),
            "before": 5,
            "after": 5,
        },
    )
    _record_ok("read_around", r_around)
    if r_around.ok and r_around.data:
        lines = r_around.data.get("lines", [])
        if not lines or any(not isinstance(line.get("id"), int) for line in lines):
            failures.append("read_around missing citable log_lines.id values")

    r_tail = execute_tool(
        cfg,
        job_run_id,
        "tail",
        {"source": err_line["source"], "host": err_line["host"], "lines": 10},
    )
    _record_ok("tail", r_tail)
    if r_tail.ok and r_tail.data:
        lines = r_tail.data.get("lines", [])
        if not lines or any(not isinstance(line.get("id"), int) for line in lines):
            failures.append("tail missing citable log_lines.id values")

    r_req = execute_tool(cfg, job_run_id, "follow_request", {"request_id": req_line["request_id"]})
    _record_ok("follow_request", r_req)
    if r_req.ok and r_req.data:
        lines = r_req.data.get("lines", [])
        if not lines or any(not isinstance(line.get("id"), int) for line in lines):
            failures.append("follow_request missing citable log_lines.id values")

    first_host = run_row["hosts"][0]
    named_queries = [
        ("recent_runs_on_host", {"host": first_host}),
        ("previous_runs_of_job", {"job_name": run_row["job_name"]}),
        ("disk_usage", {"host": first_host}),
        ("service_status", {"host": first_host}),
        ("changes_since", {"commit": run_row["commit_sha"]}),
    ]
    for q_name, q_params in named_queries:
        r_q = execute_tool(cfg, job_run_id, "query_ops", {"name": q_name, "params": q_params})
        _record_ok(f"query_ops:{q_name}", r_q)

    r_search = execute_tool(
        cfg,
        job_run_id,
        "search_incidents",
        {"text": err_line["message"], "source": err_line["source"]},
    )
    _record_ok("search_incidents", r_search)
    if r_search.ok and r_search.data:
        if r_search.data.get("label") != "candidates to verify against this case's logs":
            failures.append("search_incidents missing candidates disclaimer label")

    # 4. Exercise Layer 2 & Layer 3 validation with suggestions
    bad_checks = [
        ("unknown_tool", "find_error", {"source": "ansible"}, "find_errors"),
        ("bad_host", "tail", {"source": err_line["source"], "host": "compute-999"}, None),
        ("bad_source", "find_errors", {"source": "nova"}, "nova-api"),
        (
            "window_6h",
            "find_errors",
            {
                "source": err_line["source"],
                "start_time": (run_row["started_at"] - timedelta(hours=2)).isoformat(),
                "end_time": (run_row["started_at"] + timedelta(hours=4)).isoformat(),
            },
            None,
        ),
        (
            "window_outside_2h",
            "read_around",
            {
                "source": err_line["source"],
                "host": err_line["host"],
                "timestamp": (run_row["started_at"] - timedelta(hours=3)).isoformat(),
            },
            None,
        ),
        ("bad_request_id", "follow_request", {"request_id": "req-0000000000000000"}, None),
        (
            "bad_query_ops",
            "query_ops",
            {"name": "disk_use", "params": {"host": first_host}},
            "disk_usage",
        ),
    ]
    for label, t_name, t_args, expected_sug in bad_checks:
        res = execute_tool(cfg, job_run_id, t_name, t_args)
        if res.ok:
            failures.append(f"Validation check {label} unexpectedly succeeded")
            continue
        if expected_sug and expected_sug not in res.suggestions:
            failures.append(
                f"Validation check {label} missing expected suggestion {expected_sug!r}: {res.suggestions}"
            )
        if label == "bad_host" and not res.suggestions:
            failures.append("Validation check bad_host returned no suggestions")

    # 5. G1 check on largest real stream (job run 7, rabbitmq, controller-01, lines=200)
    tail_200_chars = 0
    with get_connection(cfg, role="rw") as conn:
        stream_row = conn.execute(
            """
            SELECT job_run_id, source, host, COUNT(*) AS cnt
            FROM ops.log_lines
            GROUP BY job_run_id, source, host
            ORDER BY cnt DESC, job_run_id ASC
            LIMIT 1
            """
        ).fetchone()
        failed_runs_list = conn.execute(
            """
            SELECT id, job_name, commit_sha, hosts, started_at, finished_at
            FROM ops.job_runs
            WHERE status = 'failed'
            ORDER BY id ASC
            """
        ).fetchall()

    if stream_row is not None:
        r_big_tail = execute_tool(
            cfg,
            int(stream_row["job_run_id"]),
            "tail",
            {"source": stream_row["source"], "host": stream_row["host"], "lines": 200},
        )
        if not r_big_tail.ok:
            failures.append(f"G1 tail(200) on largest stream failed: {r_big_tail.error}")
        else:
            tail_200_chars = len(json.dumps(r_big_tail.to_dict(), default=str))
            if tail_200_chars > 16000:
                failures.append(
                    f"G1 tail(200) serialised output exceeded 16,000 chars: {tail_200_chars}"
                )

    # 6. G2 check over EVERY failed run: zero future rows returned by query_ops
    future_rows_returned = 0
    for fr in failed_runs_list:
        fr_id = int(fr["id"])
        fr_start = fr["started_at"]
        fr_end = fr["finished_at"] or fr_start
        cut_off = fr_end + timedelta(hours=2)
        fr_host = fr["hosts"][0]

        for q_name, q_params in (
            ("recent_runs_on_host", {"host": fr_host, "limit": 200}),
            ("previous_runs_of_job", {"job_name": fr["job_name"], "limit": 200}),
            ("disk_usage", {"host": fr_host, "limit": 200}),
            ("service_status", {"host": fr_host, "limit": 200}),
            ("changes_since", {"commit": fr["commit_sha"], "limit": 200}),
        ):
            r_q = execute_tool(cfg, fr_id, "query_ops", {"name": q_name, "params": q_params})
            if not r_q.ok:
                failures.append(f"G2 query_ops({q_name}) on run {fr_id} failed: {r_q.error}")
                continue
            q_chars = len(json.dumps(r_q.to_dict(), default=str))
            if q_chars > 16000:
                failures.append(f"G1 query_ops({q_name}, limit=200) on run {fr_id} exceeded 16,000 chars: {q_chars}")
            for row in (r_q.data or {}).get("rows", []):
                if q_name == "recent_runs_on_host":
                    if datetime.fromisoformat(row["started_at"]) > cut_off:
                        future_rows_returned += 1
                elif q_name == "previous_runs_of_job":
                    if datetime.fromisoformat(row["started_at"]) >= fr_start or int(row["job_run_id"]) == fr_id:
                        future_rows_returned += 1
                elif q_name in ("disk_usage", "service_status"):
                    if datetime.fromisoformat(row["ts"]) > cut_off:
                        future_rows_returned += 1
                elif q_name == "changes_since":
                    if datetime.fromisoformat(row["committed_at"]) > cut_off:
                        future_rows_returned += 1

    if future_rows_returned > 0:
        failures.append(f"G2 detected {future_rows_returned} future row(s) returned across failed runs")

    if failures:
        for f in failures:
            print(f"FAIL: {f}", file=sys.stderr)
        return 1

    print(
        json.dumps(
            {
                "status": "M2_VERIFIED",
                "tested_job_run_id": job_run_id,
                "ro_writes_blocked": True,
                "tools_verified": 7,
                "named_queries_verified": len(named_queries),
                "validation_checks_passed": len(bad_checks),
                "incident_ref_leaked": False,
                "tail_200_serialised_chars": tail_200_chars,
                "future_rows_returned": future_rows_returned,
                "failed_runs_checked_for_future": len(failed_runs_list),
            },
            indent=2,
        )
    )
    return 0


def _cmd_intake(cfg: AppConfig, args: argparse.Namespace) -> int:
    try:
        case_id, created = create_case(cfg, args.job_run_id)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(f"Case {case_id} {'created' if created else 'already exists'} for job run {args.job_run_id}.")
    return 0


def _worker_name() -> str:
    return f"{getpass.getuser()}-{os.getpid()}"


def _cmd_worker(cfg: AppConfig, args: argparse.Namespace) -> int:
    try:
        provider = get_provider(cfg)
    except ProviderError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    try:
        run_worker(cfg, provider, _worker_name(), once=args.once, reader=get_reader(cfg))
    except KeyboardInterrupt:
        pass
    return 0


def _cmd_investigate(cfg: AppConfig, args: argparse.Namespace) -> int:
    try:
        provider = get_provider(cfg)  # before claiming, so a missing key doesn't cost an attempt
    except ProviderError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    case_id = int(args.target) if args.target and args.target.isdigit() else None
    if args.target and case_id is None:
        namespace = args.namespace or cfg.raw["kubernetes"]["namespace"]
        try:
            unhealthy_pods(cfg, namespace)  # an unreachable cluster should not cost a case
            case_id = create_kube_case(cfg, args.target, namespace, args.max_steps)
        except ValueError as exc:
            raise DecisionError(str(exc)) from None
    elif args.namespace or args.max_steps:
        raise DecisionError("--namespace and --max-steps go with a description, not with an existing case")
    try:
        case = investigate(cfg, provider, _worker_name(), case_id, get_reader(cfg))
    except LostCaseError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if case is None:
        print("No case to investigate.", file=sys.stderr)
        return 1
    if is_kubernetes(cfg, case):
        with get_connection(cfg) as conn:
            print(case_text(conn, case))
        return 0 if case["status"] == "awaiting_approval" else 1
    fields = ("id", "status", "stop_reason", "outcome", "severity", "steps_used", "tokens_used",
              "report")
    print(json.dumps({k: case[k] for k in fields}, indent=2))
    return 0 if case["status"] in ("awaiting_approval", "done") else 1


def _cmd_poller(cfg: AppConfig, args: argparse.Namespace) -> int:
    try:
        return 0 if run_poller(cfg, args.since_hours, once=args.once) else 1
    except KeyboardInterrupt:
        return 0


VERIFY = {"verify-m6": verify_m6, "verify-m7": verify_m7, "verify-m8": verify_m8,
          "verify-m9": verify_m9, "verify-m10": verify_m10}


def _cmd_eval(cfg: AppConfig, args: argparse.Namespace) -> int:
    os.environ["AGENT_DB_NAME"] = TEST_DB_NAME  # it is emptied again and again
    folder = cfg.root_dir / "data" / "eval"
    try:
        if args.eval_action == "run":
            provider = StandIn() if args.fake_model else get_provider(cfg)
            out = Path(args.out or folder / datetime.now().strftime("%Y%m%d-%H%M%S")).resolve()
            if args.public:
                results = run_public(cfg, provider, out, limit=args.limit)
            else:
                results = run_evaluation(cfg, provider, out, holdout=args.holdout, limit=args.limit)
            print(f"\n{report_text(results)}\n\nSaved in {out}")
            return 1 if results["stopped"] else 0
        out = Path(args.out).resolve() if args.out else latest_results(folder)
        results = json.loads((out / "results.json").read_text())
        if args.eval_action == "sample":
            print(f"Fill in your_grade for each answer in {write_sample(results, out, args.n)}, "
                  "then run: ops-agent eval agreement")
        else:
            print({"report": lambda: report_text(results), "agreement": lambda: agreement(results, out),
                   "failures": lambda: failures_text(results, out)}[args.eval_action]())
    except (ProviderError, ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


def _cmd_chaos(cfg: AppConfig, args: argparse.Namespace) -> int:
    os.environ["AGENT_DB_NAME"] = TEST_DB_NAME
    results = run_chaos(cfg, args.test, args.times, args.seed)
    print(json.dumps(results, indent=2))
    if args.test == "all":
        path = cfg.root_dir / "data" / "eval" / "chaos.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(results, indent=2))
        print(f"Saved in {path}")
    failures = problems(results)
    for failure in failures:
        print(f"FAIL: {failure}", file=sys.stderr)
    return 1 if failures else 0


def _cmd_verify(cfg: AppConfig, args: argparse.Namespace) -> int:
    failures, summary = VERIFY[args.command](cfg)
    for failure in failures:
        print(f"FAIL: {failure}", file=sys.stderr)
    if not failures:
        milestone = args.command.removeprefix("verify-").upper()
        print(json.dumps({"status": f"{milestone}_VERIFIED", **summary}, indent=2, default=str))
    return 1 if failures else 0


def _cmd_verify_m3(cfg: AppConfig, _args: argparse.Namespace) -> int:
    failures, summary = verify_m3(cfg)
    for failure in failures:
        print(f"FAIL: {failure}", file=sys.stderr)
    if not failures:
        print(json.dumps({"status": "M3_VERIFIED", **summary}, indent=2))
    return 1 if failures else 0


def _cmd_verify_m4(cfg: AppConfig, _args: argparse.Namespace) -> int:
    failures, summary = verify_m4(cfg)
    for failure in failures:
        print(f"FAIL: {failure}", file=sys.stderr)
    if not failures:
        print(json.dumps({"status": "M4_VERIFIED", **summary}, indent=2))
    return 1 if failures else 0


def _cmd_verify_m5(cfg: AppConfig, _args: argparse.Namespace) -> int:
    failures, summary = verify_m5(cfg)
    for failure in failures:
        print(f"FAIL: {failure}", file=sys.stderr)
    if not failures:
        print(json.dumps({"status": "M5_VERIFIED", **summary}, indent=2))
    return 1 if failures else 0


def _cmd_cases(cfg: AppConfig, args: argparse.Namespace) -> int:
    with get_connection(cfg) as conn:
        print(cases_text(conn, args.status))
    return 0


def _load_case(conn: psycopg.Connection, case_id: int) -> dict:
    case = conn.execute("SELECT * FROM agent.cases WHERE id = %s", (case_id,)).fetchone()
    if case is None:
        raise DecisionError(f"there is no case {case_id}")
    return case


def _cmd_show(cfg: AppConfig, args: argparse.Namespace) -> int:
    with get_connection(cfg) as conn:
        print(case_text(conn, _load_case(conn, args.case_id)))
    return 0


def _cmd_steps(cfg: AppConfig, args: argparse.Namespace) -> int:
    with get_connection(cfg) as conn:
        _load_case(conn, args.case_id)
        print(steps_text(conn, args.case_id))
    return 0


def _approver_connection(cfg: AppConfig):
    """A connection as agent_approver. The password is typed, never stored or passed as an argument."""
    password = getpass.getpass("Password for agent_approver: ")
    try:
        with get_connection(cfg, role="approver", password=password) as conn:
            conn.execute("SELECT 1")
    except psycopg.OperationalError:
        raise DecisionError(
            "could not log in as agent_approver: wrong password, or scripts/harden_db.sh has not been run"
        ) from None
    return get_connection(cfg, role="approver", password=password)


def _cmd_approve(cfg: AppConfig, args: argparse.Namespace) -> int:
    names = [n.strip() for n in args.actions.split(",") if n.strip()]
    with get_connection(cfg) as conn:
        case = _load_case(conn, args.case_id)
        if is_kubernetes(cfg, case):
            return _approve_kubernetes(cfg, case, args)
        actions = build_actions(conn, cfg, case, names)
        print(case_text(conn, case))
    print("\nYou are approving:")
    for action in actions:
        if action["action"] == "rerun_job":
            print(f"* re-run {action['job']} (its run {action['job_run_id']} failed)")
        else:
            print(f"* open this ticket, exactly as shown:\n--- {action['summary']}\n{action['body']}\n---")
    if not actions:
        print("* the diagnosis only; nothing will be run")
    with _approver_connection(cfg) as conn:
        status = decide(conn, cfg, case, current_user(), actions=actions,
                        component=args.component, failure_type=args.type, cause=args.cause)
    print(f"Case {args.case_id} is now {status}.")
    if not (args.component or case["report"]["component"]):
        print("Nothing was saved as a past case: the cause is still unknown.")
    return 0


def _approve_kubernetes(cfg: AppConfig, case: dict, args: argparse.Namespace) -> int:
    if args.actions or args.component or args.type or args.cause:
        raise DecisionError("a Kubernetes case takes no corrections or actions: approve it, or reject it "
                            "with a reason")
    if case["status"] != "awaiting_approval":
        raise DecisionError(f"case {case['id']} is {case['status']}, not awaiting_approval")
    print("Reading the cited lines again...", flush=True)
    if changed := recheck(cfg, case):
        print("The cluster changed since the report, so it was not approved:")
        print(printable("\n".join(f"- {c}" for c in changed)))
        print(f"The case went back to the agent. Run: ops-agent investigate {case['id']}")
        return 1
    with get_connection(cfg) as conn:
        print(case_text(conn, _load_case(conn, case["id"])))
    fix = case["report"]["fix"]
    print("\nThe evidence still holds. You are approving "
          + ("the fix above. You apply it yourself." if fix else "the diagnosis only; there is no fix."))
    with _approver_connection(cfg) as conn:
        decide(conn, cfg, case, current_user())
    print(f"Approved. Now run:\n  {printable(fix['patch_command'])}\nand then: ops-agent applied {case['id']}"
          if fix else f"Case {case['id']} is done.")
    return 0


def _cmd_applied(cfg: AppConfig, args: argparse.Namespace) -> int:
    if applied(cfg, args.case_id):
        print(f"The fix worked. Case {args.case_id} is closed.")
        return 0
    print(f"The case went back to the agent. After the rollback, run: ops-agent investigate {args.case_id}")
    return 1


def _cmd_k8s(cfg: AppConfig, args: argparse.Namespace) -> int:
    if args.command != "k8s-account":
        shop = claim_shop(cfg)  # noqa: F841  held until this command ends
    if args.command == "k8s-setup":
        setup_shop(cfg)
    elif args.command == "k8s-account":
        make_account(cfg, Admin(args.context, Path(args.kubeconfig).resolve() if args.kubeconfig else None))
    if args.command != "k8s-run":
        found = account_problems(cfg)
        for problem in found:
            print(f"FAIL: {problem}", file=sys.stderr)
        print("The agent's account can read what it needs and change nothing." if not found
              else "The account is not as it should be. Do not use it.")
        return 1 if found else 0
    try:
        provider = None if args.break_only else get_provider(cfg)
        if provider:
            provider.providers = provider.providers[:1]  # one model for every case, so the results compare
        print(f"\nSaved in {run_scenarios(cfg, provider, _worker_name(), args.ids, args.baseline, args.settle_s)}")
    except (ProviderError, ValueError) as exc:
        raise DecisionError(str(exc)) from None
    return 0


def _cmd_watch(cfg: AppConfig, _args: argparse.Namespace) -> int:
    try:
        run_watcher(cfg, get_provider(cfg), _worker_name())
    except ProviderError as exc:
        raise DecisionError(str(exc)) from None
    except KeyboardInterrupt:
        pass
    return 0


def _cmd_reject(cfg: AppConfig, args: argparse.Namespace) -> int:
    with get_connection(cfg) as conn:
        case = _load_case(conn, args.case_id)
    if case["report"] is None:
        raise DecisionError(f"case {args.case_id} has no report to reject")
    with _approver_connection(cfg) as conn:
        status = decide(conn, cfg, case, current_user(), reject_reason=args.reason)
    print(f"Case {args.case_id} is now {status}; nothing will be run.")
    return 0


def _cmd_severity(cfg: AppConfig, args: argparse.Namespace) -> int:
    with _approver_connection(cfg) as conn:
        old = change_severity(conn, cfg, args.case_id, args.level, current_user(), args.reason)
    print(f"Case {args.case_id}: severity {old} -> {args.level}.")
    return 0


def _cmd_inbox(cfg: AppConfig, args: argparse.Namespace) -> int:
    with get_connection(cfg) as conn:
        rows = conn.execute(
            "SELECT * FROM agent.notifications WHERE recipient = %s AND (%s OR read_at IS NULL) ORDER BY id",
            (current_user(), args.all),
        ).fetchall()
        for r in rows:
            print(printable(f"{r['created_at']:%Y-%m-%d %H:%M} [{r['kind']}] {r['message']}"))
        conn.execute(
            "UPDATE agent.notifications SET read_at = NOW() WHERE id = ANY(%s) AND read_at IS NULL",
            ([r["id"] for r in rows],),
        )
    if not rows:
        print("No notifications." if args.all else "No unread notifications.")
    return 0


def _cmd_fake_service(cfg: AppConfig, args: argparse.Namespace) -> int:
    section = {"fake-ci": "ci", "fake-tickets": "tickets"}[args.command]
    settings = cfg.raw[section]
    common = (settings["base_url"],
              os.environ.get({"ci": "FAKE_CI_TOKEN", "tickets": "FAKE_TICKET_TOKEN"}[section], ""),
              cfg.root_dir / settings["records"], args.fault, args.slow_s)
    try:
        if section == "ci":
            server = FakeCI(cfg, *common, run_s=args.run_s, result=args.result)
        else:
            server = FakeTickets(*common)
    except (ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    with server:
        print(f"{args.command} listening on {settings['base_url']}, fault: {args.fault or 'none'}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ops-agent", description="Ops Incident Agent CLI")
    parser.add_argument("--config", default="config.toml", help="Path to config.toml")
    parser.add_argument("--env", default=".env", help="Path to .env file")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("db-init", help="Apply schema DDL and seed taxonomy")

    tax_p = sub.add_parser("taxonomy", help="View or add taxonomy entries")
    tax_sub = tax_p.add_subparsers(dest="tax_action", required=True)
    tax_sub.add_parser("list", help="List taxonomy entries")
    tax_add = tax_sub.add_parser("add", help="Add a taxonomy entry")
    tax_add.add_argument("list_name", choices=["component", "failure_type"])
    tax_add.add_argument("value")
    tax_add.add_argument("--description", required=True)

    gen_p = sub.add_parser("generate", help="Generate deterministic synthetic incidents")
    gen_p.add_argument("--seed", type=int, default=None)
    gen_p.add_argument("--output-dir", default=None)

    load_p = sub.add_parser("load", help="Load synthetic incidents into Postgres")
    load_p.add_argument(
        "--reset",
        action="store_true",
        help=(
            "Test database only. Truncate ops tables (job_runs, log_lines, disk_usage, service_status) and agent "
            "runtime tables (cases, steps, blobs, severity_changes, approvals, notifications, "
            "provider_usage) before loading. Refuses if agent.incidents has rows unless "
            "--include-memory is also passed."
        ),
    )
    load_p.add_argument(
        "--include-memory",
        action="store_true",
        help="When used with --reset, also delete confirmed past cases in agent.incidents.",
    )
    load_p.add_argument("--data-dir", default=None)

    verify_p = sub.add_parser("verify-m1", help="Verify Milestone 1 acceptance checks")
    verify_p.add_argument("--data-dir", default=None, help="Directory containing answer_keys.json")
    sub.add_parser("verify-m2", help="Verify Milestone 2 acceptance checks")
    sub.add_parser("verify-m3", help="Verify Milestone 3 acceptance checks")

    sub.add_parser("verify-m4", help="Verify Milestone 4 acceptance checks")
    worker_p = sub.add_parser("worker", help="Run a worker process (uses the model provider)")
    worker_p.add_argument("--once", action="store_true", help="Exit when no case is free")

    sub.add_parser("verify-m5", help="Verify Milestone 5 acceptance checks")
    cases_p = sub.add_parser("cases", help="List cases")
    cases_p.add_argument("--status", default=None)
    for name, text in (("show", "Show a case and its report"), ("steps", "Show a case's full notebook")):
        sub.add_parser(name, help=text).add_argument("case_id", type=int)
    approve_p = sub.add_parser("approve", help="Approve a report, optionally correcting it")
    approve_p.add_argument("case_id", type=int)
    approve_p.add_argument("--component", default=None, help="Correct the component")
    approve_p.add_argument("--type", default=None, help="Correct the failure type")
    approve_p.add_argument("--cause", default=None, help="The real cause; needed when correcting")
    approve_p.add_argument("--actions", default="", help=f"Comma-separated: {','.join(ACTION_NAMES)}")
    reject_p = sub.add_parser("reject", help="Reject a report; nothing is run")
    reject_p.add_argument("case_id", type=int)
    reject_p.add_argument("--reason", required=True)
    sev_p = sub.add_parser("severity", help="Change a case's severity")
    sev_p.add_argument("case_id", type=int)
    sev_p.add_argument("level", choices=SEVERITIES)
    sev_p.add_argument("--reason", required=True)
    inbox_p = sub.add_parser("inbox", help="Your unread notifications")
    inbox_p.add_argument("--all", action="store_true", help="Include the ones already read")
    for name in ("fake-ci", "fake-tickets"):
        fake_p = sub.add_parser(name, help="Run the fake service")
        fake_p.add_argument("--fault", choices=FAULTS, default=None)
        fake_p.add_argument("--slow-s", type=float, default=30, help="Reply delay for --fault slow")
        if name == "fake-ci":
            fake_p.add_argument("--run-s", type=float, default=5, help="How long each run takes")
            fake_p.add_argument("--result", choices=("succeeded", "failed"), default="succeeded")

    eval_sub = sub.add_parser("eval", help="Measure the agent in the test database").add_subparsers(
        dest="eval_action", required=True)
    for name, text in (("run", "Run and grade all three configurations"), ("report", "Print the results again"),
                       ("sample", "Export answers without grades, to grade by hand"),
                       ("agreement", "Compare your grades with the grader's"),
                       ("failures", "List the answers that were not correct")):
        eval_p = eval_sub.add_parser(name, help=text)
        eval_p.add_argument("--out", help="Results folder; with 'run', continues a stopped run")
        if name == "run":
            which = eval_p.add_mutually_exclusive_group()
            which.add_argument("--holdout", action="store_true", help="The 15 hold-out incidents")
            which.add_argument("--public", action="store_true", help="30 real cases from public logs")
            eval_p.add_argument("--limit", type=int, help="Only the first N incidents")
            eval_p.add_argument("--fake-model", action="store_true",
                                help="Try the command without an API key; the numbers mean nothing")
        elif name == "sample":
            eval_p.add_argument("n", type=int, nargs="?", default=10)
    chaos_p = sub.add_parser("chaos", help="Break things on purpose in the test database and count")
    chaos_p.add_argument("test", nargs="?", choices=("all", *TESTS), default="all")
    chaos_p.add_argument("--times", type=int, default=100)
    chaos_p.add_argument("--seed", type=int, default=1)

    for command in VERIFY:
        sub.add_parser(command, help=f"Verify Milestone {command[8:]} acceptance checks")
    poller_p = sub.add_parser("poller", help="Open cases for failed runs and do the timed work")
    poller_p.add_argument("--once", action="store_true", help="Do one round and exit")
    poller_p.add_argument("--since-hours", type=float, default=24,
                          help="Only runs that failed this recently get a case (default: 24)")

    intake_p = sub.add_parser("intake", help="Open a case for a failed job run")
    intake_p.add_argument("job_run_id", type=int)
    inv_p = sub.add_parser("investigate", help="Investigate a problem or a case (uses the model provider)")
    inv_p.add_argument(
        "target", nargs="?",
        help="A sentence describing a problem on the Kubernetes cluster, or a case number. Default: the "
        "most severe queued case. Naming a case also retries one that is waiting_for_model or failed.",
    )
    inv_p.add_argument("--namespace", help="Where the problem is; default from config.toml")
    inv_p.add_argument("--max-steps", type=int, help="Wins over AGENT_MAX_STEPS and config.toml")

    sub.add_parser("applied", help="You applied a fix: check that it worked").add_argument("case_id", type=int)
    sub.add_parser("watch", help="Watch the cluster and investigate what breaks")
    sub.add_parser("k8s-setup", help="Create the practice cluster with the demo shop (needs Docker)")
    acc_p = sub.add_parser("k8s-account", help="Create the agent's read-only account in an existing cluster")
    acc_p.add_argument("--context", required=True, help="Your own admin context, used only for this")
    acc_p.add_argument("--kubeconfig", help="Default: your usual kubectl configuration")
    run_p = sub.add_parser("k8s-run", help="Break the practice shop and let the agent investigate")
    run_p.add_argument("ids", nargs="*", help="Scenarios, for example crash-01. Default: all")
    run_p.add_argument("--baseline", action="store_true", help="Also ask a model once, without tools")
    run_p.add_argument("--break-only", action="store_true", help="Only break the shop and show its pods")
    run_p.add_argument("--settle-s", type=float, default=90, help="How long to wait after breaking it")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = load_config(config_path=args.config, env_path=args.env)

    handlers = {
        "db-init": _cmd_db_init,
        "taxonomy": _cmd_taxonomy,
        "generate": _cmd_generate,
        "load": _cmd_load,
        "verify-m1": _cmd_verify_m1,
        "verify-m2": _cmd_verify_m2,
        "verify-m3": _cmd_verify_m3,
        "verify-m4": _cmd_verify_m4,
        "verify-m5": _cmd_verify_m5,
        **dict.fromkeys(VERIFY, _cmd_verify),
        "eval": _cmd_eval,
        "chaos": _cmd_chaos,
        "poller": _cmd_poller,
        "cases": _cmd_cases,
        "show": _cmd_show,
        "steps": _cmd_steps,
        "approve": _cmd_approve,
        "reject": _cmd_reject,
        "severity": _cmd_severity,
        "inbox": _cmd_inbox,
        "fake-ci": _cmd_fake_service,
        "fake-tickets": _cmd_fake_service,
        "worker": _cmd_worker,
        "intake": _cmd_intake,
        "investigate": _cmd_investigate,
        "applied": _cmd_applied,
        "watch": _cmd_watch,
        **dict.fromkeys(("k8s-setup", "k8s-account", "k8s-run"), _cmd_k8s),
    }
    try:
        return handlers[args.command](cfg, args)
    except (DecisionError, KubeUnavailable) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
