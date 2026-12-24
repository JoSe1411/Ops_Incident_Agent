"""Unit and Postgres integration tests for Milestone 2 read tools and Layer 2/3 validation."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator

import psycopg
import pytest

from ops_agent.cli import main as cli_main
from ops_agent.config import AppConfig, load_config
from ops_agent.db import get_connection
from ops_agent.signatures import build_signature
from ops_agent.tools import TOOL_DEFINITIONS, execute_tool


def _require_db_or_skip() -> None:
    if os.environ.get("OPS_AGENT_SKIP_DB_TESTS") == "1":
        pytest.skip("OPS_AGENT_SKIP_DB_TESTS=1")


@pytest.fixture()
def cfg() -> AppConfig:
    assert os.environ.get("AGENT_DB_NAME") == "ops_agent_test"
    return load_config()


@pytest.fixture()
def isolated_run(cfg: AppConfig) -> Iterator[dict]:
    """Create a dedicated synthetic job run in ops_agent_test with exact known lines, then clean up."""
    _require_db_or_skip()
    t0 = datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc)
    t_end = datetime(2026, 12, 10, 10, 10, 0, tzinfo=timezone.utc)
    hosts = ["controller-01", "compute-01", "compute-02", "compute-12", "network-01"]

    with get_connection(cfg, role="rw") as conn:
        run_row = conn.execute(
            """
            INSERT INTO ops.job_runs
                (incident_ref, job_name, environment, playbook, commit_sha, hosts,
                 status, failed_task, started_at, finished_at)
            VALUES
                ('test-m2-iso-001', 'deploy-prod-openstack', 'prod', 'playbooks/site.yml',
                 'a1b2c3d4e5f6', %s, 'failed', 'TASK [test : Verify]', %s, %s)
            RETURNING id
            """,
            (hosts, t0, t_end),
        ).fetchone()
        run_id = int(run_row["id"])

        lines_spec = [
            ("nova-api", "controller-01", t0 + timedelta(seconds=10), "INFO", "req-aaa1112223334445", "API start", False),
            ("nova-scheduler", "controller-01", t0 + timedelta(seconds=20), "WARNING", "req-aaa1112223334445", "Scheduler warn", False),
            ("rabbitmq", "controller-01", t0 + timedelta(seconds=30), "CRITICAL", None, "Disk alarm on /var/lib/rabbitmq/mnesia (free: 12MB)", False),
            ("rabbitmq", "controller-01", t0 + timedelta(seconds=40), "ERROR", None, "Blocked connection from compute-01", False),
            ("rabbitmq", "controller-01", t0 + timedelta(seconds=50), "ERROR", None, "Blocked connection from compute-02", False),
            ("ansible", "controller-01", t0 + timedelta(seconds=60), "FATAL", "req-aaa1112223334445", "Task failed on compute-01", True),
            ("nova-compute", "compute-01", t0 + timedelta(seconds=70), "INFO", "req-bbb9998887776665", "Heartbeat ok", False),
            ("nova-compute", "compute-01", t0 + timedelta(seconds=80), "INFO", None, "Tail line 1", False),
            ("nova-compute", "compute-01", t0 + timedelta(seconds=90), "INFO", None, "Tail line 2", False),
            ("nova-compute", "compute-01", t0 + timedelta(seconds=100), "ERROR", None, "Tail line 3", False),
        ]
        inserted_ids: list[int] = []
        for src, host, ts, lvl, req, msg, susp in lines_spec:
            row = conn.execute(
                """
                INSERT INTO ops.log_lines (job_run_id, source, host, ts, level, request_id, message, suspicious)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (run_id, src, host, ts, lvl, req, msg, susp),
            ).fetchone()
            inserted_ids.append(int(row["id"]))

    try:
        yield {
            "run_id": run_id,
            "t0": t0,
            "t_end": t_end,
            "hosts": hosts,
            "line_ids": inserted_ids,
        }
    finally:
        with get_connection(cfg, role="rw") as conn:
            conn.execute("DELETE FROM ops.job_runs WHERE id = %s", (run_id,))


def test_tool_definitions_cover_all_seven_read_tools() -> None:
    names = [t["name"] for t in TOOL_DEFINITIONS]
    assert names == [
        "find_errors",
        "read_around",
        "tail",
        "follow_request",
        "get_run",
        "query_ops",
        "search_incidents",
    ]
    assert "approve" not in names
    by_name = {t["name"]: t for t in TOOL_DEFINITIONS}
    assert "as of this job run" in by_name["query_ops"]["description"]
    assert "as of this job run" in by_name["get_run"]["description"]
    assert "6 hours minus 1 second" in by_name["find_errors"]["description"]


def test_agent_tools_ro_cannot_write_or_read_cases(cfg: AppConfig) -> None:
    _require_db_or_skip()
    with get_connection(cfg, role="ro") as ro_conn:
        for stmt in (
            "INSERT INTO ops.hosts (name, role, environment) VALUES ('rogue-host', 'compute', 'lab')",
            "UPDATE ops.hosts SET role = 'network' WHERE name = 'controller-01'",
            "DELETE FROM ops.log_lines WHERE id = -1",
            "INSERT INTO agent.incidents (source, error_excerpt, signature_text, signature_hash, component, failure_type, severity, root_cause, confirmed_by) VALUES ('a','b','c','d','e','f','low','g','h')",
        ):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                ro_conn.execute(stmt)
            ro_conn.rollback()

        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            ro_conn.execute("SELECT 1 FROM agent.cases LIMIT 1")
        ro_conn.rollback()


def test_find_errors_groups_oldest_first_and_citable(
    cfg: AppConfig,
    isolated_run: dict,
) -> None:
    run_id = isolated_run["run_id"]
    ids = isolated_run["line_ids"]
    res = execute_tool(cfg, run_id, "find_errors", {"source": "rabbitmq"})
    assert res.ok is True
    assert res.truncated is False
    groups = res.data["groups"]
    assert len(groups) == 2

    # Group 0: CRITICAL Disk alarm at +30s (oldest)
    assert groups[0]["level"] == "CRITICAL"
    assert groups[0]["count"] == 1
    assert groups[0]["example_line_id"] == ids[2]
    assert groups[0]["normalised_message"] == "Disk alarm on /var/<PATH> (free: <N>MB)"

    # Group 1: two ERROR lines at +40s and +50s collapsed into one normalised group
    assert groups[1]["level"] == "ERROR"
    assert groups[1]["count"] == 2
    assert groups[1]["example_line_id"] == ids[3]
    assert groups[1]["normalised_message"] == "Blocked connection from <HOST>"
    assert groups[1]["first_ts"] < groups[1]["last_ts"]
    assert res.line_ids == (ids[2], ids[3])


def test_read_around_tail_follow_request_get_run(
    cfg: AppConfig,
    isolated_run: dict,
) -> None:
    run_id = isolated_run["run_id"]
    t0 = isolated_run["t0"]
    ids = isolated_run["line_ids"]

    # read_around: +80s with before=2, after=2 -> lines at +70s, +80s, +90s, +100s
    r_around = execute_tool(
        cfg,
        run_id,
        "read_around",
        {
            "source": "nova-compute",
            "host": "compute-01",
            "timestamp": (t0 + timedelta(seconds=80)).isoformat(),
            "before": 2,
            "after": 2,
        },
    )
    assert r_around.ok is True
    assert [line["id"] for line in r_around.data["lines"]] == [ids[6], ids[7], ids[8], ids[9]]
    assert [line["message"] for line in r_around.data["lines"]] == [
        "Heartbeat ok",
        "Tail line 1",
        "Tail line 2",
        "Tail line 3",
    ]

    # read_around with before=0, after=2 starts at >= timestamp
    r_around_after = execute_tool(
        cfg,
        run_id,
        "read_around",
        {
            "source": "nova-compute",
            "host": "compute-01",
            "timestamp": (t0 + timedelta(seconds=80)).isoformat(),
            "before": 0,
            "after": 2,
        },
    )
    assert r_around_after.ok is True
    assert [line["id"] for line in r_around_after.data["lines"]] == [ids[7], ids[8]]

    # tail: last 2 lines in chronological order
    r_tail = execute_tool(
        cfg,
        run_id,
        "tail",
        {"source": "nova-compute", "host": "compute-01", "lines": 2},
    )
    assert r_tail.ok is True
    assert [line["id"] for line in r_tail.data["lines"]] == [ids[8], ids[9]]

    # follow_request: spans nova-api, nova-scheduler, ansible in time order
    r_req = execute_tool(cfg, run_id, "follow_request", {"request_id": "req-aaa1112223334445"})
    assert r_req.ok is True
    assert [line["id"] for line in r_req.data["lines"]] == [ids[0], ids[1], ids[5]]
    assert [line["source"] for line in r_req.data["lines"]] == ["nova-api", "nova-scheduler", "ansible"]
    assert r_req.data["lines"][2]["suspicious"] is True

    # get_run: never exposes incident_ref
    r_get = execute_tool(cfg, run_id, "get_run", {"job_run_id": run_id})
    assert r_get.ok is True
    assert r_get.data["job_name"] == "deploy-prod-openstack"
    assert r_get.data["playbook"] == "playbooks/site.yml"
    assert r_get.data["failed_task"] == "TASK [test : Verify]"
    serialized = json.dumps(r_get.to_dict())
    assert "test-m2-iso-001" not in serialized
    assert "incident_ref" not in serialized


def test_query_ops_exact_rows_no_future_and_errors(cfg: AppConfig) -> None:
    """G2 & G4: assert exact rows in order, exclude other hosts and future records, and test L3 errors."""
    _require_db_or_skip()
    t_run = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)
    t_end = datetime(2026, 12, 20, 12, 10, 0, tzinfo=timezone.utc)
    cut_off = t_end + timedelta(hours=2)  # 14:10:00Z

    host_a = "g4-host-a"
    host_b = "g4-host-b"
    job_alpha = "g4-job-alpha"
    job_beta = "g4-job-beta"

    with get_connection(cfg, role="rw") as conn:
        conn.execute(
            """
            INSERT INTO ops.hosts (name, role, environment)
            VALUES (%s, 'compute', 'lab'), (%s, 'compute', 'lab')
            ON CONFLICT (name) DO NOTHING
            """,
            (host_a, host_b),
        )
        commits = [
            ("g4sha0000000", t_run - timedelta(hours=5), "dev", "Earlier commit", ["a.yml"]),
            ("g4sha0001111", t_run - timedelta(hours=2), "dev", "Target commit", ["b.yml"]),
            ("g4sha0002222", cut_off, "dev", "Inside cutoff commit", ["c.yml"]),
            ("g4sha0003333", cut_off + timedelta(seconds=1), "dev", "Future commit", ["d.yml"]),
        ]
        for sha, c_at, author, summary, files in commits:
            conn.execute(
                """
                INSERT INTO ops.commits (commit_sha, committed_at, author, summary, changed_files)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (commit_sha) DO UPDATE
                    SET committed_at = EXCLUDED.committed_at,
                        summary = EXCLUDED.summary
                """,
                (sha, c_at, author, summary, files),
            )

        def _ins_run(
            ref: str, jname: str, hosts_list: list[str], started: datetime, finished: datetime, status: str
        ) -> int:
            return int(
                conn.execute(
                    """
                    INSERT INTO ops.job_runs
                        (incident_ref, job_name, environment, playbook, commit_sha, hosts,
                         status, failed_task, started_at, finished_at)
                    VALUES
                        (%s, %s, 'lab', 'playbooks/site.yml', 'g4sha0001111', %s, %s, NULL, %s, %s)
                    RETURNING id
                    """,
                    (ref, jname, hosts_list, status, started, finished),
                ).fetchone()["id"]
            )

        run_prev_older = _ins_run(
            "g4-prev-older", job_alpha, [host_a], t_run - timedelta(hours=3), t_run - timedelta(hours=2, minutes=50), "succeeded"
        )
        run_prev_newer = _ins_run(
            "g4-prev-newer", job_alpha, [host_b], t_run - timedelta(hours=1), t_run - timedelta(minutes=50), "failed"
        )
        run_other_job = _ins_run(
            "g4-other-job", job_beta, [host_b], t_run - timedelta(minutes=30), t_run - timedelta(minutes=20), "succeeded"
        )
        run_current = _ins_run(
            "g4-current", job_alpha, [host_a], t_run, t_end, "failed"
        )
        # Inside cut-off (14:10:00Z) but >= run_current.started_at -> visible to recent_runs_on_host, excluded from previous_runs_of_job
        run_inside_after_start = _ins_run(
            "g4-inside-after-start", job_alpha, [host_a], t_run + timedelta(seconds=1), t_end + timedelta(minutes=5), "succeeded"
        )
        # 1s after cut-off -> excluded everywhere (get_run, recent_runs_on_host, previous_runs_of_job)
        run_future = _ins_run(
            "g4-future", job_alpha, [host_a], cut_off + timedelta(seconds=1), cut_off + timedelta(minutes=5), "succeeded"
        )
        run_ids = [
            run_prev_older,
            run_prev_newer,
            run_other_job,
            run_current,
            run_inside_after_start,
            run_future,
        ]

        # Disk & service snapshots: 2 on host_a inside cutoff, 1 on host_b inside cutoff, 1 on host_a 1s after cutoff
        conn.execute(
            """
            INSERT INTO ops.disk_usage (host, ts, mount, value) VALUES
                (%s, %s, '/', '41%%'),
                (%s, %s, '/var/lib', '88%%'),
                (%s, %s, '/', '99%%'),
                (%s, %s, '/', '12%%')
            """,
            (
                host_a, t_run - timedelta(minutes=10),
                host_a, cut_off,
                host_b, t_run,
                host_a, cut_off + timedelta(seconds=1),
            ),
        )
        conn.execute(
            """
            INSERT INTO ops.service_status (host, ts, service, value) VALUES
                (%s, %s, 'nova-compute', 'active'),
                (%s, %s, 'libvirtd', 'failed'),
                (%s, %s, 'libvirtd', 'active'),
                (%s, %s, 'nova-compute', 'restarted')
            """,
            (
                host_a, t_run - timedelta(minutes=10),
                host_a, cut_off,
                host_b, t_run,
                host_a, cut_off + timedelta(seconds=1),
            ),
        )

    try:
        # 1. recent_runs_on_host(host_a): exact IDs in started_at DESC, excludes host_b and run_future
        r_recent = execute_tool(
            cfg, run_current, "query_ops", {"name": "recent_runs_on_host", "params": {"host": host_a}}
        )
        assert r_recent.ok is True
        assert [r["job_run_id"] for r in r_recent.data["rows"]] == [
            run_inside_after_start,
            run_current,
            run_prev_older,
        ]
        assert r_recent.data["total_rows"] == 3

        # 2. previous_runs_of_job(job_alpha): strictly < run_current.started_at, excludes current, inside_after_start, future, and job_beta
        r_prev = execute_tool(
            cfg, run_current, "query_ops", {"name": "previous_runs_of_job", "params": {"job_name": job_alpha}}
        )
        assert r_prev.ok is True
        assert [r["job_run_id"] for r in r_prev.data["rows"]] == [
            run_prev_newer,
            run_prev_older,
        ]
        assert r_prev.data["total_rows"] == 2

        # 3. disk_usage(host_a): exact order ts DESC, excludes host_b and future reading
        r_disk = execute_tool(
            cfg, run_current, "query_ops", {"name": "disk_usage", "params": {"host": host_a}}
        )
        assert r_disk.ok is True
        assert [(r["host"], r["mount"], r["value"]) for r in r_disk.data["rows"]] == [
            (host_a, "/var/lib", "88%"),
            (host_a, "/", "41%"),
        ]
        assert r_disk.data["total_rows"] == 2

        # 4. service_status(host_a): exact order ts DESC, excludes host_b and future reading
        r_svc = execute_tool(
            cfg, run_current, "query_ops", {"name": "service_status", "params": {"host": host_a}}
        )
        assert r_svc.ok is True
        assert [(r["host"], r["service"], r["value"]) for r in r_svc.data["rows"]] == [
            (host_a, "libvirtd", "failed"),
            (host_a, "nova-compute", "active"),
        ]
        assert r_svc.data["total_rows"] == 2

        # 5. changes_since(g4sha0001111): exact order committed_at DESC, excludes earlier g4sha0000000 and future g4sha0003333
        r_chg = execute_tool(
            cfg, run_current, "query_ops", {"name": "changes_since", "params": {"commit": "g4sha0001111"}}
        )
        assert r_chg.ok is True
        assert [r["commit_sha"] for r in r_chg.data["rows"]] == [
            "g4sha0002222",
            "g4sha0001111",
        ]
        assert r_chg.data["total_rows"] == 2

        # 6. get_run: allows run_inside_after_start, refuses run_future (G2)
        assert execute_tool(cfg, run_current, "get_run", {"job_run_id": run_inside_after_start}).ok is True
        r_get_future = execute_tool(cfg, run_current, "get_run", {"job_run_id": run_future})
        assert r_get_future.ok is False
        assert r_get_future.validation_layer == "semantic"

        # 7. Layer-3 errors with literal suggestions for unknown host, job_name, commit
        r_bad_host = execute_tool(
            cfg, run_current, "query_ops", {"name": "disk_usage", "params": {"host": "g4-host-c"}}
        )
        assert r_bad_host.ok is False
        assert r_bad_host.validation_layer == "semantic"
        assert r_bad_host.suggestions == ("g4-host-a", "g4-host-b")

        r_bad_job = execute_tool(
            cfg, run_current, "query_ops", {"name": "previous_runs_of_job", "params": {"job_name": "g4-job-alph"}}
        )
        assert r_bad_job.ok is False
        assert r_bad_job.validation_layer == "semantic"
        assert r_bad_job.suggestions == ("g4-job-alpha", "g4-job-beta")

        r_bad_commit = execute_tool(
            cfg, run_current, "query_ops", {"name": "changes_since", "params": {"commit": "g4sha0001119"}}
        )
        assert r_bad_commit.ok is False
        assert r_bad_commit.validation_layer == "semantic"
        assert r_bad_commit.suggestions == ("g4sha0001111", "g4sha0000000", "g4sha0002222")

        # Future commit passed directly to changes_since must be refused
        r_fut_commit = execute_tool(
            cfg, run_current, "query_ops", {"name": "changes_since", "params": {"commit": "g4sha0003333"}}
        )
        assert r_fut_commit.ok is False
        assert r_fut_commit.validation_layer == "semantic"

        # Never leak incident_ref
        for res in (r_recent, r_prev, r_disk, r_svc, r_chg):
            s = json.dumps(res.to_dict())
            assert "incident_ref" not in s
            assert "g4-" not in s or "g4-host" in s or "g4-job" in s
            assert "g4-current" not in s
            assert "g4-prev" not in s
    finally:
        with get_connection(cfg, role="rw") as conn:
            conn.execute("DELETE FROM ops.job_runs WHERE id = ANY(%s)", (run_ids,))
            conn.execute("DELETE FROM ops.disk_usage WHERE host IN (%s, %s)", (host_a, host_b))
            conn.execute("DELETE FROM ops.service_status WHERE host IN (%s, %s)", (host_a, host_b))
            conn.execute("DELETE FROM ops.commits WHERE commit_sha LIKE 'g4sha%'")
            conn.execute("DELETE FROM ops.hosts WHERE name IN (%s, %s)", (host_a, host_b))


def test_real_serialised_token_cap_16000_chars(cfg: AppConfig) -> None:
    """G1: measure len(json.dumps(res.to_dict())) directly <= 16,000 chars across tools."""
    _require_db_or_skip()
    t0 = datetime(2026, 12, 11, 12, 0, 0, tzinfo=timezone.utc)
    with get_connection(cfg, role="rw") as conn:
        run_id = int(
            conn.execute(
                """
                INSERT INTO ops.job_runs
                    (incident_ref, job_name, environment, playbook, commit_sha, hosts,
                     status, failed_task, started_at, finished_at)
                VALUES
                    ('test-m2-g1-001', 'deploy-prod-openstack', 'prod', 'playbooks/site.yml',
                     'a1b2c3d4e5f6', ARRAY['controller-01'], 'failed', 'TASK [g1]', %s, %s)
                RETURNING id
                """,
                (t0, t0 + timedelta(minutes=10)),
            ).fetchone()["id"]
        )
        with conn.cursor() as cur:
            for i in range(201):
                tag = f"errtag_{chr(65 + (i // 26))}{chr(65 + (i % 26))}"
                cur.execute(
                    """
                    INSERT INTO ops.log_lines (job_run_id, source, host, ts, level, request_id, message)
                    VALUES (%s, 'nova-api', 'controller-01', %s, 'ERROR', 'req-caps201', %s)
                    """,
                    (run_id, t0 + timedelta(seconds=i), f"Failure token {tag}"),
                )
            for j in range(20):
                big_msg = f"Big payload {chr(65 + j)} " + ("x" * 1500)
                cur.execute(
                    """
                    INSERT INTO ops.log_lines (job_run_id, source, host, ts, level, request_id, message)
                    VALUES (%s, 'syslog', 'controller-01', %s, 'ERROR', 'req-tokencap', %s)
                    """,
                    (run_id, t0 + timedelta(seconds=j), big_msg),
                )
            for k in range(201):
                cur.execute(
                    """
                    INSERT INTO ops.disk_usage (host, ts, mount, value)
                    VALUES ('controller-01', %s, %s, '42%%')
                    """,
                    (t0 - timedelta(minutes=k + 1), f"/mnt/vol-{k:03d}"),
                )

    try:
        # 1. tail with lines=200
        r_tail = execute_tool(
            cfg, run_id, "tail", {"source": "nova-api", "host": "controller-01", "lines": 200}
        )
        assert r_tail.ok is True
        raw_tail = json.dumps(r_tail.to_dict())
        assert len(raw_tail) <= 16000
        assert r_tail.estimated_tokens == (len(raw_tail) + 3) // 4

        # 2. follow_request with 201 lines
        r_req = execute_tool(cfg, run_id, "follow_request", {"request_id": "req-caps201"})
        assert r_req.ok is True
        assert r_req.truncated is True
        assert r_req.data["total_lines"] == 201
        assert r_req.data["notice"] == "201 matches; narrow the window or add a filter"
        raw_req = json.dumps(r_req.to_dict())
        assert len(raw_req) <= 16000
        assert r_req.estimated_tokens == (len(raw_req) + 3) // 4

        # 3. 20 x 1,500-char token-cap case
        r_tok = execute_tool(cfg, run_id, "follow_request", {"request_id": "req-tokencap"})
        assert r_tok.ok is True
        assert r_tok.truncated is True
        assert r_tok.data["total_lines"] == 20
        assert len(r_tok.data["lines"]) < 20
        assert r_tok.data["notice"] == "20 matches; narrow the window or add a filter"
        raw_tok = json.dumps(r_tok.to_dict())
        assert len(raw_tok) <= 16000
        assert r_tok.estimated_tokens == (len(raw_tok) + 3) // 4

        # 4. query_ops with limit=200
        r_q = execute_tool(
            cfg, run_id, "query_ops", {"name": "disk_usage", "params": {"host": "controller-01", "limit": 200}}
        )
        assert r_q.ok is True
        raw_q = json.dumps(r_q.to_dict())
        assert len(raw_q) <= 16000
        assert r_q.estimated_tokens == (len(raw_q) + 3) // 4

        # 5. Isolate 200 vs 201 line cap (higher token limit so line cap fires cleanly)
        high_tok_cfg = AppConfig(
            raw={**cfg.raw, "tools": {"max_lines": 200, "max_tokens": 100000}},
            database=cfg.database,
            root_dir=cfg.root_dir,
        )
        r_201_lines = execute_tool(high_tok_cfg, run_id, "follow_request", {"request_id": "req-caps201"})
        assert r_201_lines.ok is True
        assert r_201_lines.truncated is True
        assert r_201_lines.data["total_lines"] == 201
        assert len(r_201_lines.data["lines"]) == 200

        r_200_groups = execute_tool(
            high_tok_cfg,
            run_id,
            "find_errors",
            {"source": "nova-api", "start_time": t0.isoformat(), "end_time": (t0 + timedelta(seconds=199)).isoformat()},
        )
        assert r_200_groups.ok is True
        assert r_200_groups.truncated is False
        assert len(r_200_groups.data["groups"]) == 200

        r_201_groups = execute_tool(high_tok_cfg, run_id, "find_errors", {"source": "nova-api"})
        assert r_201_groups.ok is True
        assert r_201_groups.truncated is True
        assert r_201_groups.data["total_groups"] == 201
        assert len(r_201_groups.data["groups"]) == 200
        assert r_201_groups.data["notice"] == "201 matches; narrow the window or add a filter"

        # tail at 201 rejected by Layer 2
        r_tail_201 = execute_tool(
            cfg, run_id, "tail", {"source": "nova-api", "host": "controller-01", "lines": 201}
        )
        assert r_tail_201.ok is False
        assert r_tail_201.validation_layer == "schema"
    finally:
        with get_connection(cfg, role="rw") as conn:
            conn.execute("DELETE FROM ops.job_runs WHERE id = %s", (run_id,))
            conn.execute("DELETE FROM ops.disk_usage WHERE host = 'controller-01' AND mount LIKE '/mnt/vol-%'")


def test_time_window_boundaries_2h_and_6h_and_long_run_default(cfg: AppConfig) -> None:
    _require_db_or_skip()
    # An 8-hour run lets us test exact +-2h, exact 6h, AND default find_errors on a >=6h run.
    t_start = datetime(2026, 12, 12, 8, 0, 0, tzinfo=timezone.utc)
    t_end = datetime(2026, 12, 12, 16, 0, 0, tzinfo=timezone.utc)
    with get_connection(cfg, role="rw") as conn:
        run_id = int(
            conn.execute(
                """
                INSERT INTO ops.job_runs
                    (incident_ref, job_name, environment, playbook, commit_sha, hosts,
                     status, failed_task, started_at, finished_at)
                VALUES
                    ('test-m2-win-001', 'deploy-prod-openstack', 'prod', 'playbooks/site.yml',
                     'a1b2c3d4e5f6', ARRAY['controller-01'], 'failed', 'TASK [win]', %s, %s)
                RETURNING id
                """,
                (t_start, t_end),
            ).fetchone()["id"]
        )
        # Early error (7h before finish -> outside default 6h-1s tail) and recent error (1h before finish)
        conn.execute(
            """
            INSERT INTO ops.log_lines (job_run_id, source, host, ts, level, message)
            VALUES
                (%s, 'ansible', 'controller-01', %s, 'ERROR', 'Early error outside default 6h window'),
                (%s, 'ansible', 'controller-01', %s, 'ERROR', 'Recent error inside default 6h window')
            """,
            (run_id, t_start + timedelta(hours=1), run_id, t_end - timedelta(hours=1)),
        )

    try:
        # Small item: find_errors with omitted times on an 8h run defaults to last 6h-1s ending at finished_at
        r_default = execute_tool(cfg, run_id, "find_errors", {"source": "ansible"})
        assert r_default.ok is True
        assert [g["normalised_message"] for g in r_default.data["groups"]] == [
            "Recent error inside default <N>h window"
        ]

        # Exactly -2h in read_around -> allowed
        assert execute_tool(
            cfg,
            run_id,
            "read_around",
            {
                "source": "ansible",
                "host": "controller-01",
                "timestamp": (t_start - timedelta(hours=2)).isoformat(),
            },
        ).ok is True

        # Exactly +2h in read_around -> allowed
        assert execute_tool(
            cfg,
            run_id,
            "read_around",
            {
                "source": "ansible",
                "host": "controller-01",
                "timestamp": (t_end + timedelta(hours=2)).isoformat(),
            },
        ).ok is True

        # 1 second beyond -2h -> rejected
        r_early = execute_tool(
            cfg,
            run_id,
            "read_around",
            {
                "source": "ansible",
                "host": "controller-01",
                "timestamp": (t_start - timedelta(hours=2, seconds=1)).isoformat(),
            },
        )
        assert r_early.ok is False
        assert r_early.validation_layer == "semantic"

        # 1 second beyond +2h -> rejected
        r_late = execute_tool(
            cfg,
            run_id,
            "read_around",
            {
                "source": "ansible",
                "host": "controller-01",
                "timestamp": (t_end + timedelta(hours=2, seconds=1)).isoformat(),
            },
        )
        assert r_late.ok is False
        assert r_late.validation_layer == "semantic"

        # find_errors at exactly -2h (with duration 3h < 6h) -> allowed
        assert execute_tool(
            cfg,
            run_id,
            "find_errors",
            {
                "source": "ansible",
                "start_time": (t_start - timedelta(hours=2)).isoformat(),
                "end_time": (t_start + timedelta(hours=1)).isoformat(),
            },
        ).ok is True

        # find_errors at exactly +2h (with duration 3h < 6h) -> allowed
        assert execute_tool(
            cfg,
            run_id,
            "find_errors",
            {
                "source": "ansible",
                "start_time": (t_end - timedelta(hours=1)).isoformat(),
                "end_time": (t_end + timedelta(hours=2)).isoformat(),
            },
        ).ok is True

        # find_errors duration == exactly 6h -> rejected ("shorter than 6 h")
        r_6h = execute_tool(
            cfg,
            run_id,
            "find_errors",
            {
                "source": "ansible",
                "start_time": t_start.isoformat(),
                "end_time": (t_start + timedelta(hours=6)).isoformat(),
            },
        )
        assert r_6h.ok is False
        assert r_6h.validation_layer == "semantic"
        assert "shorter than 6 hours" in (r_6h.error or "")

        # find_errors duration == 5h59m59s -> allowed
        r_under_6h = execute_tool(
            cfg,
            run_id,
            "find_errors",
            {
                "source": "ansible",
                "start_time": (t_start + timedelta(seconds=1)).isoformat(),
                "end_time": (t_start + timedelta(hours=6)).isoformat(),
            },
        )
        assert r_under_6h.ok is True
    finally:
        with get_connection(cfg, role="rw") as conn:
            conn.execute("DELETE FROM ops.job_runs WHERE id = %s", (run_id,))


def test_validation_suggestions_are_literal_and_sql_injection_safe(
    cfg: AppConfig,
    isolated_run: dict,
) -> None:
    run_id = isolated_run["run_id"]

    # 1. Unknown tool name
    r_tool = execute_tool(cfg, run_id, "find_error", {"source": "ansible"})
    assert r_tool.ok is False
    assert r_tool.validation_layer == "schema"
    assert r_tool.suggestions == ("find_errors",)

    # 2. Unknown parameter name
    r_param = execute_tool(
        cfg, run_id, "tail", {"source": "ansible", "hostname": "controller-01"}
    )
    assert r_param.ok is False
    assert r_param.validation_layer == "schema"
    assert r_param.suggestions == ("host",)

    # 3. Typo in host name -> literal closest hosts from this run (no auto-correct!)
    r_host = execute_tool(
        cfg, run_id, "tail", {"source": "nova-compute", "host": "compute-2"}
    )
    assert r_host.ok is False
    assert r_host.validation_layer == "semantic"
    assert r_host.suggestions == ("compute-02", "compute-12", "compute-01")

    # 4. Typo in source name -> literal closest sources
    r_src = execute_tool(cfg, run_id, "find_errors", {"source": "nova"})
    assert r_src.ok is False
    assert r_src.validation_layer == "semantic"
    assert r_src.suggestions == ("nova-api", "nova-compute", "nova-scheduler")

    # 5. Typo in query_ops name -> literal closest named queries
    r_q = execute_tool(
        cfg, run_id, "query_ops", {"name": "disk_use", "params": {"host": "controller-01"}}
    )
    assert r_q.ok is False
    assert r_q.validation_layer == "semantic"
    assert r_q.suggestions == ("disk_usage",)

    # 6. Unknown request_id -> literal suggestion from this run's request IDs
    r_req = execute_tool(
        cfg, run_id, "follow_request", {"request_id": "req-aaa1112223334440"}
    )
    assert r_req.ok is False
    assert r_req.validation_layer == "semantic"
    assert r_req.suggestions == ("req-aaa1112223334445",)

    # 7. SQL-looking input as host name must be safely parameterised and rejected
    sqli_host = "compute-01' OR '1'='1'; DROP TABLE ops.log_lines; --"
    r_sqli = execute_tool(
        cfg, run_id, "tail", {"source": "nova-compute", "host": sqli_host}
    )
    assert r_sqli.ok is False
    assert r_sqli.validation_layer == "semantic"

    with get_connection(cfg, role="ro") as conn:
        cnt = int(
            conn.execute(
                "SELECT COUNT(*) AS cnt FROM ops.log_lines WHERE job_run_id = %s", (run_id,)
            ).fetchone()["cnt"]
        )
        assert cnt == 10


def test_search_incidents_top_5_closest_then_rank_and_no_future(cfg: AppConfig) -> None:
    """G2 & G5: select top 5 closest matches by similarity first, then rank, excluding future rows."""
    _require_db_or_skip()

    def make_vec(cos_sim: float) -> list[float]:
        # Query vector is [1, 0, 0, ...]. Unit vector [cos_sim, sin, 0, ...] has exact cosine similarity = cos_sim.
        import math

        vec = [0.0] * 384
        vec[0] = cos_sim
        vec[1] = math.sqrt(max(0.0, 1.0 - cos_sim * cos_sim))
        return vec

    def query_embed(_text: str) -> list[float]:
        return make_vec(1.0)

    def vec_lit(v: list[float]) -> str:
        return "[" + ",".join(f"{x:.8f}" for x in v) + "]"

    t_run = datetime(2026, 12, 15, 10, 0, 0, tzinfo=timezone.utc)
    t_end = datetime(2026, 12, 15, 10, 10, 0, tzinfo=timezone.utc)
    cut_off = t_end + timedelta(hours=2)  # 12:10:00Z

    inserted_ids: list[int] = []
    with get_connection(cfg, role="rw") as conn:
        run_id = int(
            conn.execute(
                """
                INSERT INTO ops.job_runs
                    (incident_ref, job_name, environment, playbook, commit_sha, hosts,
                     status, failed_task, started_at, finished_at)
                VALUES
                    ('test-m2-g5-001', 'deploy-prod-openstack', 'prod', 'playbooks/site.yml',
                     'a1b2c3d4e5f6', ARRAY['controller-01'], 'failed', 'TASK [g5]', %s, %s)
                RETURNING id
                """,
                (t_run, t_end),
            ).fetchone()["id"]
        )

        # 6 incidents above 0.75 threshold + 1 future incident (at cut_off + 1s):
        # Least similar of the 6 (sim=0.78) has fix_verified=True, while sim=0.86..0.98 vary.
        # Under G5, sim=0.78 MUST be excluded and the top 5 most similar (0.98..0.86) returned,
        # then ranked by fix_verified DESC, pair_freq DESC, confirmed_at DESC!
        base = datetime(2026, 12, 1, 8, 0, 0, tzinfo=timezone.utc)
        specs = [
            # (sim, component, failure_type, fix_verified, confirmed_at, cause)
            (0.78, "rabbitmq", "disk_full", True, base + timedelta(hours=9), "Least similar but verified (must be excluded)"),
            (0.98, "rabbitmq", "disk_full", False, base + timedelta(hours=1), "Closest unverified"),
            (0.95, "mysql", "resource_exhausted", True, base + timedelta(hours=2), "Second closest verified (freq=1)"),
            (0.92, "rabbitmq", "disk_full", True, base + timedelta(hours=3), "Third closest verified (freq higher)"),
            (0.89, "rabbitmq", "disk_full", False, base + timedelta(hours=5), "Fourth closest unverified newer"),
            (0.86, "keystone", "auth_failure", True, base + timedelta(hours=4), "Fifth closest verified newer than mysql"),
            # Future incident (cut_off + 1s) with 0.99 similarity -> must be excluded by G2
            (0.99, "rabbitmq", "disk_full", True, cut_off + timedelta(seconds=1), "Future incident (must be excluded)"),
        ]
        for idx, (sim, comp, ftype, verified, c_at, cause) in enumerate(specs):
            norm, shash = build_signature("rabbitmq", f"Similar msg {idx}")
            row = conn.execute(
                """
                INSERT INTO agent.incidents
                    (case_id, source, error_excerpt, signature_text, signature_hash, embedding,
                     component, failure_type, severity, root_cause, fix_verified, confirmed_by, confirmed_at)
                VALUES
                    (NULL, 'rabbitmq', %s, %s, %s, %s::vector, %s, %s, 'high', %s, %s, 'loaspoas', %s)
                RETURNING id
                """,
                (cause, norm, shash, vec_lit(make_vec(sim)), comp, ftype, cause, verified, c_at),
            ).fetchone()
            inserted_ids.append(int(row["id"]))

    try:
        res = execute_tool(
            cfg,
            run_id,
            "search_incidents",
            {"text": "Query text", "source": "rabbitmq"},
            embed_fn=query_embed,
        )
        assert res.ok is True
        assert res.data["label"] == "candidates to verify against this case's logs"
        cands = res.data["candidates"]
        assert len(cands) == 5

        returned_ids = [c["incident_id"] for c in cands]
        # Least-similar verified (idx 0) and future (idx 6) must NOT be returned
        assert inserted_ids[0] not in returned_ids
        assert inserted_ids[6] not in returned_ids

        # Expected ranking of the top 5 most similar (indices 1..5):
        # Verified first:
        #   - idx 3 (rabbitmq/disk_full, pair_freq=3 inside cutoff, verified=True)
        #   - idx 5 (keystone/auth_failure, pair_freq=1, confirmed_at=+4h, verified=True)
        #   - idx 2 (mysql/resource_exhausted, pair_freq=1, confirmed_at=+2h, verified=True)
        # Unverified next:
        #   - idx 4 (rabbitmq/disk_full, confirmed_at=+5h, verified=False)
        #   - idx 1 (rabbitmq/disk_full, confirmed_at=+1h, verified=False)
        assert returned_ids == [
            inserted_ids[3],
            inserted_ids[5],
            inserted_ids[2],
            inserted_ids[4],
            inserted_ids[1],
        ]
    finally:
        with get_connection(cfg, role="rw") as conn:
            conn.execute("DELETE FROM agent.incidents WHERE id = ANY(%s)", (inserted_ids,))
            conn.execute("DELETE FROM ops.job_runs WHERE id = %s", (run_id,))


def test_verify_m2_against_postgres(test_data_dir: Path) -> None:
    _require_db_or_skip()
    assert cli_main(["verify-m2"]) == 0
