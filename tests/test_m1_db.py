"""Postgres integration tests for Milestone 1 (F1, F6, F7, F12)."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

import pytest

from ops_agent.cli import main as cli_main
from ops_agent.config import load_config
from ops_agent.db import get_connection

pytestmark = pytest.mark.skipif(
    os.environ.get("OPS_AGENT_SKIP_DB_TESTS") == "1",
    reason="OPS_AGENT_SKIP_DB_TESTS=1",
)


def test_verify_m1_against_postgres(test_data_dir: Path) -> None:
    assert cli_main(["verify-m1", "--data-dir", str(test_data_dir)]) == 0


def test_load_reset_refuses_when_incidents_exist_without_include_memory(
    test_data_dir: Path,
) -> None:
    cfg = load_config()
    with get_connection(cfg, role="rw") as conn:
        db_name = conn.execute("SELECT current_database() AS db").fetchone()["db"]
        assert db_name == "ops_agent_test"

        existing_incidents = int(
            conn.execute("SELECT COUNT(*) AS cnt FROM agent.incidents").fetchone()["cnt"]
        )
        assert existing_incidents == 0

        before_runs = int(
            conn.execute("SELECT COUNT(*) AS cnt FROM ops.job_runs").fetchone()["cnt"]
        )

        # Insert one confirmed past case into agent.incidents
        conn.execute(
            """
            INSERT INTO agent.incidents
                (case_id, source, error_excerpt, signature_text, signature_hash,
                 component, failure_type, severity, root_cause, confirmed_by, confirmed_at)
            VALUES
                (NULL, 'rabbitmq', 'Disk free limit alarm', 'Disk free limit alarm', 'deadbeef',
                 'rabbitmq', 'disk_full', 'high', 'Runaway debug logs', 'loaspoas', %s)
            """,
            (datetime.now(timezone.utc),),
        )

    # Without --include-memory, load --reset must exit 1 and change nothing
    assert cli_main(["load", "--reset", "--data-dir", str(test_data_dir)]) == 1

    with get_connection(cfg, role="rw") as conn:
        inc_after_refusal = int(
            conn.execute("SELECT COUNT(*) AS cnt FROM agent.incidents").fetchone()["cnt"]
        )
        runs_after_refusal = int(
            conn.execute("SELECT COUNT(*) AS cnt FROM ops.job_runs").fetchone()["cnt"]
        )
        assert inc_after_refusal == 1
        assert runs_after_refusal == before_runs

    # With --include-memory on ops_agent_test, load --reset succeeds and clears agent.incidents
    assert (
        cli_main(["load", "--reset", "--include-memory", "--data-dir", str(test_data_dir)])
        == 0
    )

    with get_connection(cfg, role="rw") as conn:
        inc_after_wipe = int(
            conn.execute("SELECT COUNT(*) AS cnt FROM agent.incidents").fetchone()["cnt"]
        )
        assert inc_after_wipe == 0


def test_f12_reset_refuses_working_db(
    monkeypatch: pytest.MonkeyPatch,
    test_data_dir: Path,
) -> None:
    monkeypatch.setenv("AGENT_DB_NAME", "ops_agent")
    assert (
        cli_main(["load", "--reset", "--include-memory", "--data-dir", str(test_data_dir)])
        == 1
    )
