"""D20: the notebook cannot be rewritten, and agent_rw cannot approve or lift that rule.

The hardening script needs a Postgres admin, so it runs here for real against a throwaway
cluster owned by the current user. The working database is never involved.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Iterator

import psycopg
import pytest

from ops_agent.agent import investigate
from ops_agent.cli import main as cli_main
from ops_agent.config import load_config
from ops_agent.db import init_schema
from ops_agent.providers import ProviderError
from test_agent import ScriptedModel

ROOT = Path(__file__).resolve().parent.parent
PG_BIN = Path("/usr/lib/postgresql/16/bin")

pytestmark = pytest.mark.skipif(
    os.environ.get("OPS_AGENT_SKIP_DB_TESTS") == "1",
    reason="OPS_AGENT_SKIP_DB_TESTS=1",
)


def harden_input() -> str:
    """The same SQL, in the same order, as scripts/harden_db.sh."""
    script = (ROOT / "scripts/harden_db.sh").read_text()
    line = next(x for x in script.splitlines() if x.strip().startswith("cat sql/"))
    return "".join((ROOT / name).read_text() for name in line.split()[1:])


@pytest.fixture(scope="module")
def cluster(tmp_path_factory, test_data_dir) -> Iterator[str]:
    """A private Postgres server holding a loaded, hardened 'ops_agent'. Yields its socket dir."""
    if not (PG_BIN / "initdb").exists():
        pytest.fail("PostgreSQL 16 server binaries not found; the hardening SQL is untested")
    data = tmp_path_factory.mktemp("pg") / "data"
    sock = Path("/tmp") / f"opsagent-{os.getpid()}"  # socket paths are limited to 107 characters
    sock.mkdir(mode=0o700)
    subprocess.run(
        [PG_BIN / "initdb", "-D", data, "-U", "postgres", "-A", "trust"],
        check=True, capture_output=True,
    )
    subprocess.run(
        [PG_BIN / "pg_ctl", "-D", data, "-w", "-l", data / "log",
         "-o", f"-c listen_addresses='' -k {sock}", "start"],
        check=True, capture_output=True,
    )
    saved = {k: os.environ.get(k) for k in ("AGENT_DB_HOST", "AGENT_DB_PORT", "AGENT_DB_NAME")}
    try:
        psql(sock, "postgres", (ROOT / "sql/001_bootstrap_db.sql").read_text(),
             "-v", "rw_password=throwaway", "-v", "ro_password=throwaway")
        os.environ.update(AGENT_DB_HOST=str(sock), AGENT_DB_PORT="5432", AGENT_DB_NAME="ops_agent")
        cfg = load_config()
        assert init_schema(cfg) is True
        for _ in range(2):  # running it again must be safe
            psql(sock, "ops_agent", harden_input(), "--single-transaction")
        # The agent's own code still works on the hardened database.
        assert init_schema(cfg) is False
        assert cli_main(["load", "--data-dir", str(test_data_dir)]) == 0
        with connect(sock, "agent_rw") as conn:
            conn.execute(
                "INSERT INTO agent.cases (job_run_id, status, severity, max_steps, max_tokens, attempt)"
                " SELECT min(id), 'running', 'low', 25, 200000, 1 FROM ops.job_runs"
            )
        yield str(sock)
    finally:
        for key, value in saved.items():
            os.environ.pop(key, None) if value is None else os.environ.__setitem__(key, value)
        subprocess.run([PG_BIN / "pg_ctl", "-D", data, "-m", "immediate", "stop"], capture_output=True)
        shutil.rmtree(sock, ignore_errors=True)


def psql(sock, dbname: str, sql: str, *extra: str) -> None:
    result = subprocess.run(
        [PG_BIN / "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", *extra,
         "-h", str(sock), "-U", "postgres", "-d", dbname, "-f", "-"],
        input=sql, text=True, capture_output=True,
    )
    assert result.returncode == 0, result.stderr


def connect(sock, user: str) -> psycopg.Connection:
    return psycopg.connect(host=str(sock), user=user, dbname="ops_agent", autocommit=True)


INSERT_STEP = (
    "INSERT INTO agent.steps (case_id, seq, attempt, kind, status, input)"
    " SELECT id, %s, 1, 'llm_call', 'started', '{\"asked\": 1}' FROM agent.cases LIMIT 1"
)


def test_step_finishes_once_then_is_frozen(cluster: str) -> None:
    with connect(cluster, "agent_rw") as conn:
        conn.execute(INSERT_STEP, (1,))
        with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
            conn.execute("""UPDATE agent.steps SET status='completed', input='{"asked": 2}'""")
        conn.execute("""UPDATE agent.steps SET status='completed', output='{"got": 1}'""")
        for sql in (
            """UPDATE agent.steps SET output='{"got": 2}'""",
            "UPDATE agent.steps SET status='started'",
        ):
            with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
                conn.execute(sql)
        row = conn.execute("SELECT input, output FROM agent.steps WHERE seq = 1").fetchone()
        assert row == ({"asked": 1}, {"got": 1})


@pytest.mark.parametrize("sql", [
    "DELETE FROM agent.steps",
    "TRUNCATE agent.steps",
    "DROP TABLE agent.steps",
    "DROP SCHEMA agent CASCADE",
    "DROP DATABASE ops_agent",
    "ALTER TABLE agent.steps DISABLE TRIGGER USER",
    "DROP TRIGGER append_only_rows ON agent.steps",
    "CREATE OR REPLACE FUNCTION agent.guard_steps() RETURNS trigger LANGUAGE plpgsql"
    " AS 'BEGIN RETURN NEW; END'",
    "SET session_replication_role = replica",
    "SET ROLE agent_owner",
    "SET ROLE agent_approver",
    "CREATE TABLE agent.sneaky (x int)",
    "INSERT INTO agent.approvals DEFAULT VALUES",
    "INSERT INTO agent.incidents DEFAULT VALUES",
    "DELETE FROM agent.cases",
    "UPDATE ops.log_lines SET message = 'nothing happened'",
    "UPDATE agent.severity_changes SET new_severity = 'low'",
    "UPDATE agent.blobs SET content = ''",
    "GRANT INSERT ON agent.approvals TO agent_rw",
])
def test_agent_login_cannot_tamper(cluster: str, sql: str) -> None:
    with connect(cluster, "agent_rw") as conn:
        try:
            conn.execute(sql)
        except psycopg.errors.InsufficientPrivilege:
            return
        # GRANT without the right to grant only warns; what matters is that nothing was granted.
        assert sql.startswith("GRANT")
        assert not conn.execute(
            "SELECT has_table_privilege('agent.approvals', 'INSERT')"
        ).fetchone()[0]


def test_approver_can_approve_but_not_rewrite(cluster: str) -> None:
    with connect(cluster, "agent_approver") as conn:
        privileges = {
            (table, priv)
            for table in ("approvals", "incidents", "steps", "cases", "blobs")
            for priv in ("INSERT", "UPDATE", "DELETE", "TRUNCATE")
            if conn.execute(
                "SELECT has_table_privilege(%s, %s)", (f"agent.{table}", priv)
            ).fetchone()[0]
        }
        assert privileges == {
            ("approvals", "INSERT"), ("steps", "INSERT"),
                ("incidents", "INSERT"), ("incidents", "UPDATE"), ("incidents", "DELETE"),
        }
        conn.execute("UPDATE agent.cases SET status = status")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("UPDATE agent.cases SET report = '{}'")


def test_even_the_admin_hits_the_triggers(cluster: str) -> None:
    """Triggers guard against accidents by any login, not only against agent_rw."""
    with connect(cluster, "postgres") as conn:
        for table in ("steps", "approvals", "severity_changes"):
            with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
                conn.execute(f"TRUNCATE agent.{table}")


def test_m3_runs_end_to_end_on_the_hardened_database(cluster: str) -> None:
    """Every write the loop makes is covered by the grants, and verify-m3 passes there."""
    with connect(cluster, "agent_rw") as conn:
        runs = conn.execute(
            "SELECT r.id, min(l.id), max(l.source) FROM ops.job_runs r"
            " JOIN ops.log_lines l ON l.job_run_id = r.id AND l.level = 'ERROR'"
            " WHERE r.status = 'failed' AND r.environment = 'lab'"
            " AND r.id NOT IN (SELECT job_run_id FROM agent.cases)"
            " GROUP BY r.id ORDER BY r.id LIMIT 2"
        ).fetchall()
    assert len(runs) == 2
    cfg = load_config()
    for run_id, _, _ in runs:
        assert cli_main(["intake", str(run_id)]) == 0

    _, line_id, source = runs[0]
    report = {
        "outcome": "root_cause_found", "component": "rabbitmq", "failure_type": "disk_full",
        "confidence": "low", "claims": [{"statement": "x" * 70_000, "evidence_line_ids": [line_id]}],
        "ruled_out": [], "proposed_fix": [], "proposed_actions": [], "suggested_severity": "critical",
    }
    done = investigate(
        cfg, ScriptedModel([("find_errors", {"source": source})], [("submit_report", report)]), "w"
    )
    assert (done["status"], done["severity"]) == ("awaiting_approval", "critical")
    assert investigate(cfg, ScriptedModel(ProviderError("HTTP 400")), "w")["status"] == "failed"
    with connect(cluster, "agent_rw") as conn:
        assert conn.execute("SELECT count(*) FROM agent.blobs").fetchone()[0] > 0
    assert cli_main(["verify-m3"]) == 0


def test_approval_through_the_cli_with_the_real_approver_login(cluster: str, monkeypatch, capsys) -> None:
    from ops_agent import cli

    monkeypatch.setattr("getpass.getpass", lambda *_: "typed")
    with connect(cluster, "agent_rw") as conn:
        case_id, run_id = conn.execute(
            "SELECT id, job_run_id FROM agent.cases WHERE status = 'awaiting_approval'").fetchone()
    monkeypatch.setattr(cli, "current_user", lambda: "mallory")
    assert cli_main(["approve", str(case_id)]) == 1
    assert "mallory is not in [people] approvers" in capsys.readouterr().err
    monkeypatch.setattr(cli, "current_user", lambda: "loaspoas")
    assert cli_main(["severity", str(case_id), "high", "--reason", "less urgent"]) == 0
    assert cli_main(["approve", str(case_id), "--actions", "ticket"]) == 0
    out = capsys.readouterr().out
    with connect(cluster, "agent_rw") as conn:
        approver, actions = conn.execute(
            "SELECT approver, approved_actions FROM agent.approvals WHERE case_id = %s", (case_id,)
        ).fetchone()
        assert approver == "loaspoas"
        assert actions[0]["body"] in out  # stored exactly as shown
        assert conn.execute("SELECT status, severity FROM agent.cases WHERE id = %s", (case_id,)
                            ).fetchone() == ("acting", "high")
    # Every write of the acting worker is covered by the grants too.
    cfg = load_config()
    cfg.raw["actions"].update(tries=1, wait_s=0, timeout_s=0.2)
    cfg.raw["tickets"]["base_url"] = "http://127.0.0.1:9"  # nothing listens there
    assert investigate(cfg, ScriptedModel(), "w")["status"] == "awaiting_approval"
    assert cli_main(["reject", str(case_id), "--reason", "checked by hand"]) == 0
