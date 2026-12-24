"""Pytest session setup ensuring tests never touch the working ops_agent database (F12)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

# Force test database before any module loads config or connects to Postgres.
os.environ["AGENT_DB_NAME"] = "ops_agent_test"

from ops_agent.cli import main as cli_main  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def test_data_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Generate synthetic data in a temp dir and initialize ops_agent_test."""
    os.environ["AGENT_DB_NAME"] = "ops_agent_test"
    data_dir = tmp_path_factory.mktemp("synthetic")
    assert cli_main(["generate", "--output-dir", str(data_dir)]) == 0
    if os.environ.get("OPS_AGENT_SKIP_DB_TESTS") != "1":
        assert cli_main(["db-init"]) == 0
        assert (
            cli_main(
                ["load", "--reset", "--include-memory", "--data-dir", str(data_dir)]
            )
            == 0
        )
    return data_dir
