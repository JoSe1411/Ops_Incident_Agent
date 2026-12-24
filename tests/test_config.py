"""Tests for configuration and connect_kwargs (F5)."""

from pytest import MonkeyPatch

from ops_agent.config import DatabaseConfig


def test_connect_kwargs_preserves_special_password_characters(monkeypatch: MonkeyPatch) -> None:
    special_pw = r"a b'c\d"
    monkeypatch.delenv("AGENT_DB_NAME", raising=False)
    monkeypatch.setenv("AGENT_RW_PASSWORD", special_pw)
    cfg = DatabaseConfig(
        host="127.0.0.1",
        port=5432,
        dbname="ops_agent",
        rw_user="agent_rw",
        ro_user="agent_tools_ro",
    )
    kwargs = cfg.connect_kwargs(role="rw")
    assert kwargs["password"] == special_pw
    assert kwargs["host"] == "127.0.0.1"
    assert kwargs["port"] == 5432
    assert kwargs["dbname"] == "ops_agent"
    assert kwargs["user"] == "agent_rw"
