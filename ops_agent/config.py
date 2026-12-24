"""Configuration and .env loader for Ops Incident Agent."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_PATH = Path("config.toml")
DEFAULT_ENV_PATH = Path(".env")


def load_dotenv(env_path: Path = DEFAULT_ENV_PATH) -> None:
    """Load key=value pairs from a .env file into os.environ if not already set."""
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key:
            os.environ.setdefault(key, value)


@dataclass(frozen=True)
class DatabaseConfig:
    """PostgreSQL connection configuration (credentials come from environment)."""

    host: str
    port: int
    dbname: str
    rw_user: str
    ro_user: str

    def connect_kwargs(self, role: str = "rw", password: str = "") -> dict[str, Any]:
        """Build keyword arguments for psycopg.connect() for 'rw', 'ro' or 'approver'.

        The approver's password is typed by a person and passed in, never read from .env (D20).
        """
        host = os.environ.get("AGENT_DB_HOST", self.host)
        port = int(os.environ.get("AGENT_DB_PORT", str(self.port)))
        dbname = os.environ.get("AGENT_DB_NAME", self.dbname)
        if role == "rw":
            user = os.environ.get("AGENT_RW_USER", self.rw_user)
            password = os.environ.get("AGENT_RW_PASSWORD", "")
        elif role == "ro":
            user = os.environ.get("AGENT_RO_USER", self.ro_user)
            password = os.environ.get("AGENT_RO_PASSWORD", "")
        elif role == "approver":
            user = "agent_approver"
        else:
            raise ValueError(f"Unknown DB role: {role!r}")

        kwargs: dict[str, Any] = {
            "host": host,
            "port": port,
            "dbname": dbname,
            "user": user,
        }
        if password:
            kwargs["password"] = password
        return kwargs


@dataclass(frozen=True)
class AppConfig:
    """Loaded application configuration."""

    raw: dict[str, Any]
    database: DatabaseConfig
    root_dir: Path

    @property
    def synthetic_dir(self) -> Path:
        rel = self.raw.get("synthetic", {}).get("output_dir", "data/synthetic")
        p = Path(rel)
        return p if p.is_absolute() else self.root_dir / p

    @property
    def synthetic_seed(self) -> int:
        return int(self.raw.get("synthetic", {}).get("seed", 42))


def load_config(
    config_path: Path | str = DEFAULT_CONFIG_PATH,
    env_path: Path | str = DEFAULT_ENV_PATH,
) -> AppConfig:
    """Load .env secrets and TOML configuration."""
    cfg_path = Path(config_path).resolve()
    e_path = Path(env_path)
    if not e_path.is_absolute():
        e_path = cfg_path.parent / e_path
    load_dotenv(e_path)

    with cfg_path.open("rb") as f:
        raw = tomllib.load(f)

    db_raw = raw.get("database", {})
    db_cfg = DatabaseConfig(
        host=str(db_raw.get("host", "127.0.0.1")),
        port=int(db_raw.get("port", 5432)),
        dbname=str(db_raw.get("dbname", "ops_agent")),
        rw_user=str(db_raw.get("rw_user", "agent_rw")),
        ro_user=str(db_raw.get("ro_user", "agent_tools_ro")),
    )
    return AppConfig(raw=raw, database=db_cfg, root_dir=cfg_path.parent)
