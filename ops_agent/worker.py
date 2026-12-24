"""Worker process: claim a case, investigate it, repeat (§3)."""

from __future__ import annotations

import signal
import sys
import time

import psycopg

from ops_agent.agent import investigate
from ops_agent.config import AppConfig
from ops_agent.notebook import LostCaseError
from ops_agent.providers import Provider

IDLE_S = 2.0


def run_worker(cfg: AppConfig, provider: Provider, name: str, once: bool = False,
               reader: Provider | None = None) -> None:
    """Run until stopped, or with once=True until no case is free."""
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    while True:
        try:
            case = investigate(cfg, provider, name, reader=reader)
        except LostCaseError as exc:
            print(f"{name}: {exc}; stopped working on it", flush=True)
            continue
        except psycopg.OperationalError as exc:
            print(f"{name}: database problem: {exc}", file=sys.stderr, flush=True)
            time.sleep(IDLE_S)
            continue
        if case is not None:
            print(f"{name}: case {case['id']} is now {case['status']}", flush=True)
        elif once:
            return
        else:
            time.sleep(IDLE_S)
