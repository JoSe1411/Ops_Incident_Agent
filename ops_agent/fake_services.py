"""Fake CI and fake ticket service: small HTTP servers standing in for the real ones (§3, §14).

Each keeps its own record file, separate from the agent's notebook, so tests can count what
really happened. Neither removes duplicates by tag: avoiding them is the worker's job (§9.3).
"""

from __future__ import annotations

import hmac
import json
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from ops_agent.config import AppConfig
from ops_agent.db import get_connection

FAULTS = ("slow", "lost_reply", "down")


class _Handler(BaseHTTPRequestHandler):
    server: FakeService

    def do_POST(self) -> None:
        fault = self.server.fault
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if not self._allowed():
            return
        try:
            request = json.loads(body)
            status, reply = self.server.create(request)
        except (ValueError, KeyError, TypeError) as exc:
            status, reply = 400, {"error": f"bad request: {type(exc).__name__}"}
        if fault == "lost_reply":  # the work is done, the caller never hears about it
            self.close_connection = True
            return
        if fault == "slow":
            time.sleep(self.server.slow_s)
        self._reply(status, reply)

    def do_GET(self) -> None:
        if self._allowed():
            tag = parse_qs(urlsplit(self.path).query).get("tag", [""])[0]
            self._reply(200, {"items": self.server.find(tag)})

    def _allowed(self) -> bool:
        if self.server.fault == "down":
            self.close_connection = True
            return False
        sent = self.headers.get("Authorization", "")
        if not hmac.compare_digest(sent.encode(), f"Bearer {self.server.token}".encode()):
            self._reply(401, {"error": "wrong or missing token"})
            return False
        if urlsplit(self.path).path != "/items":
            self._reply(404, {"error": "not found"})
            return False
        return True

    def _reply(self, status: int, payload: dict[str, Any]) -> None:
        data = json.dumps(payload).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass  # the caller gave up or was killed; the work stays done

    def log_message(self, *args: Any) -> None:
        pass


class FakeService(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self, base_url: str, token: str, records: Path, fault: str | None = None, slow_s: float = 30
    ) -> None:
        if not token:
            raise ValueError("the service token is empty; set it in .env")
        url = urlsplit(base_url)
        self.token, self.path, self.fault, self.slow_s = token, records, fault, slow_s
        self.lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch()
        self.records = [json.loads(line) for line in self.path.read_text().splitlines()]
        super().__init__((url.hostname, url.port), _Handler)

    def record(self, entry: dict[str, Any]) -> None:
        entry["at"] = datetime.now(timezone.utc).isoformat()
        with self.path.open("a") as f:
            f.write(json.dumps(entry) + "\n")
        self.records.append(entry)

    def find(self, tag: str) -> list[dict[str, Any]]:
        with self.lock:
            return [{"id": r["id"]} for r in self.records if r.get("tag") == tag]

    def create(self, request: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        raise NotImplementedError


class FakeTickets(FakeService):
    def create(self, request: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """A new ticket, or with "ticket": <id> an addition to that one."""
        with self.lock:
            parent = request.get("ticket")
            if parent is not None and parent not in {r["id"] for r in self.records}:
                return 404, {"error": f"no ticket {parent}"}
            ticket = {"id": parent or len(self.records) + 1, "added": parent is not None, "tag": str(request["tag"]),
                      "summary": str(request["summary"]), "body": str(request["body"])}
            self.record(ticket)
        return 201, {"id": ticket["id"]}


class FakeCI(FakeService):
    """Starts runs of the allowed jobs, writes them to ops.job_runs, one at a time per job."""

    def __init__(self, cfg: AppConfig, *args: Any, run_s: float = 5, result: str = "succeeded",
                 **kwargs: Any) -> None:
        self.cfg, self.run_s, self.result = cfg, run_s, result
        super().__init__(*args, **kwargs)
        for run_id in self._running():  # cut off when the CI was last stopped
            self._finish(run_id, "failed")

    def _running(self) -> dict[int, str]:
        """Run id -> job name."""
        running: dict[int, str] = {}
        for r in self.records:
            if "job" in r:
                running[r["id"]] = r["job"]
            else:
                running.pop(r["finished"], None)
        return running

    def create(self, request: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        job, tag, source = str(request["job"]), str(request["tag"]), int(request["rerun_of"])
        if job not in self.cfg.raw["ci"]["allowed_jobs"]:
            return 403, {"error": f"this token may not run {job}"}
        with self.lock:
            if job in self._running().values():
                return 409, {"error": f"{job} is already running"}
            with get_connection(self.cfg) as conn:
                # A repeated tag reuses the row (tag is unique there); our records count both starts.
                row = conn.execute(
                    """
                    INSERT INTO ops.job_runs (job_name, environment, playbook, commit_sha, hosts,
                                              status, started_at, tag)
                    SELECT job_name, environment, playbook, commit_sha, hosts, 'running',
                           clock_timestamp(), %s
                    FROM ops.job_runs WHERE id = %s AND job_name = %s
                    ON CONFLICT (tag) DO UPDATE SET status = 'running', finished_at = NULL
                    RETURNING id
                    """,
                    (tag, source, job),
                ).fetchone()
            if row is None:
                return 404, {"error": f"{job} has no run {source}"}
            self.record({"id": row["id"], "tag": tag, "job": job})
        timer = threading.Timer(self.run_s, self._finish, (row["id"], self.result))
        timer.daemon = True
        timer.start()
        return 201, {"id": row["id"]}

    def _finish(self, run_id: int, status: str) -> None:
        with get_connection(self.cfg) as conn:
            conn.execute(
                "UPDATE ops.job_runs SET status = %s, finished_at = clock_timestamp() WHERE id = %s",
                (status, run_id),
            )
        with self.lock:
            self.record({"finished": run_id, "status": status})
