"""Noticing problems without being told (D39): unhealthy pods, and pages that do not answer."""

from __future__ import annotations

import re
import time
import urllib.error
import urllib.request
from typing import Any

from ops_agent.agent import investigate
from ops_agent.config import AppConfig
from ops_agent.db import get_connection
from ops_agent.kube import KubeUnavailable, settings, unhealthy_pods
from ops_agent.kube_agent import PLAYBOOK, create_kube_case, facts, fix_state
from ops_agent.notebook import add_step, load_steps
from ops_agent.providers import Provider

_CLOSED = ("done", "failed", "expired")
_HASH = "bcdfghjklmnpqrstvwxz2456789"  # the letters Kubernetes makes pod suffixes from


def app_name(pod: str) -> str:
    """The part of a pod's name that survives a restart: cartservice-5d8f7c9b6-x2x4z -> cartservice."""
    return re.sub(rf"(-[{_HASH}]{{6,10}})?-[{_HASH}]{{5}}$|-\d+$", "", pod)


def failures(cfg: AppConfig) -> dict[tuple[str, str], str]:
    """What fails right now: (namespace, app or page) -> how."""
    found = {}
    for namespace in settings(cfg)["namespaces"]:
        for pod, status in unhealthy_pods(cfg, namespace):
            found[namespace, app_name(pod)] = f"Pods of {app_name(pod)} are not healthy ({status})."
    for url in cfg.raw["watch"]["pages"]:
        try:
            urllib.request.urlopen(url, timeout=10).close()
        except urllib.error.HTTPError as exc:
            found[settings(cfg)["namespace"], url] = f"The page {url} answers with error {exc.code}."
        except (OSError, ValueError):
            found[settings(cfg)["namespace"], url] = f"The page {url} does not answer."
    return found


def _open_case(cfg: AppConfig, namespace: str) -> tuple[dict[str, Any], list[dict[str, Any]]] | None:
    """The namespace's latest case, if someone or something still has to act on it."""
    with get_connection(cfg) as conn:
        case = conn.execute(
            "SELECT c.* FROM agent.cases c JOIN ops.job_runs r ON r.id = c.job_run_id "
            "WHERE r.playbook = %s AND r.job_name = %s ORDER BY c.id DESC LIMIT 1",
            (PLAYBOOK, f"kubernetes: {namespace}")).fetchone()
        steps = load_steps(conn, case["id"]) if case else []
    if case is None or (case["status"] in _CLOSED and not (
            case["status"] == "done" and (case["report"] or {}).get("fix") and fix_state(steps) == "approved")):
        return None
    return case, steps


class Watcher:
    def __init__(self, cfg: AppConfig, clock: Any = time.monotonic) -> None:
        self.cfg, self.clock = cfg, clock
        self.seen: dict[tuple[str, str], list[float]] = {}  # failure -> [first seen, last seen]
        self.handled: set[tuple[str, str]] = set()

    def look(self) -> list[int]:
        """One round. Returns the new cases."""
        now, wait = self.clock(), self.cfg.raw["watch"]["fail_for_s"]
        current = failures(self.cfg)
        for key in current:
            self.seen.setdefault(key, [now, now])[1] = now
        for key in [k for k, (_, last) in self.seen.items() if now - last >= wait]:
            # A crashing pod looks fine for a moment after each restart, so one good look is not a recovery.
            del self.seen[key]
            self.handled.discard(key)
        due: dict[str, list[tuple[str, str]]] = {}
        for key in current:
            if key not in self.handled and now - self.seen[key][0] >= wait:
                due.setdefault(key[0], []).append(key)
        opened = []
        for namespace, keys in due.items():
            names, texts = [k[1] for k in keys], [current[k] for k in keys]
            if found := _open_case(self.cfg, namespace):
                case, steps = found
                known = {n for s in steps if s["kind"] == "system_note"
                         for n in [*s["output"].get("failures", []), *s["output"].get("also_failing", {})]}
                if new := {n: t for n, t in zip(names, texts) if n not in known}:
                    with get_connection(self.cfg) as conn:
                        conn.execute("SELECT 1 FROM agent.cases WHERE id = %s FOR UPDATE", (case["id"],))
                        add_step(conn, self.cfg, case, "system_note", output={"also_failing": new})
            else:
                opened.append(create_kube_case(self.cfg, " ".join(texts), namespace, failures=names))
            self.handled.update(keys)
        return opened


def _queued(cfg: AppConfig) -> list[int]:
    with get_connection(cfg) as conn:
        return [r["id"] for r in conn.execute(
            "SELECT c.id FROM agent.cases c JOIN ops.job_runs r ON r.id = c.job_run_id "
            "WHERE r.playbook = %s AND c.status = 'queued' ORDER BY c.id", (PLAYBOOK,)).fetchall()]


def run_watcher(cfg: AppConfig, provider: Provider, worker: str) -> None:
    watcher = Watcher(cfg)
    print(f"Watching {', '.join(settings(cfg)['namespaces'])}. Ctrl+C stops.", flush=True)
    while True:
        try:
            watcher.look()
        except KubeUnavailable as exc:
            print(f"WARNING: cannot read the cluster: {exc}", flush=True)
        else:
            for case_id in _queued(cfg):  # new ones, and ones a person's check sent back
                investigate(cfg, provider, worker, case_id)
        time.sleep(cfg.raw["watch"]["interval_s"])
