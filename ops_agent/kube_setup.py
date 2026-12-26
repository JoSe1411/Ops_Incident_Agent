"""Making a cluster ready for the agent, and the break-and-investigate runs (§19.3, §19.10).

This is the only module that changes a cluster. It is run by a person; the agent has no path to it.
"""

from __future__ import annotations

import fcntl
import json
import os
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import IO, Any, Callable

from ops_agent.agent import investigate
from ops_agent.config import AppConfig
from ops_agent.db import get_connection
from ops_agent.fallback import why_skip
from ops_agent.kube import CLUSTER_WIDE, NAMESPACED, KubeUnavailable, practice_app, run_kubectl, settings
from ops_agent.kube_agent import baseline, create_kube_case
from ops_agent.notebook import load_steps
from ops_agent.providers import Provider, ProviderUnavailable

ACCOUNT = "ops-agent"
CLUSTER, CONTEXT = "shop", "kind-shop"
_RESOURCES = {"persistentvolume": "persistentvolumes", "storageclass": "storageclasses.storage.k8s.io",
              "node": "nodes"}


class Admin:
    """kubectl with rights to change one cluster. `kubeconfig` None means the person's own default file."""

    def __init__(self, context: str, kubeconfig: Path | None = None) -> None:
        self.context = context
        self.env = {**os.environ, **({"KUBECONFIG": str(kubeconfig)} if kubeconfig else {})}

    def __call__(self, *args: str, stdin: str | None = None, timeout: float = 900) -> str:
        done = subprocess.run(["kubectl", f"--context={self.context}", *args], input=stdin, text=True,
                              capture_output=True, env=self.env, timeout=timeout)
        if done.returncode:
            raise KubeUnavailable(f"kubectl {' '.join(args[:4])} failed: {done.stderr.strip()[:800]}")
        return done.stdout


def rbac(namespaces: list[str]) -> list[dict[str, Any]]:
    """The account and its read-only rights. The built-in role `view` cannot read Secrets."""
    api, home = "rbac.authorization.k8s.io", namespaces[0]
    subject = [{"kind": "ServiceAccount", "name": ACCOUNT, "namespace": home}]
    read = {"verbs": ["get", "list"]}

    def binding(kind: str, name: str, role: str, namespace: str | None = None) -> dict[str, Any]:
        return {"apiVersion": f"{api}/v1", "kind": kind,
                "metadata": {"name": name} | ({"namespace": namespace} if namespace else {}),
                "subjects": subject, "roleRef": {"apiGroup": api, "kind": "ClusterRole", "name": role}}

    return [
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": ACCOUNT, "namespace": home}},
        *(binding("RoleBinding", "ops-agent-view", "view", ns) for ns in namespaces),
        {"apiVersion": f"{api}/v1", "kind": "ClusterRole", "metadata": {"name": "ops-agent-cluster-read"},
         "rules": [{"apiGroups": [""], "resources": ["nodes", "persistentvolumes"], **read},
                   {"apiGroups": ["storage.k8s.io"], "resources": ["storageclasses"], **read}]},
        binding("ClusterRoleBinding", "ops-agent-cluster-read", "ops-agent-cluster-read"),
    ]


def make_account(cfg: AppConfig, admin: Admin) -> None:
    """Create the read-only account and write a kubeconfig that holds only its token."""
    namespaces = settings(cfg)["namespaces"]
    admin("apply", "-f", "-", stdin=json.dumps(
        {"apiVersion": "v1", "kind": "List", "items": rbac(namespaces)}))
    token = admin("create", "token", ACCOUNT, "-n", namespaces[0], "--duration=720h").strip()
    # The full config also holds the person's own login; only the cluster's address and CA are kept.
    cluster = json.loads(admin("config", "view", "--raw", "--minify", "--flatten", "-o", "json"))["clusters"][0]
    path, name = cfg.root_dir / settings(cfg)["kubeconfig"], settings(cfg)["context"]
    path.parent.mkdir(mode=0o700, exist_ok=True)
    path.unlink(missing_ok=True)
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
        json.dump({"apiVersion": "v1", "kind": "Config", "current-context": name, "clusters": [cluster],
                   "users": [{"name": ACCOUNT, "user": {"token": token}}],
                   "contexts": [{"name": name, "context": {
                       "cluster": cluster["name"], "user": ACCOUNT, "namespace": namespaces[0]}}]}, file)


def account_problems(cfg: AppConfig) -> list[str]:
    """Ask the cluster what the account may do. Empty means: every needed read, and nothing else."""
    namespaces = settings(cfg)["namespaces"]
    wanted: list[tuple[bool, tuple[str, ...]]] = []
    plural = {k: k + ("" if k.endswith("s") else "es" if k == "ingress" else "s") for k in NAMESPACED}
    plural |= {"ingress": "ingresses", "networkpolicy": "networkpolicies"}
    for ns in namespaces:
        for kind in plural.values():
            wanted += [(True, (verb, kind, "-n", ns)) for verb in ("get", "list")]
            wanted += [(False, (verb, kind, "-n", ns)) for verb in ("create", "update", "patch", "delete")]
        wanted += [(True, ("get", "pods/log", "-n", ns)), (True, ("list", "events", "-n", ns))]
        wanted += [(False, (*what, "-n", ns)) for what in (
            ("get", "secrets"), ("list", "secrets"), ("create", "secrets"), ("create", "pods/exec"),
            ("create", "pods/portforward"), ("create", "serviceaccounts/token"),
            ("create", "rolebindings.rbac.authorization.k8s.io"))]
    for kind in CLUSTER_WIDE:
        wanted += [(verb == "list", (verb, _RESOURCES[kind])) for verb in ("list", "create", "patch", "delete")]
    wanted += [(False, ("get", kind, "-n", "kube-system")) for kind in ("pods", "secrets", "configmaps")
               if "kube-system" not in namespaces]

    def ask(item: tuple[bool, tuple[str, ...]]) -> str | None:
        expected, question = item
        done = run_kubectl(cfg, "auth", "can-i", *question)
        answer = done.stdout.strip().split("\n")[-1]
        if answer not in ("yes", "no"):
            return f"no answer for {' '.join(question)}: {done.stderr.strip()[:200]}"
        return None if (answer == "yes") == expected else \
            f"the account {'cannot' if expected else 'CAN'} {' '.join(question)}"

    with ThreadPoolExecutor(8) as pool:
        return [p for p in pool.map(ask, wanted) if p]


# --- the practice shop on kind ---


def claim_shop(cfg: AppConfig) -> IO[str]:
    """Only one command may rebuild the shop at a time. Held until the returned file is closed or we exit."""
    path = cfg.root_dir / ".kube" / "shop.lock"
    path.parent.mkdir(mode=0o700, exist_ok=True)
    file = open(path, "w")
    try:
        fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        file.close()
        raise KubeUnavailable("another ops-agent command is using the practice shop; wait for it to finish") from None
    return file


def _shop_admin(cfg: AppConfig) -> Admin:
    path = cfg.root_dir / ".kube" / "shop-admin.kubeconfig"  # never the person's own ~/.kube/config
    if not path.is_file():
        raise KubeUnavailable("the practice cluster does not exist yet; run ops-agent k8s-setup")
    return Admin(CONTEXT, path)


def _app(cfg: AppConfig) -> tuple[str, dict[str, Any]]:
    if not (app := practice_app(cfg)):
        raise KubeUnavailable("no practice app chosen; set [kubernetes] app in config.toml or KUBE_APP")
    return app


def shop_namespace(cfg: AppConfig) -> str:
    """Where the practice app runs: the first of its namespaces."""
    return settings(cfg)["namespaces"][0]


def _scenarios(cfg: AppConfig) -> Path:
    return cfg.root_dir / _app(cfg)[1]["scenarios"]


def reset_shop(cfg: AppConfig) -> Admin:
    """A fresh, healthy app. Deleting the namespace also ends the account's token, so that is remade."""
    admin, shop = _shop_admin(cfg), shop_namespace(cfg)
    admin("delete", "namespace", shop, "--ignore-not-found", "--wait=true")
    admin("create", "namespace", shop)
    # A ConfigMap over 256 KB cannot carry kubectl's last-applied note, so such an app applies on the server.
    server_side = ["--server-side", "--force-conflicts"] if _app(cfg)[1].get("server_side") else []
    admin("-n", shop, "apply", *server_side, "-f", str(cfg.root_dir / _app(cfg)[1]["manifest"]))
    make_account(cfg, admin)
    admin("-n", shop, "wait", "--for=condition=Available", "deployment", "--all", "--timeout=840s")
    return admin


def setup_shop(cfg: AppConfig) -> None:
    path = cfg.root_dir / ".kube" / "shop-admin.kubeconfig"
    path.parent.mkdir(mode=0o700, exist_ok=True)
    try:
        have = subprocess.run(["kind", "get", "clusters"], capture_output=True, text=True)
        verb = ["export", "kubeconfig"] if CLUSTER in have.stdout.split() else ["create", "cluster", "--wait", "120s"]
        if have.returncode or subprocess.run(
                ["kind", *verb, "--name", CLUSTER, "--kubeconfig", str(path)]).returncode:
            raise KubeUnavailable(f"kind could not make the cluster. {have.stderr.strip()[:400]}")
    except FileNotFoundError:
        raise KubeUnavailable("kind is not installed or not on PATH") from None
    path.chmod(0o600)
    reset_shop(cfg)


def load_scenarios(cfg: AppConfig, ids: list[str]) -> list[dict[str, Any]]:
    found = {(d := json.loads(p.read_text()))["id"]: d for p in sorted(_scenarios(cfg).glob("*.json"))}
    if missing := [i for i in ids if i not in found]:
        raise ValueError(f"no scenario {', '.join(missing)}; there are: {', '.join(found)}")
    return [found[i] for i in ids] if ids else list(found.values())


def _do(admin: Admin, step: dict[str, Any], shop: str, timeout: float = 900) -> None:
    if "patch" in step:
        kind = ["--type=json"] if isinstance(step["body"], list) else ["--type=strategic"]
        admin("-n", shop, "patch", step["patch"], *kind, "-p", json.dumps(step["body"]))
    elif "apply" in step:
        admin("-n", shop, "apply", "-f", "-", stdin=json.dumps(step["apply"]))
    elif "outage" in step:
        label = step["outage"] if "=" in step["outage"] else f"app={step['outage']}"  # an app name, or a label
        admin("-n", shop, "delete", "replicaset", "-l", label)
    elif step["run"][0] == "kubectl":
        namespace = [] if "-n" in step["run"] else ["-n", shop]
        admin(*namespace, *step["run"][1:], timeout=timeout)
    else:  # docker or kind, from our own scenario files
        # The images are public, so a broken login helper in the person's own Docker settings must not matter.
        with tempfile.TemporaryDirectory() as empty:
            done = subprocess.run(step["run"], capture_output=True, text=True, timeout=timeout,
                                  env={**os.environ, "DOCKER_CONFIG": empty})
        if done.returncode:
            raise KubeUnavailable(f"{' '.join(step['run'])} failed: {done.stderr.strip()[:400]}")


PAGE_TRIES = 6  # a Service spreads requests over its pods, so one fetch can miss a fault in one version


def _seen(admin: Admin, shop: str, check: dict[str, Any]) -> str:
    """What a check looks at: a page fetched through the API server, or a kubectl command's output.

    An error counts as output, because "no endpoints available" is often the very thing to see.
    """
    if "page" in check:
        service, _, path = check["page"].partition("/")
        asks = [("get", "--raw", f"/api/v1/namespaces/{shop}/services/{service}/proxy/{path}")] * PAGE_TRIES
    else:
        asks = [("-n", shop, *check["kubectl"])]
    seen = []
    for ask in asks:
        try:
            seen.append(admin(*ask, timeout=30))
        except (KubeUnavailable, subprocess.SubprocessError) as exc:
            seen.append(str(exc))
    return "\n".join(seen)


HEALTHY_WAIT_S, HEALTHY_TRIES = 15, 8


def healthy_first(admin: Admin, shop: str, checks: list[dict[str, Any]]) -> list[bool]:
    """The checks on the fresh app. A Deployment can be Available before the app answers, so wait a little."""
    for tries_left in range(HEALTHY_TRIES - 1, -1, -1):
        found = fault_shows(admin, shop, checks)
        if not any(found) or not tries_left:
            return found
        time.sleep(HEALTHY_WAIT_S)
    raise AssertionError("not reached")


def fault_shows(admin: Admin, shop: str, checks: list[dict[str, Any]]) -> list[bool]:
    """For each of a scenario's `shows` checks: does it hold now? `has` wants the text, `lacks` wants it gone."""
    found = []
    for check in checks:
        text = _seen(admin, shop, check)
        found.append(check["has"] in text if "has" in check else check["lacks"] not in text)
    return found


CLEANUP_TIMEOUT_S = 120


def clean_up(admin: Admin, scenario: dict[str, Any], shop: str) -> None:
    """Undo what a scenario left outside the shop's namespace.

    The shop goes first: a volume that a pod or claim still uses cannot be deleted, and kubectl would
    wait for it until its timeout (place-07 cost 15 minutes this way). Each step gets a short timeout,
    and a failed one is only reported, so the next scenario still runs.
    """
    if not scenario.get("cleanup"):
        return
    steps = [("namespace", None), *(("step", step) for step in scenario["cleanup"])]
    for what, step in steps:
        try:
            if step is None:
                admin("delete", "namespace", shop, "--ignore-not-found", "--wait=true", timeout=CLEANUP_TIMEOUT_S)
            else:
                _do(admin, step, shop, timeout=CLEANUP_TIMEOUT_S)
        except (KubeUnavailable, subprocess.SubprocessError) as exc:
            print(f"WARNING: cleanup of {scenario['id']} ({what}) failed: {exc}")


def _patiently(cfg: AppConfig, provider: Provider, ask: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    """Ask again after a short outage, while the shop is still broken. A used-up daily quota ends it."""
    for tries_left in (3, 2, 1, 0):
        try:
            return ask()
        except ProviderUnavailable as exc:
            if not tries_left or _quota_used(cfg, provider):
                raise
            print(f"no model right now, trying again in {cfg.raw['fallback']['breaker_skip_s']} s: {exc}", flush=True)
            time.sleep(cfg.raw["fallback"]["breaker_skip_s"])
    raise AssertionError("not reached")


def _quota_used(cfg: AppConfig, provider: Provider) -> bool:
    return why_skip(cfg, provider.name) == "daily request quota used"


def run_scenarios(
    cfg: AppConfig, provider: Provider | None, worker: str, ids: list[str], with_baseline: bool,
    settle_s: float = 90,
) -> Path:
    """Break the shop, let the agent look, and save everything for a person to grade (D40).

    Without a provider it only breaks the shop and shows the pods, to check the scenarios themselves.
    """
    scenarios, unfinished = load_scenarios(cfg, ids), []
    app, shop = _app(cfg)[0], shop_namespace(cfg)
    out = cfg.root_dir / "data" / "eval" / "k8s" / (datetime.now().strftime("%Y%m%d-%H%M%S") + f"-{app}")
    out.mkdir(parents=True)
    for i, scenario in enumerate(scenarios):
        if provider and _quota_used(cfg, provider):
            print(f"\nThe daily model quota is used up. Not run or not finished; run these again tomorrow:\n"
                  f"  ops-agent k8s-run {'--baseline ' if with_baseline else ''}"
                  f"{' '.join([*unfinished, *(s['id'] for s in scenarios[i:])])}")
            return out
        print(f"\n=== {scenario['id']}: {scenario['symptom']}", flush=True)
        result: dict[str, Any] = {**scenario, "app": app, "grade": None}
        admin = None
        try:
            admin = reset_shop(cfg)
            checks = scenario.get("shows", [])
            before = healthy_first(admin, shop, checks)
            for step in scenario["steps"]:
                _do(admin, step, shop)
            time.sleep(settle_s)
            result["pods"] = admin("-n", shop, "get", "pods", "-o", "wide")
            print(result["pods"])
            if checks:  # the fault must be new: absent on the healthy app, present after breaking it
                after = fault_shows(admin, shop, checks)
                result["fault_shows"] = all(after) and not any(before)
                result["shows_result"] = [{"check": c, "before": b, "after": a}
                                          for c, b, a in zip(checks, before, after)]
                print(f"fault shows: {'yes' if result['fault_shows'] else 'NO'} {result['shows_result']}")
            if provider:
                if with_baseline:
                    result["baseline"] = _patiently(
                        cfg, provider, lambda: baseline(cfg, provider, scenario["symptom"], shop))
                case_id = create_kube_case(cfg, scenario["symptom"], shop)

                def look() -> dict[str, Any]:
                    case = investigate(cfg, provider, worker, case_id)  # carries on where the case stopped
                    if case["status"] == "waiting_for_model":
                        raise ProviderUnavailable(f"case {case_id} is waiting for a model")
                    return case

                case = _patiently(cfg, provider, look)
                with get_connection(cfg) as conn:
                    steps = load_steps(conn, case_id)
                result |= {"case_id": case_id, "status": case["status"], "stop_reason": case["stop_reason"],
                           "steps_used": case["steps_used"], "tokens_used": case["tokens_used"],
                           "report": case["report"], "steps": steps}
                for who in ("report", "baseline"):
                    if answer := result.get(who):
                        print(f"{who:>9}: {answer['outcome']} | {answer['object']} | {answer['cause']}")
            print(f"   answer: {scenario['cause']}\n    proof: {'; '.join(scenario['proof'])}")
        except Exception as exc:  # one broken scenario must not lose the others
            result["error"] = f"{type(exc).__name__}: {exc}"
            unfinished.append(scenario["id"])
            print(f"ERROR: {result['error']}")
        finally:
            (out / f"{scenario['id']}.json").write_text(json.dumps(result, indent=2, default=str))
            if admin:
                clean_up(admin, scenario, shop)
    if unfinished:
        print(f"\nNot finished: {' '.join(unfinished)}")
    return out
