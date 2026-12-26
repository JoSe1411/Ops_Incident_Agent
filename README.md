# Ops incident agent

An AI agent that investigates incidents on Kubernetes. When part of an application breaks, it reads the live cluster through a read-only `kubectl` tool and a read-only cluster account, writes a report in which every claim cites a line of `kubectl` output, and proposes a fix: a YAML diff, one `kubectl patch` command, a rollback and a success check. A person approves or rejects it and applies the fix; the agent cannot change the cluster.

It started as an agent for failed deployment jobs, on synthetic Ansible and OpenStack logs with a fake CI and a fake ticket service. That first version is still here, tested, and described further down.

No agent framework is used: the loop, the worker leases, the recovery after crashes and the model fallback are written in Python on top of PostgreSQL.

## Status

This is a learning project that runs on one laptop: a local kind cluster with a demo shop for the Kubernetes cases, and synthetic logs with fake services for the first version.

- **Built and tested:** everything described below. The automated tests use scripted stand-ins for the model and for `kubectl`.
- **Kubernetes, graded result (Dec 24, 2026):** after the fixes in MASTER_PLAN.md §19.5 and §19.13, 12 scenarios were run again on Gemini 3.5 Flash-Lite in GitHub Actions and graded by a person. The agent named the right root cause in **9 of 12**. **4 of 12** also came with a fix that would work; 4 more had the right cause with a fix Kubernetes would refuse or that guesses a value, and 1 kept no fix. It was wrong in 2 (an object it called missing was in another namespace) and not sure in 1. These 12 were picked because they went wrong in the first run, so they are harder than average. No fix has been applied to the cluster yet.
- **Kubernetes, an app it had never seen (Dec 25, 2026):** the agent was then run once, with no changes, on Istio's Bookinfo book store, in 10 new scenarios. It named the right root cause in **7 of 10**, each with a fix that would work, and was never wrong: in the other 3 it said "not sure". A single model call given the same symptom, pod list and events was also right in 7, but in different cases: it missed the 3 where every pod was healthy and the fault was in a Service or a setting, and the agent got 2 of those. Fixes were read, not applied.
- **Kubernetes, a much bigger unseen app (Dec 26, 2026):** then, again with no changes, on OpenTelemetry's Astronomy Shop: 23 services in about a dozen languages with Kafka and a full monitoring stack, in 12 new scenarios. The agent named the right root cause in **11 of 12** and was never wrong; it said "not sure" once. **7 of 12** came with a fix that would work; 4 more had the right cause with a fix that changes the wrong field, guesses a value, or was refused. The one-call model was right in 6. Fixes were read, not applied.
- **Kubernetes, first practice run:** all 37 scenarios ran once. Not graded by a person: a first reading put the agent at 26 of 37 right and a one-call baseline at 16.
- **Not measured yet:** diagnosis accuracy on the synthetic deployment jobs. That evaluation is built, but no real model has been run through it. Gemini and Groq have answered real requests in the Kubernetes runs; OpenRouter has not yet.
- **Not guaranteed:** exactly-once actions. If a request from a dead worker is still travelling when the next worker looks, the action could happen twice. Only a service that rejects repeated tags can close that gap.

### Measured results

Written by code from the saved test results. `ops-agent verify-m10` fails if this table and the results differ. "Tag check" is the step where a new worker asks the service "did this already happen?" before it sends anything again.

<!-- measured: start -->
| Test | Result |
|---|---|
| Worker killed with `kill -9` while acting, tag check on | 100 cases. Re-run executed 1 time: 100. Ticket opened 1 time: 100. Notebook steps lost: 0, duplicated: 0 |
| Worker killed with `kill -9` while acting, tag check off | 100 cases. Re-run executed 1 time: 67, 2 times: 33. Ticket opened 1 time: 63, 2 times: 37. Notebook steps lost: 0, duplicated: 0 |
| Service did the work, reply lost, tag check on | 100 cases. Re-run executed 1 time: 100. Ticket opened 1 time: 100. Notebook steps lost: 0, duplicated: 0 |
| Service did the work, reply lost, tag check off | 100 cases. Re-run executed 3 times: 100. Ticket opened 0 times: 100. Notebook steps lost: 0, duplicated: 0 |
| Forced provider failures | 100 cases, 805 forced failures, 85 cases finished normally, 15 handed over a partial report after three invalid requests, 78 used both providers |
| Oversized log (20004 lines, one of 5 MB) | finished in 5.0 s; largest tool answer 8258 characters |
| Diagnosis accuracy | not measured yet: no real model has been run |
<!-- measured: end -->

The model in these tests is a script, so they measure the machinery around the model, not its answers.

## How it works

1. **Intake (plain code).** A poller finds failed runs. Secrets are masked when logs are loaded. The first error becomes a signature, which is used to look for similar confirmed past cases.
2. **Investigation (model).** The model can only request fixed, read-only tools with capped output. Each step is saved before the next one starts. Step and token limits end a case that goes nowhere.
3. **Report (checked by code).** Every cited log line must exist and belong to this run. This proves that the evidence is real, not that the conclusion is right.
4. **Approval (person).** The approver sees the report, the evidence and the exact ticket text. The approval is tied to a fingerprint of that report.
5. **Action (plain code).** Just before acting, the worker checks that nothing has changed since the approval. Each action carries a tag, so the next worker can find out whether it already happened.
6. **Learning.** Only diagnoses that a person confirmed become past cases.

### If a worker dies

A worker holds a case for 60 seconds at a time and keeps renewing. If it dies, another worker continues from the saved steps. Each takeover gets a new attempt number, and writes with an old number are refused. After three silent deaths the case is set aside for a person.

### If the logs are hostile

Log text can contain instructions aimed at the model. The design assumes that the model can be fooled and limits what that can achieve:

- The model has no approve, shell or SQL tool. Its tools use a read-only database login.
- Database triggers refuse changes to saved steps and approvals.
- After `scripts/harden_db.sh`, only a separate approver login with a typed password can write approvals.
- Suspicious lines are marked for the approver. A small second model can add warnings but can never remove them.
- Tickets the system opens by itself are grouped and limited per hour.

A Postgres administrator can still change anything, and an approver can still approve a wrong report.

## Run it

Needs Python 3.12, [uv](https://docs.astral.sh/uv/) and PostgreSQL 16 with pgvector.

```bash
cp .env.example .env               # set the two database passwords and the two fake service tokens
uv sync --all-extras
bash scripts/bootstrap_db.sh       # asks for sudo to create the databases and logins
uv run ops-agent db-init
uv run ops-agent generate && uv run ops-agent load
bash scripts/harden_db.sh          # sets the approver's password; rerun after schema changes
```

Then, with a model key in `.env`:

```bash
uv run ops-agent fake-ci           # each in its own terminal
uv run ops-agent fake-tickets
uv run ops-agent worker
uv run ops-agent intake 7          # open a case for failed run 7
uv run ops-agent cases
uv run ops-agent show 1
uv run ops-agent approve 1 --help
```

### Kubernetes cases

The agent investigates a live Kubernetes namespace through a read-only account. The automated tests use a stand-in `kubectl` and a scripted model; the practice runs use the real cluster and a real model. The practice cluster needs Docker, kind and kubectl.

```bash
uv run ops-agent k8s-setup                               # practice cluster, demo shop, read-only account
uv run ops-agent k8s-run crash-01                        # break the shop, then investigate
uv run ops-agent investigate "The cart page returns 500" # investigate anything, from a description
uv run ops-agent approve 1 --help                        # the approved fix is printed; you apply it
uv run ops-agent applied 1                               # after applying it: did it work?
uv run ops-agent watch                                   # open cases when something stays broken
```

**Without a laptop:** the `Practice run` workflow in GitHub Actions does the same on a GitHub machine. Add `GEMINI_API_KEY` as a repository secret, then start it from the Actions tab with the scenarios to run (empty runs all 37). It sets up Postgres, the kind cluster and the read-only account, runs the cases, and saves the results with a `grading.md` (made by `scripts/grading_sheet.py`) as a download. On a public repository, anyone signed in to GitHub can download those results.

For your own cluster, set `namespaces` under `[kubernetes]` in `config.toml`, then run `uv run ops-agent k8s-account --context <name>`. This uses your admin access once, to create the read-only account; the agent itself only ever uses that account. It cannot read Secrets or change anything.

## Test and measure it

All of this runs in a separate database, `ops_agent_test`.

```bash
uv run pytest
uv run ops-agent chaos             # 100 rounds of each failure test
uv run ops-agent eval run          # 35 tuning incidents, three configurations; needs a model key
uv run ops-agent eval run --holdout
uv run ops-agent eval sample 10    # grade ten answers blind, then: eval agreement
uv run ops-agent eval failures     # the answers that were not correct, and a first guess why
```

`uv run ops-agent eval run --public` runs the agent on 30 real cases instead: 24 failed GitHub Actions runs whose fix commit shows the cause, 4 labelled OpenStack failures and 2 OpenStack windows without one. Build the set once with `uv run scripts/build_public_set.py`; it goes to `data/public` and stays out of git, because the CI dataset states no licence of its own. A case counts as correct when the answer names the right file or VM, cites a line that shows the failure and, for CI, gives the right failure type. `data/public/README.md` lists the sources and limits.

`eval run` compares the agent with memory, the agent without memory, and a baseline that makes one model call on the first error. When a provider's daily limit stops it, the same command with `--out <folder>` continues. `--fake-model` tries the command without a key; its numbers mean nothing.

## Not included

Automatic fixes, a web UI, email, single sign-on and role management, real OpenStack, parent/child failure categories, automatic promotion of new categories, a "this is data, not instructions" prompt wrapper, and log platforms such as Elasticsearch or Loki.

The full plan is in [MASTER_PLAN.md](MASTER_PLAN.md).
