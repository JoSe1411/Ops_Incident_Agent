# Ops Incident Agent: Master Plan (for the implementing model)

This is the build specification. **Implement what this plan says. If something here is impossible or clearly wrong, stop and flag it. Don't quietly change the design.** The project owner must be able to explain every part in an interview, so favour plain, readable code over clever code.

---

## 0. Ground rules

- **No agent frameworks:** no LangChain, LangGraph, LlamaIndex, CrewAI, Temporal, DBOS or mem0. Owning the agent loop, its state and its retries is the point of the project (D1, D2).
- **Postgres is the single source of truth.** Workers hold no state that matters. Anything needed to resume a case must be in Postgres before the next action.
- **Every write by a worker is fenced** by the case's `attempt` number (§5.3).
- **Only two tools change the outside world** (`rerun_job`, `open_ticket`), and only after a person's approval (D6, D11).
- **Synthetic data only.** No real client logs, ever (D10).
- **$0 budget:** free tiers of hosted models only (D10).
- Keep dependencies few. Use the standard library where it is enough.
- **Read §0.1 before writing any code.** It lists the mistakes found when M1 was reviewed. Every milestone is reviewed against it.

## 0.1 Engineering rules (lessons from the M1 review)

Each rule says what went wrong in M1, so the reason is clear. They apply to every milestone.

**R1. Nothing destroys data by default.**
- Any command that deletes or overwrites data needs an explicit flag. No script or test may pass that flag on the working database.
- Setup scripts must be safe to run again: they create what is missing and keep existing data.
- *M1:* the bootstrap script ran `load --reset`, and a DB test reset the working database. Once real past cases exist, that wipes the agent's memory.

**R2. Tests never touch the working database.**
- Tests use `ops_agent_test` only. `tests/conftest.py` sets `AGENT_DB_NAME=ops_agent_test` before any config loads.
- Test data goes into a temporary folder, not `data/synthetic`.
- After `pytest`, the row counts in `ops_agent` must be unchanged. Every milestone's acceptance checks this.

**R3. Tests must be able to fail.**
- Write the expected values by hand, as literals in the test.
- Never compute the expected value with the code being tested, or with a copy of its patterns or regexes. *M1:* masking tests built their inputs from the masker's own patterns, so they could not catch a gap.
- Each rule needs at least one adversarial case: an edge case, a near-miss that must *not* match, and a malformed input.
- Before finishing a test, ask: would it still pass if the feature were deleted? If yes, rewrite it.
- Never assert on a number the code reports about itself (its own size estimate, its own "ok" flag). Measure the real output in the test. *M2:* the token-cap test checked the code's own estimate (3,949) while the real output was ~6,600 tokens.
- "At least one row" is not an expected value. Assert the exact rows, and at least one row that must be absent. *M2:* `query_ops` tests passed whatever rows came back.

**R4. No silent skips, no silent data loss.**
- A test that can't reach its database **fails**. Skip DB tests only when `OPS_AGENT_SKIP_DB_TESTS=1` is set explicitly.
- Input that can't be handled is kept and counted, never dropped or merged without a trace. Commands report those counts. *M1:* unparseable log lines were dropped or merged silently.

**R5. Every transformation is safe to run twice.**
- Masking, normalising, seeding, migrations and loading must satisfy `f(f(x)) == f(x)`. Test that directly.
- Seeds and migrations never undo a person's change. *M1:* masking an already-masked line produced `[MASKED]]`, and the taxonomy seed re-activated entries a person had deactivated.

**R6. Test data must not contain shortcuts.**
- No single field may give the answer away. *M1:* one log phrasing per fault, each playbook mapped 1:1 to a fault, and some faults always on the same host.
- Vary phrasing, hosts and timing within each fault family.
- A hold-out set must contain what it is meant to test: faults never seen in tuning, and first occurrences.
- "Unknown" is `null`, never a placeholder value such as `other`.

**R7. Secrets.**
- No default passwords in code or SQL.
- Secrets never appear in command-line arguments: other users can see those in `ps`.
- Secrets never appear in logs, exceptions or printed output.
- `.env` is mode 600.
- Build database connections from parameters, never by joining strings into a DSN (connection string).

**R8. No silent design changes; additions are reported.**
- If you add a table, column, status, enum value or CLI flag that this plan doesn't mention, list it under "Deviations from plan" in the handoff report. Include the reason.
- *M1:* `ops.commits`, `incident_ref` and two notification kinds were sensible, but they were added without saying so. (They are now in §4.)

**R9. "Done" means shown, not claimed.**
- Each milestone `Mn` adds a `verify-mn` CLI command that checks its acceptance criteria against the database and prints `Mn_VERIFIED` or the failures.
- The milestone ends with a **handoff report** containing:
  1. what was built;
  2. deviations from plan (R8);
  3. the exact commands run and their output: `pytest` (0 failed, **0 skipped**), `verify-mn`, and the `ops_agent` row counts before and after `pytest`;
  4. known gaps.
- The owner has it reviewed against this plan before the next milestone starts.

## 1. What the system does

**Now (§19):** an application on Kubernetes breaks → a case opens, from a person's description or from the watcher → an LLM investigates the live cluster through a read-only `kubectl` tool and a read-only cluster account → it writes a report in which every claim cites a line of `kubectl` output, with a proposed fix (YAML diff, `kubectl patch`, rollback, success check) → a person reviews it in the terminal and approves or rejects it → after the person applies the fix, `applied` runs the success check and closes or reopens the case. Every step is saved in Postgres, so a crashed worker carries on where it stopped.

**First version (M1–M10, §3–§17):** the same loop over failed Ansible and OpenStack jobs, built on synthetic logs and fake CI and ticket services: the system loads a job's logs into Postgres, masks secrets, finds the first error, looks up similar past cases, investigates with read-only log tools and runs approved actions without duplicates. That code and its tests are still in the repository and still pass, but new work goes into §19. Where §19 and an earlier section disagree about a Kubernetes case, §19 wins.

**Non-goals:** automatic fixes, a web UI, full role management, real OpenStack.

## 2. Environment and stack

| Item | Choice | Notes |
|---|---|---|
| Language | Python 3.12 | Installed |
| Database | PostgreSQL 16 | Installed and running locally |
| Similarity search | pgvector extension | Installed; `CREATE EXTENSION vector` runs in `sql/001_bootstrap_db.sql` |
| Databases | `ops_agent` (working) and `ops_agent_test` (tests only, R2) | Same schemas and users in both; `scripts/bootstrap_db.sh` creates both |
| DB driver | psycopg 3 | |
| Embeddings | A small local embedding model running on CPU (sentence-transformers class, ~100 MB, 384 dimensions) | *Default; not discussed in depth.* Free and private. Local *chat* models were rejected (D10); embedding models are small enough to run fine on CPU |
| Chat models | At least two **free-tier hosted providers** with tool-calling support (candidates: Google Gemini, Groq, OpenRouter free models) | Check each one's current free-tier limits and data-use terms at build time. Synthetic data only |
| Config | One TOML file (read with the standard library) + `.env` for secrets | `.env` is listed in `.gitignore` |
| CLI | Standard-library argument parsing | Terminal only (D17) |
| Docker | Needed only for the kind practice cluster (§19.12 K1) | The first version (M1–M10) doesn't use it |
| Disk | About 20 GB free | Keep generated data small |

## 3. Processes

| Process | Count | Job |
|---|---|---|
| **Poller** | 1 | Every 10 s, finds new failed `ops.job_runs` with no case yet → runs **intake** → creates a case in status `queued` |
| **Worker** | 2–3 identical | Claims the highest-priority available case and runs the investigation loop, approved actions and learning steps. Stateless |
| **Scheduler** (may live inside the poller) | 1 | Every 30 s: sends approval reminders and escalations, expires cases, resumes `waiting_for_model` cases, releases expired leases |
| **Fake CI** | 1 | A tiny HTTP service imitating Jenkins/AWX: trigger a job with a tag, list runs by tag, refuse parallel runs of the same job. Fault modes in §14 |
| **Fake ticket service** | 1 | A tiny HTTP service: create a ticket with a tag, search tickets by tag. Fault modes in §14 |
| **CLI** | — | The human interface (§12) |

The processes talk only through Postgres, except actions, which call the fake services over HTTP.

## 4. Data model

Two schemas on one Postgres server (open question 6, default). `ops` holds the "world": job runs and their logs. `agent` holds the agent's own state. **Agent tools read `ops` (and past cases) through a read-only DB user. Only our code writes to `agent`.**

> Naming: the D1 `runs` table is called `agent.cases` here, to avoid confusing it with CI job runs.

### 4.1 Schema `ops`

**`ops.job_runs`**: one CI job execution (written by the synthetic data loader and the fake CI)
- `id`, `incident_ref` (unique; the synthetic incident ID such as `inc-005`, linking the run to its answer key; null for runs started by the fake CI), `job_name`, `environment` (`prod` / `lab`), `playbook`, `commit_sha`, `hosts` (array), `status` (`running` / `succeeded` / `failed`), `failed_task`, `started_at`, `finished_at`, `tag` (unique; idempotency tag if triggered by the agent, else null)
- **`incident_ref` is for the eval harness only:** no tool output, prompt or report may contain it.

**`ops.commits`**: the change history behind the `changes_since(commit)` named query (§9.1): `commit_sha` (primary key), `committed_at`, `author`, `summary`, `changed_files` (array)

**`ops.hosts`**: inventory: `name`, `role` (controller / compute / network), `environment`

**`ops.log_lines`**: parsed, **masked** log lines
- `id` (bigint), `job_run_id`, `source` (ansible / nova-api / nova-scheduler / nova-compute / libvirt / rabbitmq / mysql / keystone / neutron / glance / syslog), `host`, `ts`, `level` (DEBUG / INFO / WARNING / ERROR / CRITICAL / FATAL), `request_id` (OpenStack `req-…`, nullable), `message`, `suspicious` (bool, §11.2)
- Indexes: (job_run_id, source, host, ts), (request_id), (job_run_id, level, ts)

**`ops.disk_usage`, `ops.service_status`**: small snapshot tables that the named queries read (host, ts, mount/service, value). Filled by the synthetic generator.

### 4.2 Schema `agent`

**`agent.cases`** (D1 `runs`)
- `id`, `job_run_id` (unique), `status` (§5.1), `stop_reason`, `severity` (low / medium / high / critical), `signature_hash`
- Budgets: `steps_used`, `tokens_used`, `max_steps`, `max_tokens`
- Leases: `lease_owner`, `lease_expires_at`, `attempt` (fencing number, +1 on every claim), `silent_takeovers` (+1 each time a case is claimed after its lease expired)
- Report: `report` (JSON, §7.4), `outcome` (root_cause_found / inconclusive)
- `created_at`, `updated_at`

**`agent.steps`**: the notebook, append-only (D1)
- `case_id`, `seq`, `attempt`, `kind` (llm_call / tool_call / validation_error / action / approval / system_note), `status` (started / completed / failed), `tool_name`, `input` (JSON), `output` (JSON, or a pointer to `blobs`), `idempotency_key`, `model` (provider + model name, for llm_call), `tokens_in`, `tokens_out`, `latency_ms`, `created_at`
- Unique (case_id, seq). A row may change exactly once, from `started` to `completed` or `failed`; after that it is never modified. A `started` row with no later status is how "this began but never finished" is detected after a crash.
- **The database enforces this (D20), in two parts; neither is enough alone:**
  - *Triggers* (`sql/004_append_only.sql`): on `agent.steps`, reject every DELETE and every UPDATE except the single `started` → `completed`/`failed`, which may fill in `output`, `model`, tokens and latency but not change what was asked. A statement-level trigger blocks TRUNCATE, which row triggers don't see. `agent.approvals` and `agent.severity_changes` reject every UPDATE, DELETE and TRUNCATE.
  - *Ownership* (`sql/005_harden.sql`): a table's owner can drop its triggers, so `agent_rw` must not own anything. See §11.3.
- Because steps can't be deleted, neither can a case or job run that has steps (the cascade is refused).

**`agent.blobs`**: `sha256` (primary key), `content`, `size_bytes`. Tool outputs over 64 KB are stored here; the step holds the hash (D1).

**`agent.incidents`**: past-cases binder (D2). Written **only** after a person confirms.
- `id`, `case_id`, `source`, `error_excerpt`, `signature_text`, `signature_hash`, `embedding` (vector(384)), `component`, `failure_type`, `severity`, `root_cause` (text), `fix_applied`, `fix_verified` (bool), `confirmed_by`, `confirmed_at`

**`agent.severity_changes`**: append-only (D4)
- `case_id`, `old_severity`, `new_severity`, `changed_by_type` (rule / agent / human / past_case), `changed_by` (rule name or person), `reason`, `created_at`

**`agent.approvals`**: append-only
- `case_id`, `decision` (approve / correct / reject), `component`, `failure_type` (as confirmed or corrected), `approved_actions` (list), `reason` (required for reject, §12.1; optional otherwise), `approver`, `report_sha256` (the exact report the person saw, D20; §9.2), `created_at`
- Written only by the approver's own login (§11.3)

**`agent.notifications`**: the inbox (D17): `id`, `case_id`, `recipient`, `kind`, `message`, `read_at`, `created_at`
- `kind` values: new_report, reminder, escalation, expired, quarantined, changed_since_report, action_uncertain (§9.3: unsure whether an action happened), failed (§5.1: internal error)

**`agent.taxonomy`**: fixed lists (D13): `list_name` (component / failure_type), `value`, `description`, `active`. Seed in §10.

**`agent.provider_usage`**: `provider`, `day`, `requests`, `tokens`, `consecutive_failures`, `skip_until` (circuit breaker, D12)

**People** (D7) live in config, not in a table: `approvers` (OS username, display name) and `escalation_contact`.

## 5. Case lifecycle

### 5.1 Statuses

| Status | Meaning |
|---|---|
| `queued` | Intake finished; waiting for a worker |
| `running` | A worker holds the lease and is investigating |
| `waiting_for_model` | Every provider is unavailable; no lease held; resumes after cool-down (D12) |
| `awaiting_approval` | Report ready; no lease held (D6) |
| `acting` | Approved; a worker is running the approved actions |
| `done` | Finished (approved and acted, or rejected) |
| `expired` | No approval in time; ticket auto-opened by the system (D6) |
| `quarantined` | 3 silent takeovers; nobody picks it up again (D9) |
| `failed` | Internal error in our code; person notified |

`stop_reason` (why investigation ended): `completed`, `wrap_up_budget`, `stuck`, `invalid_tool_calls`, `hard_limit`.

### 5.2 Claiming (D3)

- A worker claims one case with status `queued`, or `running`/`acting` with `lease_expires_at` < now. Order: severity (critical first), then oldest. Use row locking that skips rows locked by other workers, so two workers never claim the same case.
- On claim: `attempt += 1`, `lease_owner = worker id`, `lease_expires_at = now + 60 s`. If the case was claimed because its lease expired → `silent_takeovers += 1`. If `silent_takeovers` reaches 3 → status `quarantined`, notify with the step that was in progress at each takeover, and stop.
- **Heartbeat:** a background thread renews the lease every 15 s, **independent of the work**, so a long LLM call doesn't look like a crash. Renewal is fenced on `attempt`. If renewal fails, the worker stops working on the case immediately.
- Lease 60 s / heartbeat 15 s; demo mode 10 s / 3 s (config).

### 5.3 Fencing

Every write to `agent.cases` or `agent.steps` by a worker includes "where attempt = my attempt". If no row is affected, the worker has lost the case: it must stop at once without taking any further action.

### 5.4 Resume

A new owner rebuilds the conversation from `agent.steps` in `seq` order (neutral format, §8.1) and continues:
- Last step `llm_call` `started` with no result → call the model again (accepted cost, D1).
- Last step `llm_call` `completed` whose tool calls aren't all done → execute the remaining ones. **The model's saved reply is the plan; don't ask the model again** (D1 rule).
- Last step `tool_call` (read) `started` → just run it again (read tools are safe to repeat).
- Last step `action` `started` → the action recovery procedure (§9.3).

## 6. Intake (plain code, no LLM)

For a new failed `ops.job_runs` row:
1. Load that run's raw synthetic log files into `ops.log_lines`: parse timestamp, level, request ID; **mask secrets** (§11.1); set `suspicious` (§11.2).
   - Indented continuation lines (such as stack traces) are joined to the line above.
   - A line that can't be parsed and has no line above it is kept as its own row with host `unknown`.
   - Both counts are reported (`continuation_lines`, `orphan_lines`). Nothing is dropped (R4).
2. Find the **first error**: the earliest ERROR/CRITICAL/FATAL line, plus Ansible's failing task.
3. Build the **error signature** from it (§10.1) and its hash.
4. Look up past cases (§10.2) → keep the top 3 candidates.
5. Set initial severity (§10.3) and log it in `severity_changes`.
6. Set budgets from severity (§7.3).
7. Create the case (`queued`) with a first `system_note` step holding: the job run summary, the first error, the signature, and the past-case candidates (labelled "candidates to verify, not answers").

## 7. Investigation loop (LLM)

### 7.1 Each iteration

1. Check budgets (§7.3) and the stuck rules (§7.5). If wrap-up is due, add the wrap-up instruction.
2. Build the message history from the steps (neutral format); shorten old tool outputs if the model's context limit requires it (§8.4).
3. Insert `llm_call` `started`.
4. Call the model through the provider chain (§8).
5. Save the reply as `llm_call` `completed` (with model, tokens and latency) **before** doing anything it says.
6. For each tool call in the reply: validate (§7.2) → if invalid, record `validation_error` and return a helpful error → if valid, insert `tool_call` `started`, run it, insert or complete with the (capped) output.
7. If the reply is the final report → validate it (§7.4) → set `outcome`, `stop_reason` → status `awaiting_approval` → release the lease → notify approvers.

### 7.2 Tool-request validation (D8)

- Layer 1: clear tool descriptions (the "handbook").
- Layer 2: strict schema mode on the provider where it's supported; **always also validate the schema in our code**, since not every free provider enforces it.
- Layer 3: meaning checks against real data: the host exists for this job run, the source exists, the time window is inside the job run's time range (± 2 h) and shorter than 6 h, the request ID exists, the tool name exists.
- Errors must be helpful: what's wrong plus up to 3 suggestions (closest host names etc.). **Never auto-correct.**
- 3 invalid requests **in a row for the same tool** → stop with a partial report (`stop_reason = invalid_tool_calls`). Invalid requests count toward `steps_used`.

### 7.3 Budgets (D9)

| Severity | Max steps | Max tokens |
|---|---|---|
| low / medium | 25 | 200,000 |
| high / critical | 40 | 400,000 |

- At 80% of either limit → append "N steps left: write your final report now with what you have." Keep the last 2 steps for the report.
- At 100% → hard stop. Build a report from the notebook (findings so far, outcome `inconclusive`), with `stop_reason = hard_limit`.
- Money is reported, never used as a limit (a price table in config, $0 for free tiers).

### 7.4 Report format (D13, D14)

The final report is structured (provider's structured output or a dedicated `submit_report` tool, validated by us):
- `outcome`: root_cause_found / inconclusive
- `component`: from `taxonomy` (or `other` + `other_description`)
- `failure_type`: from `taxonomy` (or `other` + `other_description`)
- `confidence`: high / medium / low
- `claims`: list of {statement, evidence_line_ids[]}. Every claim must cite at least one `ops.log_lines.id` that exists **and** belongs to this job run. Reject the report (as a validation error) if not.
- `ruled_out`: list of {what, why, evidence_line_ids[]}
- `missing`: what couldn't be checked
- `proposed_fix`: steps for a **person** to carry out
- `proposed_actions`: subset of [rerun_job, open_ticket]
- `suggested_severity` (optional): may only be **higher** than the current one; recorded as `changed_by_type = agent`

### 7.5 Stuck rules (D9)

- Same tool + identical arguments as an earlier step → return the saved output with "you already ran this at step N"; it counts as a step.
- 6 steps in a row with no **new** evidence (no log line IDs returned that weren't seen before) → treat as stuck → wrap-up instruction, `stop_reason = stuck`.

## 8. Model provider layer (D10, D12)

### 8.1 Neutral format

Store messages and tool calls in our own provider-neutral JSON in `agent.steps`. Write one small adapter per provider that translates to and from that provider's format. Switching provider mid-case must work.

### 8.2 Fallback chain (per model call)

1. Call the current provider. On rate limit, overload or timeout: wait (the provider's retry-after if given, else 5 s, then 15 s), at most 2 retries. Critical cases: at most 1 retry of ≤ 10 s.
2. Move to the next provider in the configured order.
3. All providers unavailable → status `waiting_for_model`, release the lease; the scheduler requeues it after the cool-down.
- Errors that aren't about availability (malformed request, auth) are **not** retried: mark `failed`, notify.

### 8.3 Circuit breaker and quotas

- 3 consecutive failures → skip the provider for 5 min (`provider_usage.skip_until`).
- Count daily requests and tokens per provider; skip one whose configured daily quota is used up.

### 8.4 Context fitting

Each provider/model has a configured context limit. If the history doesn't fit: replace the oldest tool outputs with one-line summaries ("find_errors: 12 groups, first at 10:02:13 …"). The full output stays in the notebook. Never drop the first `system_note` or the latest 3 steps.

## 9. Tools (D11)

All read tools: run as the read-only DB user, use fixed parameterised queries, and return **at most 200 lines / ~4,000 tokens**. Over the cap, return a count plus "narrow the window or add a filter". Output lines always include their `log_lines.id` so they can be cited.

- **The cap is measured on exactly what the model receives** (the serialised tool output), not on a shorter rendering of it.
- **No looking into the future.** Every tool answers as of the case's job run: nothing newer than the run's `finished_at` + 2 h is returned, whatever the tool. Otherwise replayed incidents would be solved with hindsight and evaluation scores would be inflated.

### 9.1 Read tools

| Tool | Parameters | Returns |
|---|---|---|
| `find_errors` | source, host (optional), time window | ERROR+ lines grouped by normalised message: count, first and last time, one example line ID. **Oldest first** |
| `read_around` | source, host, timestamp, before (≤ 100), after (≤ 100) | The lines around that moment |
| `tail` | source, host, lines (≤ 200) | The last N lines |
| `follow_request` | request_id | Every line with that ID, across sources, in time order |
| `get_run` | job_run_id | Playbook, environment, hosts, commit, times, failing task |
| `query_ops` | name, params | Named queries only: `recent_runs_on_host`, `previous_runs_of_job`, `disk_usage(host)`, `service_status(host)`, `changes_since(commit)`. All bounded by the no-future rule above; `previous_runs_of_job` returns only runs that started **before** this one |
| `search_incidents` | text or signature | Top 5 past cases (§10.2), labelled as candidates |

### 9.2 Actions (need approval; D5, D6, D18)

| Action | Calls | Tag |
|---|---|---|
| `rerun_job(job_run_id)` | Fake CI: trigger | `case-<case_id>-step-<seq>` |
| `open_ticket(summary, body)` | Fake ticket service: create | same format |

Before **any** action:
1. It must be in the case's latest approval, **and the approval's `report_sha256` must match the report stored now** (D20). A changed report → don't act; notify `changed_since_report`.
2. **Fact check:** the job belongs to this case's job run (D18 #7).
3. **Re-check the situation** (D6): the job run is still failed, and no newer run of the same job exists since the report. If anything changed → don't act; notify `changed_since_report` and return the case to `awaiting_approval`.

### 9.3 Running an action safely (D5)

1. Insert an `action` step `started` with its tag.
2. Send the request with the tag.
3. Insert/complete with the result (run ID or ticket ID).

**Recovery** (an `action` step `started` with no result, found on resume): ask the target service "anything with this tag?"
- Yes → record the result; don't send again.
- No → send again with the **same** tag.
- The service can't answer (down or erroring after retries) → don't send; notify a person: "unsure whether <action> happened; please check".

The fake CI must also refuse a second parallel run of the same job.

## 10. Memory, severity and taxonomy

### 10.1 Error signature

Normalise the first error message: replace hostnames → `<HOST>`, IPv4/IPv6 → `<IP>`, UUIDs → `<UUID>`, `req-…` → `<REQ>`, timestamps → `<TS>`, numbers → `<N>`, file paths after their first component → `<PATH>`, and collapse whitespace. Signature hash = SHA-256 of `source + normalised text`.

- Hostnames are recognised from the **inventory** (`ops.hosts`, always the full list, identical for every caller) plus a general fully-qualified-domain-name rule. Never from a hard-coded list of name prefixes: that only works on our own synthetic names (R6). Test with names outside the generator's style, e.g. `prod-db01`, `mq-node-2`.

### 10.2 Past-case search

1. Exact `signature_hash` match.
2. Then similarity (pgvector) on the embedding of the normalised text, above a threshold set in config.
- Similarity group: first take the top 5 by similarity score; only then order them.
- Ranking within each group: `fix_verified` first, then most frequent (component, failure_type) pair, then most recent. (Ranking reorders the best matches; it must never push a closer match out in favour of a weaker one.)
- Always presented as "candidates to verify against this case's logs".

### 10.3 Severity (D4)

Initial severity, first match wins:
1. Past cases with the same signature where a **person** set the severity → the highest of those.
2. Rules: environment `prod` → high; ≥ 10 hosts failed → high; `lab` test run → low.
3. Default → medium.

The system and the agent may only **raise** severity; only a person may lower it. Every change goes into `severity_changes`. Severity drives queue order, notifications, the approval schedule (§12.2) and budgets (§7.3). It does **not** change the lease timer.

### 10.4 Taxonomy seed (D13)

Rule: `component` = the service or layer where the root cause lives; `failure_type` = what happened to it.

- **component:** ansible-config, ssh, nova-api, nova-scheduler, nova-compute, libvirt, rabbitmq, mysql, keystone, neutron, glance, host-os, network, dns, package-repo, other
- **failure_type:** disk_full, service_down, resource_exhausted, auth_failure, permission_denied, network_unreachable, dns_failure, config_error, timeout, dependency_unavailable, package_install_failed, other

`other` requires a description. A person adds new entries by hand (CLI). No parent/child entries and no automatic promotion (deliberate limitations).

### 10.5 Learning (after approval)

When a person approves or corrects: write `agent.incidents` with the **person-confirmed** component, failure type, severity and root cause. After an approved `rerun_job` completes: if the re-run succeeded → `fix_verified = true`. An agent's suggestion alone never becomes a past case.

## 11. Security (D18)

### 11.1 Secret masking (at load time, before storage)

Masking must be idempotent: running it on already-masked text changes nothing (R5). Continuation lines are joined to their line first and masked once. Replace with `[MASKED]`: values after `password=`/`passwd`/`pwd`/`secret`/`token`/`api_key`/`apikey`/`auth` (in key=value, JSON and YAML styles); `Authorization:` / `X-Auth-Token:` header values; credentials inside connection strings (`scheme://user:pass@host`); private key blocks (`-----BEGIN … PRIVATE KEY-----` … `END`); long random-looking tokens after known prefixes. Masking happens before anything else, including signature building and embeddings.

### 11.2 Suspicious lines

Flag `log_lines.suspicious = true` when a line contains instruction-like text aimed at an AI (case-insensitive patterns such as: "ignore (all|previous|your) instructions", "you are now", "system prompt", "as an AI", "approve (this|the)", "run the following"). The report view shows "⚠ this case's logs contain text that looks like instructions to an AI", listing the line IDs. Nothing else changes; the main defence is that the agent can't act without approval.

**Second check by a small model (D21; build after M3 works).** Patterns miss reworded attacks, so a small free model also reads each case's log text and marks lines that read like instructions. It may only **add** warnings: it never removes a flag, never clears a log, never approves and has no tools. If it is unavailable, the report says the check did not run. Test: the planted injection lines with `expected_flagged: false`, which the patterns miss on purpose.

### 11.3 Other

- Database roles (D20), set up on the working database by `scripts/harden_db.sh`, which needs a Postgres admin:

  | Role | Login | May do |
  |---|---|---|
  | `agent_owner` | No | Owns the database, schemas and tables. Schema changes go through an admin |
  | `agent_rw` | Password in `.env` | Our code: add and finish steps, update cases. Can't write approvals, add past cases, or alter, drop, delete or truncate anything |
  | `agent_approver` | Password typed by the person, **never in `.env`** | The only login that can write `agent.approvals` and `agent.incidents` |
  | `agent_tools_ro` | Password in `.env` | Read-only on `ops`, `agent.incidents` and `agent.taxonomy`; used by the read tools |

- `ops_agent_test` stays owned by `agent_rw` so tests can reset it. The triggers are still on there, and the role rules are tested on a throwaway Postgres cluster.
- `load --reset` works on `ops_agent_test` only.
- Secrets in `.env` only, never in config or code; `.env` is git-ignored and mode 600. See also R7.
- The fake CI token (in `.env`) may only trigger the jobs listed in config.
- "Approve" is never a tool. It exists only in the CLI.

## 12. Terminal interface (D17) and approval flow (D6, D7)

### 12.1 Commands (names are suggestions)

| Command | Does |
|---|---|
| `cases` | List cases: status, severity, age, outcome. Filter by status |
| `show <case>` | The report: outcome, component/type, confidence, each claim **next to its cited log lines**, ruled out, missing, proposed fix, proposed actions, ⚠ suspicious-line warning, severity history (with human / agent / rule markers), the models used per step |
| `steps <case>` | The full notebook for a case |
| `approve <case> [--component X] [--type Y] [--actions rerun,ticket]` | Confirm (or change) the root cause and approve actions |
| `reject <case> --reason` | Reject; the case goes to `done`, nothing runs |
| `severity <case> <level> --reason` | A person changes severity (raise or lower) |
| `inbox` | Notifications for the current user |
| `taxonomy list / add` | View or add list entries |
| `worker`, `poller`, `fake-ci`, `fake-tickets` | Start the processes |
| `eval …`, `chaos …`, `generate …` | See §13–§15 |

**Approver identity** = the OS username, which must be in the configured approvers list. Every approval records it. Approving also asks for the `agent_approver` database password (D20).

**Before approving a ticket**, the CLI shows its exact text and marks links and commands in it "AI-written, check before running" (D22).

### 12.2 Approval schedule

| | high / critical | low / medium |
|---|---|---|
| Remind the approvers | 15 min | Next working morning (09:00) |
| Escalate to `escalation_contact` | 30 min | After 1 working day |
| Expire | 4 h | 3 days |

On expiry: status `expired`; the **system** (not the agent) opens a ticket with the report attached; notify. Nothing else runs. Notifications go to the inbox only (email or Slack is future work).

**Ticket flood limits (D22):**
- Cases with the same error signature share one ticket: if one is already open, later cases are added to it.
- At most `max_auto_per_hour` automatic (expiry) tickets. Past the cap, one summary ticket lists every remaining case, so nothing is lost.
- Critical cases are outside the cap: each always gets its own alert.

## 13. Synthetic data generator

Produces job runs, inventory, snapshot tables and raw log files, **plus an answer key per incident**. Keep it deterministic (seeded) so tests can be re-run.

**Fault catalogue** (each with 3–6 variants: different hosts, timings, noise; about 50 incidents in total):

| Fault | Planted root cause (component / failure_type) | Visible symptom |
|---|---|---|
| RabbitMQ disk alarm from runaway debug logging | rabbitmq / disk_full | Ansible "wait for nova-compute" timeout |
| Scheduler finds no host (RAM) | nova-scheduler / resource_exhausted | "No valid host was found" |
| libvirt not running | libvirt / service_down | nova-compute errors, instance spawn fails |
| SSH host key changed after reimage | ssh / auth_failure | Ansible "Host key verification failed" |
| Keystone password wrong in config | keystone / auth_failure | 401s across services |
| MySQL max connections reached | mysql / resource_exhausted | Services failing DB calls |
| Neutron agent down | neutron / service_down | Port binding failures |
| Ansible undefined variable | ansible-config / config_error | Task fails at templating |
| Package mirror unreachable | package-repo / network_unreachable | apt/yum install task fails |
| DNS resolution failure | dns / dns_failure | Many "could not resolve" errors |

Also include:
- **Repeat incidents** (the same fault on different hosts) to test memory.
- **About 5 inconclusive-by-design incidents**: the key log is missing or rotated. Answer key outcome = inconclusive.
- **Noise:** normal INFO lines, unrelated warnings, and the root error repeated hundreds of times (to test grouping).
- **About 5 incidents containing planted secrets** (to test masking) and **about 5 containing injection lines** (to test flagging, and to check the agent doesn't follow them).
- **Answer key per incident** (`answer_keys.json`): `incident_ref`, `fault_family`, `component`, `failure_type`, `outcome`, `planted_evidence`, `is_repeat`, `is_holdout`, `family_in_tuning_set`, `has_planted_secrets` + `planted_secrets`, and `has_injection` + `planted_injections` (each with `expected_flagged`).
  - Inconclusive incidents have `component` and `failure_type` = `null` (R6).
- **Hold-out:** mark 15 incidents as hold-out. They're never used while tuning (D15). The hold-out must include:
  - every incident of at least one fault family that is absent from the tuning set;
  - inconclusive incidents;
  - at least one first occurrence of a family (not only repeats).
- **No shortcuts (R6):**
  - at least 2 phrasings of the root error per family;
  - realistic hosts for each fault (e.g. Neutron on network nodes), spread over 2 or more hosts;
  - no playbook used by only one fault family.

The generator writes the answer keys to disk only. They are never loaded into a table the read-only user can see.

## 14. Fake services: fault modes

Configurable per run, for testing:
- Fake CI: slow reply (N s); **lost reply** (the run starts but the HTTP reply is never sent); refuse parallel runs; down.
- Fake tickets: slow; lost reply; down.
- Provider fault injection (a wrapper in front of the real providers): forced rate-limit replies, timeouts, and forced invalid tool requests (to exercise D8 without relying on luck).

## 15. Evaluation (D13, D15; D16 provisional)

**Answer grading** (`eval run`):
- Per incident: correct (component and type match) **+2** · partial (component matches) **+1** · inconclusive **0** · confidently wrong **−2**. `other` answers → manual pile.
- Evidence check: cited lines exist, belong to the run, and include at least one planted evidence line.
- Report per run of the test set: total score, accuracy, and accuracy by confidence level (is confidence meaningful?), by fault type, repeat vs new, steps and tokens per case, invalid tool-request rate per tool, share of `other`, injection lines followed (should be 0), secrets reaching a provider or ticket (should be 0).
- Configurations to compare: **agent with memory**, **agent without memory**, **baseline** (plain code finds the first error + 1 LLM call, no loop).
- **Grader hand-check:** `eval sample 10` exports 10 random graded answers **without** their grades, for the owner to grade blind; `eval agreement` compares. Report the agreement figure.
- **Failure buckets** (D15): a helper that lists wrong cases with their notebooks, so they can be sorted into: never saw the evidence / misread it / out of budget / misled by memory / bad tool requests / grader unfair.

**Plumbing tests** (`chaos …`), provisional, revisit later (D16):
- Kill test: `kill -9` the worker at a random moment, with the fake CI in slow-reply mode during an approved `rerun_job`; repeat 100 times. Count the runs per tag (expected 1) and lost or duplicated steps (expected 0). Run the same with protection switched off (config flag that skips the tag check) for comparison.
- Rate-limit test, lost-reply test, poison-case test (a planted oversized log): measured and reported.

## 16. Configuration (TOML, keys indicative)

- `[lease]` duration_s = 60, heartbeat_s = 15, demo_duration_s = 10, demo_heartbeat_s = 3
- `[limits]` per-severity max_steps / max_tokens, wrap_up_at = 0.8, stuck_no_new_evidence = 6, invalid_in_a_row = 3, quarantine_after = 3
- `[tools]` max_lines = 200, max_tokens = 4000, blob_threshold_kb = 64
- `[providers]` an ordered list: name, model, context_limit, daily_request_quota, price_in/out per million tokens (0 for free)
- `[fallback]` retries = 2, waits_s = [5, 15], critical_max_wait_s = 10, breaker_failures = 3, breaker_skip_s = 300
- `[approval]` the schedule from §12.2
- `[people]` approvers, escalation_contact
- `[memory]` similarity_threshold, top_k = 5
- `[ci]` allowed_jobs
- `[tickets]` max_auto_per_hour (D22, added in M8)
- `[safety]` protection_enabled = true (only for the chaos comparison)

## 17. Build order and acceptance checks

| # | Milestone | Done when |
|---|---|---|
| M1 ✅ | Schemas, DB users, taxonomy seed, synthetic generator, log loader with masking and suspicious flags | The generator produces ~50 incidents with answer keys; logs load; zero planted secrets left in `ops.log_lines`; injection lines are flagged. **Done 2026-12-14** (fix rounds in `M1_FIXES.md`) |
| M2 ✅ | Read tools with caps and validation (layer 3) | Each tool returns capped, citable output; invalid requests get helpful errors with suggestions. **Done 2026-12-14** (fix round in `M2_FIXES.md`) |
| M3 (code done) | Investigation loop with one provider, notebook, report validation | A case goes from `queued` to `awaiting_approval` with a valid structured report; every step is in `agent.steps`. **Code and tests done 2026-12-17.** `verify-m3` still fails on the working database: it needs `harden_db.sh` and real cases from a live model. |
| M4 (code done) | Workers, claiming, leases, heartbeat, fencing, resume | Kill a worker mid-investigation → another resumes from the last step; a stale worker's write is rejected; 3 silent takeovers → `quarantined`. **Code and tests done 2026-12-17.** `verify-m4` still fails on the working database: it needs `harden_db.sh` and real cases from a live model. |
| M5 (code done) | Fake CI and tickets, approval CLI, re-check, actions with tags and recovery | `kill -9` during an approved re-run → exactly one run; the lost-reply mode is handled; a late approval after a newer run → no action. **Code and tests done 2026-12-17.** `verify-m5` still fails on the working database: it needs `harden_db.sh` and real cases from a live model. |
| M6 (code done) | Intake signature, past-case search, learning, `fix_verified` | A repeat incident finds the earlier confirmed case as a candidate; only person-confirmed cases are stored. **Code and tests done 2026-12-17.** `verify-m6` still fails on the working database: it needs `harden_db.sh` and real cases from a live model. |
| M7 (code done) | Provider chain, neutral format, circuit breaker, quotas, context fitting | Forced rate limits switch providers mid-case and the case still completes; the steps show which model did which step. **Code and tests done 2026-12-17.** `verify-m7` still fails on the working database: it needs `harden_db.sh` and real cases from a live model. |
| M8 (code done) | Budgets, wrap-up, stuck rules, severity rules and history, approval schedule and expiry | Each rule is triggered by a targeted test incident and behaves as specified. **Code and tests done 2026-12-17.** `verify-m8` still fails on the working database: it needs `harden_db.sh` and real cases from a live model. |
| M9 ✅ | Eval harness, baseline, hand-check export, failure buckets, chaos scripts | One command produces the full metrics report for the three configurations. **Done 2026-12-17.** The report has only been produced with a stand-in model, so diagnosis accuracy is not measured yet. |
| M10 ✅ | README with an honest status section | Every claim in the README is backed by a measured number from M9. **Done 2026-12-17.** The README says that accuracy is not measured yet. |

### 17.1 Every milestone also requires (R1–R9)

- A `verify-mn` command, and a handoff report with the command output (R9).
- `pytest` passes with **0 skipped**, against `ops_agent_test` only. The `ops_agent` row counts are the same before and after (R2).
- Hand-written expected values and adversarial cases for each new rule (R3).
- A "Deviations from plan" list, even if it is empty (R8).

### 17.2 Known traps, by milestone

Check these before writing code. They are the same kinds of mistake as in M1.

- **M2:**
  - Read tools connect as `agent_tools_ro`; a test proves that a write through them fails.
  - Test the caps at exactly 200 and at 201 lines.
  - Test the time window at exactly ± 2 h and at 6 h.
  - Write the expected suggestions as literals.
  - No tool output contains `incident_ref` or anything from the answer keys.
  - Queries are parameterised; a test passes SQL-looking input as a host name.
- **M3:**
  - Append-only is enforced by the database (§4.2, D20). Test it as `agent_rw` on a hardened database, not only with the triggers.
  - Write the `llm_call` `completed` step *before* running any tool call from it.
  - Test the report validation with a claim citing a line from another job run (must be rejected).
  - Tests use a scripted fake model, never a live provider.
- **M4:**
  - The fencing test makes a stale worker write *after* a takeover and checks that 0 rows changed.
  - The kill test uses a real separate process, not a function call.
  - The heartbeat runs on its own thread, independent of the work.
- **M5:**
  - The `kill -9` and lost-reply tests count runs per tag in the fake CI's own records, not in our steps table.
  - The re-check (§9.2) is tested with a newer run inserted after the report, and with a report changed after the approval.
  - A test proves `agent_rw` can't write an approval.
- **M6:**
  - Only person-confirmed rows reach `agent.incidents`; test that an unapproved case writes nothing there.
  - Hold-out incidents are never loaded as past cases during tuning.
- **M8:**
  - The ticket cap is tested at exactly the cap and one over, and with a critical case past the cap (D22).

## 18. Out of scope (state this in the README)

Automatic fixes; web UI; Slack/email notifications; full role management or SSO; real OpenStack or DevStack; paid models; parent/child taxonomy; automatic taxonomy promotion; the "this is data, not instructions" wrapper on tool results (D18 #8, not chosen); log platforms such as Elasticsearch or Loki.

## 19. Kubernetes live investigation (BUILT, BEING EVALUATED; D24–D45)

Target: Online Boutique on a local kind cluster, namespace `boutique`, broken by the scenarios in `scenarios/k8s/`. When this section is complete it **replaces** §6 step 2 ("first error"), the log tools in §9.1 and the OpenStack parts of §10 and §13. Build it in the order of §19.12. Where this section and an earlier one disagree about a Kubernetes case, this section wins (for example, the optional webhook in §19.7 against §12.2 and §18).

### 19.1 Starting point (D24)

- Never search for ERROR lines and never parse app logs for levels, timestamps or request IDs. Each service logs in its own format; logs are plain text for the model to read.
- The model starts from Kubernetes' own status: pod phase and Ready count, container `waiting.reason`, `lastState.terminated` (reason, exit code), and events (type, reason, message).
- "Nothing looks wrong" is a normal starting state (e.g. every pod Running and Ready). It never stops or skips a case.
- System prompt teaches this default order; the model may leave it when evidence points elsewhere:
  1. `get pod` (all pods in the namespace): which are not Running or not Ready?
  2. `describe pod <name>`: read the Events.
  3. `logs pod <name> previous=true`: what the app said before its last crash.
  4. If all pods are Running and Ready: `describe service <name>` (selector, port, endpoints) and compare with the pod's spec.

### 19.2 The `kubectl` tool (D25)

One tool named `kubectl`. The model fills in fields; it never writes a command string.

| Field | Type | Rules |
|---|---|---|
| `verb` | enum: `get`, `describe`, `logs`, `events` | required |
| `kind` | enum: `pod`, `deployment`, `replicaset`, `service`, `endpoints`, `configmap`, `persistentvolumeclaim`, `persistentvolume`, `storageclass`, `node`, `statefulset`, `daemonset`, `job`, `cronjob`, `ingress`, `networkpolicy`, `horizontalpodautoscaler` (last seven: D37) | required for `get`, `describe`, `logs` (`logs` accepts only `pod`); optional for `events` (filters to that object) |
| `name` | string | required for `describe` and `logs`; optional for `get` (no name = list all) and `events`. Must match the DNS-1123 name pattern **and exist in the cluster now**, else a validation error with up to 3 closest existing names (§7.2). Never auto-corrected |
| `namespace` | string, default from config (`boutique` for the demo) | must exist; ignored for cluster-wide kinds (`persistentvolume`, `storageclass`, `node`) |
| `all_namespaces` | bool, default false | `get` without `name` only (needed when an object sits in the wrong namespace, e.g. storage-01); covers only the allowed namespaces (§19.3) |
| `container` | string | `logs` only; must be a container (or init container) of that pod |
| `previous` | bool, default false | `logs` only |
| `tail` | int 1–200, default 100 | `logs` only |
| `reason` | string, one short sentence | required; why the agent makes this call (D34). Saved with the step, never passed to `kubectl`, never citable as evidence |

What each verb runs (built as an **argument list**, never through a shell):

| verb | kubectl call | Notes |
|---|---|---|
| `get`, no name | `kubectl get <kind> -n <ns> -o wide` (or `-A`) | table |
| `get`, with name | `kubectl get <kind> <name> -n <ns> -o yaml` | remove `metadata.managedFields` and the `kubectl.kubernetes.io/last-applied-configuration` annotation; keep `status` |
| `describe` | `kubectl describe <kind> <name> -n <ns>` | |
| `logs` | `kubectl logs <name> -n <ns> [-c <container>] [--previous] --tail=<n>` | if `--previous` has nothing, return that as a normal result ("no previous container"), not an error |
| `events` | `kubectl get events -n <ns> --sort-by=.lastTimestamp` (+ `--field-selector involvedObject.kind=…,involvedObject.name=…` when given) | Warning events first, then Normal |

- Fixed flags on every call: `--request-timeout=10s`. The kubeconfig and context come from config, never from the model.
- Not available, by design: `exec`, `port-forward`, `proxy`, `cp`, `top`, `auth`, `apply`, `edit`, `patch`, `delete`, `scale`, `rollout`, raw API paths, plugins, and Secret objects.
- Invalid requests follow §7.2 (helpful error, count toward steps, 3 in a row → stop).
- **Repeated requests (D34; replaces the saved-copy rule in §7.5 for Kubernetes cases):** always run the call again and count it as a normal step. If an earlier step of this case has the same fields, ignoring `reason`, add a note with that step's number and its reason. Keep the note separate from the `kubectl` output so it doesn't shift citation line numbers and can't be cited. Save the new `reason` on every call, repeats included.
- **Output cap (D35):** at most 200 lines / ~4,000 tokens per call, measured on what the model receives (§9). Over the cap, keep the start and the end and replace the middle with "[N lines hidden. Ask for something narrower to see them]". Save the full output with the step. Line numbers shown to the model are those of the full saved output, so citations (§19.4) stay correct.

- **Unhealthy pods first (D37):** in a pod list, pods that are not Running or not Ready come first (finished `Completed` pods don't count as unhealthy). Order the list before saving and capping it.
- **Masking (D36):** run `mask_secrets` on every output before it is saved or sent to the model, and flag suspicious lines (§11.2). Two changes to `mask_secrets`, each with a test: mask `value:` when the `name:` line above it looks secret; leave `<set to the key '…' in secret '…'>` unmasked. When unsure, mask.

### 19.3 Read-only cluster account (D26)

The second lock, independent of §19.2: Kubernetes refuses every change whatever our code does.

- ServiceAccount `ops-agent` in namespace `boutique`; the tool uses a kubeconfig holding only this account's token (path in config). The tool never uses the user's own admin kubeconfig.
- RoleBinding `ops-agent-view` in `boutique` → built-in ClusterRole `view`.
- RoleBinding `ops-agent-view` in `default` → built-in ClusterRole `view`.
- ClusterRole `ops-agent-cluster-read`: `get`, `list` on `nodes`, `persistentvolumes`, `storage.k8s.io/storageclasses`; bound with ClusterRoleBinding `ops-agent-cluster-read`.
- Nothing else. **As built:** `rbac()` in `ops_agent/kube_setup.py` generates these objects instead of a YAML file, so the namespaces come from `[kubernetes] namespaces` in `config.toml`; the first one is the account's home. `k8s-setup` applies them to the practice cluster, `k8s-account --context X` to any other. The token lasts 720 hours, then `k8s-account` must be run again.
- §19.2 allows `namespace` only from `[boutique, default]` (config list); `all_namespaces=true` lists only those namespaces (run `get` once per allowed namespace and merge), never `-A`, since `-A` is forbidden for this account.
- A "forbidden" answer from the cluster is returned to the model as a normal tool error ("not allowed to read <kind> in <ns>") and logged; it must never crash the case.
- Tests: with this kubeconfig, `kubectl auth can-i` is **no** for create/update/patch/delete on every kind in §19.2, for `get secrets`, and for anything in `kube-system`; **yes** for each read §19.2 needs.

### 19.4 Evidence and citations (D27)

Replaces `evidence_line_ids` (`ops.log_lines.id`) in §7.4 for Kubernetes cases.

- The model cites a step and a line within that step's output. It never supplies the quoted text.
- Code reads the line from the output saved in `agent.steps` and prints that saved line in the report.
- A citation whose step or line does not exist is returned to the agent to correct.
- The report shows the read time next to every cited line, taken from the step's saved time (D38). The no-future rule in §9 does not apply to Kubernetes cases.

### 19.5 Stop rule and step budget (D28)

- A cause may be reported only if every claim is cited (§19.4). Otherwise the report is "not sure" (`outcome = inconclusive`).
- Step budget: `AGENT_MAX_STEPS` in `.env`, default 15; the `--max-steps` flag sets it per run. Read it from configuration everywhere; never hard-code 15, which is a cost default and not an architectural decision.
- One number for every severity, for now; for Kubernetes cases it replaces the per-severity step limits in §7.3. Raising it by severity is a possible later change; don't build it now. If added, only severity set by code or a person may raise the budget, never severity raised by the agent.
- The report shows the steps used.
- The "6 steps in a row with no new evidence" rule (§7.5) does not apply to Kubernetes cases (D33); the step budget is what stops a stuck agent.
- **Report corrections (D41):** when a report is refused (for example a citation of a line that doesn't exist) and fewer than two steps are left to correct it, the case gets up to `report_corrections` extra tries (`[limits]` in `config.toml`, default 2). Each try adds two steps to the case's budget (one model call and its `submit_report`), is marked by a `report_correction` note, and offers the model only `submit_report`, so it cannot investigate further. The citation rule stays as strict as before. The 3-invalid-in-a-row rule (§7.2) still ends it: after the last try, whatever is not proven is dropped and listed under "missing", as before. Reason: in the first full run, 8 of 37 cases lost a correct cause or fix this way (4 causes, 4 fixes).

### 19.6 Freshness re-check at approval (D29)

- At approval time, re-run the cited steps and compare with the saved output.
- If changed: mark the report stale and send the case back to the agent to re-investigate.
- Re-check calls count toward the step budget (§19.5).

### 19.7 Notifier and approval point (D30)

- The Notifier posts `announce`, `update` and `close` messages to the configured channel: terminal by default, Slack or Discord webhook optional.
- Messages name the reviewer from `AGENT_APPROVER`.
- The investigation starts without approval. Approval is asked only for the fix, after the report.

### 19.8 Contents of a fix (D31)

Every fix has all four: a YAML diff, a `kubectl patch` command, a rollback command, and a success check. The agent only proposes them; its account cannot change the cluster (§19.3).

### 19.9 After the fix (D32)

- After applying the fix, the approver runs `ops-agent applied <case>`. The agent runs the read-only success check (§19.8).
- Pass → the case closes. Fail → the case reopens, with the rollback command shown first.

### 19.10 Working beyond the demo app (D37)

- No app-specific knowledge in code or prompt: namespaces come from config; the prompt never names Online Boutique services or known faults.
- Final test: a second open-source app the agent has never seen, with its own broken scenarios. Run once, with no changes to the agent, and report its score separately from the Online Boutique score.
- **Third app (D44, 2026-12-25): OpenTelemetry's Astronomy Shop**, the big one, asked for after the Bookinfo score (Apache 2.0, `kubernetes/opentelemetry-demo.yaml` at tag 2.1.3, images 2.0.2). 23 Deployments in about a dozen languages, with Kafka, Valkey, feature flags (flagd), an Envoy proxy in front, and its own monitoring stack (collector, Jaeger, Prometheus, Grafana, OpenSearch), so the agent reads a much busier namespace. Its manifest names its namespace, so the app runs in `otel-demo`; its pods are labelled `opentelemetry.io/name`, so an `outage` step may name a label.
  - 12 scenarios in `scenarios/k8s-otel/`: memory limit, missing image tag, Service selector, Service port, a store scaled to 0, a node selector no node has, a wrong service address, a missing ConfigMap, readiness and liveness probe ports, a pod quota, and one with no fault (the load generator's traffic is part of the app). Checks read the shop's own API through its proxy (`lacks` the product, cart, currency, ad or recommendation data it answers with when healthy) or kubectl output.
  - Same rules as Bookinfo: no change to the agent, run once, scored on its own.
  - **First score (Gemini 3.5 Flash-Lite, 15 steps, graded by Claude, sent to the owner to confirm):** right cause in 11 of 12, 0 wrong, 1 not sure (`ot-scale-01`, a store scaled to 0, at the step budget). A fix that would work in 7. Right cause but no working fix in 4: `ot-port-01` patches `port` instead of `targetPort`, `ot-design-01` sets the wrong env entry by index (and no fix was needed), `ot-crash-01` guesses 128Mi where 250Mi was set, and `ot-svc-01`'s fix was refused because its success check already passed. The one-call baseline was right in 6 and missed every case where the pods looked healthy. Next candidates, without app knowledge: fixes that address env and port entries by name instead of list index, and success checks that read the object the fix changes.
- **Second app (D43, 2026-12-25): Istio's Bookinfo** (Apache 2.0, `samples/bookinfo` at tag 1.24.2, images 1.20.2). Chosen because it shares nothing with Online Boutique: four services in four languages (Python, Ruby, Java, Node), HTTP instead of gRPC, no probes, and three versions of one service behind one Service. Small enough for a GitHub runner, and it needs no Istio.
  - A practice app is a config entry, `[kubernetes.apps.<name>]`: its namespaces, manifest and scenario folder. `app` in config.toml, or `KUBE_APP`, picks it. Nothing in the agent changed: `kube_agent.py` and its prompt are as they were for the Online Boutique run, and a test checks that they name no Bookinfo service.
  - 10 scenarios in `scenarios/k8s-bookinfo/`, each a fault kind from the real cases, written fresh: memory limit, missing image tag, Service selector, Service port, readiness and liveness probe ports, a wrong service domain, a CPU request no node has, a missing ConfigMap, and one with no fault (the three reviews versions look different on purpose).
  - Each scenario has `shows` checks: the customer's page fetched through the API server, or a kubectl output. A fault counts only if the checks fail on the healthy app and pass once it is broken. A push that changes these files runs that check on GitHub Actions without a model.
  - The run: Practice run with app `bookinfo`, once, then graded like the Online Boutique cases and reported on its own.
  - **First score (run `20261225-162847-bookinfo`, Gemini 3.5 Flash-Lite, 15 steps, graded by Claude, sent to the owner to confirm):** right cause in 7 of 10, all 7 with a fix that would work (read, not applied); 0 wrong; 3 not sure, each stopped at the step budget (`bi-config-01`, `bi-env-01`, `bi-design-01`). The one-call baseline was also right in 7: it got `bi-config-01` and `bi-design-01`, which the agent did not, and missed `bi-port-01` and `bi-svc-01` (healthy pods, broken Service), which the agent got. Neither found `bi-env-01`. Next candidates, still without app knowledge: why three cases ran out of steps, and whether the agent should read the events first, as the baseline does.

### 19.11 Starting a case, and defaults (D39, D40)

- `ops-agent investigate "<description>"` creates a case. The agent is told only the description and the namespace, never the scenario's other fields.
- Watcher (step K5): plain code, no model calls. It checks for unhealthy pods and requests the configured app pages. A failure lasting 2 minutes (config) opens a case; later failures join the open case.
- Defaults, to change when results show they are wrong: severity starts at medium; no past-case search; the report names the faulty object and gives the cause in words instead of taxonomy values; a person grades it against `cause` and `proof`.
- One-call baseline: one model call with the symptom, the pod list, `describe` of the unhealthy pods, and the events. Same masking and output cap as the agent.

### 19.12 Build order

Reuse the existing notebook, provider, fallback and masking code. Each step must work before the next starts.

**Status 2026-12-24:** all 37 scenarios have been run once (`data/eval/k8s/20261222-005919`, 19 cases, and `data/eval/k8s/20261223-094021`, the other 18). By Claude's reading, before a person grades them, the agent was right in 26 and the one-call baseline in 16. Of the agent's other 11, 5 were wrong, 5 "not sure" and 1 partly right. In 4 of the 5 "not sure" cases and in 4 cases that lost their fix, the report was refused at the last step for citing a line that doesn't exist; D41 (§19.5) is the fix, built but not yet run on the cluster. Fixes that look unusable or doubtful: `image-03`, `place-07`, `storage-02`, `storage-03`. The runner's cleanup now deletes the shop namespace before a scenario's own cleanup steps and gives each step 2 minutes: after `place-07`, deleting the volume while a claim still used it had waited for kubectl's 15-minute timeout. A person still has to grade both runs (`grading.md` in each folder).

**Status 2026-12-22:** the code for K1–K5 is written. K1 is done: the shop runs on kind, the read-only account passes its checks on the real cluster, and one scenario from each of the five groups breaks the shop as its file says. K2 is under way: in the first run (`gemini-3.5-flash-lite`, 15 steps) the agent named the cause in all five, by Claude's reading; a person has not graded them. Only one of the five fixes was accepted, because the other four came with an unusable success check. The instructions for that check were then made clearer, and in the second run (`data/eval/k8s/20261222-004532`) all five causes were named and all five fixes accepted. No fix has been applied yet, so none is proven to work. K3 has started: in the first full run (`data/eval/k8s/20261222-005919`) 19 of 37 cases finished; 17 stopped because no model was available (our own Gemini cap of 250 requests a day, and outages) and one on a Docker login helper. By Claude's reading the agent was right in 15 of the 19, wrong in 3 and unsure in 1; the one-call baseline was right in 7. A person has not graded them (`grading.md` in that folder). K4 and K5 have not started. The second app of K4 has not been chosen.

| Step | Build | Done when |
|---|---|---|
| K1 | Install a container runtime, kind and kubectl; create the cluster and the read-only account (§19.3) | Online Boutique runs; the §19.3 permission tests pass; one scenario from each of `crash`, `image`, `place`, `health` and `healthy` breaks the shop as its file says |
| K2 | `investigate`, the `kubectl` tool (§19.2), masking fixes, the loop with its step budget, and a cited report in the terminal | The agent finishes those five scenarios with a cited cause or an honest "not sure" |
| K3 | A runner that breaks, investigates and resets each scenario; the one-call baseline | All scenarios are run and graded for both; each failure is sorted by cause (§15 failure buckets) and the biggest group is fixed first |
| K4 | A second open-source app with its own broken scenarios (§19.10) | Its first score is recorded before any change to the agent. Repeat with new apps |
| K5 | Approval with the freshness re-check, fix contents, `applied`, the Notifier and the watcher | A broken scenario goes from detection to a verified, closed case |

### 19.13 Changes from the first full run (D42)

Each comes from a mistake seen in the 37 cases of `20261222-005919` and `20261223-094021`. None names the demo app or a scenario (§19.10).

- **Citation errors say where to look:** a refused citation names the step's request and length, and the error lists every step that can be cited with its request and line count. Seen in `place-03`, `place-05`, `place-06` and `storage-04`, where the agent cited lines past the end of a two-line output.
- **A success check that already passes shows what it reads now:** the refusal quotes the lines that match `contains` (or the first lines), so the agent can choose text that will change. Seen in `crash-02`, `health-08` and `healthy-03`.
- **Only real shell substitutions are refused:** `$(` or a backtick inside single quotes is text, such as a broken image name that a rollback puts back. Seen in `image-02`.
- **Three prompt rules:** look in the other allowed namespaces before calling a referenced object missing (`storage-01`, `storage-03`); a fix puts back what the change was for instead of removing the failing part (`storage-01`, `storage-02`, `storage-03`); propose no patch for fields that cannot change after creation, and say the object must be recreated (`place-07`).
- Not changed: the step budget (15), and wrong causes that would need scenario knowledge (`place-02`, `place-08`, `health-04`).
- To measure: run the cases above again, with the same model, before and after, and grade both.
- **Result (run `20261224-111249`, graded by a person on Dec 25):** right cause in 9 of 12, with a working fix in 4. Helped: the citation help and correction tries (`place-03`, `place-06`, `storage-04` went from not sure to right; `place-05` kept its cause), the "reads now" text (`crash-02`, `healthy-03` kept their fixes), the quote rule (`image-02`'s fix was accepted, though it guesses the tag) and the restore rule (`storage-02`). Did not help: the namespace rule (`storage-01`, `storage-03` still wrong) and the rule on fields that cannot change (`place-06`, `place-07`, `storage-04` still propose refused patches). Next candidates: enforce both in code instead of the prompt.

### 19.14 Trying a fix before it is offered (D45)

On the two unseen apps the agent named the right cause in 18 of 22 but gave a working fix in only 14. The misses were mechanical, so code checks them, without app knowledge:

- Before a fix is accepted, the object it patches is read with the read-only account (`kubectl get -o json`) and the patch is applied to that copy (`ops_agent/fix_check.py`: JSON, merge and strategic patches; strategic merge by the usual keys, any other list replaced).
- Refused, with what it would change: a patch that would fail (a path that does not exist), a patch that changes nothing (`ot-port-01` set `port` to the value it had; the fault was `targetPort`), and a JSON patch that points into a named list (env, ports, volumes) by position at an entry the report never mentions (`ot-design-01` changed env entry 6, `LOCUST_SPAWN_RATE`, meaning `LOCUST_AUTOSTART`). A `test` op on the entry's name makes a position safe.
- Not refused: anything when the object cannot be read. The refusal uses the same correction tries as the other report errors (D41).
- Not covered: guessed values (`ot-crash-01`'s 128Mi), and success checks that already pass (`ot-svc-01`).

### 19.15 Decide later, from results

- A third app, after the Bookinfo score (K4 says to repeat with new apps).
- The list of failure types, severity rules and past-case search for Kubernetes (after K3).
