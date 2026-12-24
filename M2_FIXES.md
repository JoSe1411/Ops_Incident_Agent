# M2 Fix List (for the implementing model)

Review of Milestone 2 against `MASTER_PLAN.md`, 2026-12-14. M2 passes `verify-m2`, pytest is 54 passed / 0 skipped, and `ops_agent` counts are unchanged. The handoff report followed R9 well, and the three declared deviations (`verify-m2`, the `embed_fn` hook with optional `source` on `search_incidents`, and the optional `find_errors` times) are **accepted**.

The items below must be fixed before M3 starts. Same ground rules: **implement what this says; if something is impossible or clearly wrong, stop and flag it. Don't quietly change the design.** `MASTER_PLAN.md` has been updated to match (§0.1 R3, §9, §9.1, §10.1, §10.2). Read those sections first.

Do them in order. G1 and G2 matter most.

---

## G1. Token cap must measure what the model actually receives

**Problem:** `_apply_caps` estimates tokens on a short rendering (`_render_log_line`, `str(row)`), but the tool returns `ToolResult.to_dict()`, whose JSON has a labelled field for every value. Measured on `ops_agent`: `tail` of job run 7, rabbitmq, controller-01, 200 lines → code estimate **3,949** tokens, real `len(json.dumps(result.to_dict())) // 4` ≈ **6,638**. The test `test_caps_at_200_and_201_lines_and_token_cap` only asserts `r_tok.estimated_tokens <= 4000`, which is the code grading itself (R3).

**Fix:**
1. Measure the cap on the exact serialised output: `json.dumps(result.to_dict())` (or whatever single function M3 will use to serialise tool output; define it once in `tools.py` and use it in both the cap and M3).
2. Keep `estimate_tokens` (~4 chars/token); just apply it to that serialised text, including the notice and metadata.
3. `estimated_tokens` on the result must equal the estimate of the full serialised output.

**Done when:** a test computes `len(json.dumps(res.to_dict()))` itself (not via the code's estimator) and asserts it is ≤ 16,000 chars (4,000 tokens × 4) for: `tail` with 200 lines, `follow_request` with 201 lines, the 20 × 1,500-char token-cap case, and `query_ops` with `limit` 200. Run the same check in `verify-m2` against the real `ops_agent` data (largest stream: job run 7, rabbitmq, controller-01).

## G2. No looking into the future

**Problem:** `query_ops` returns records newer than the job run under investigation. On `ops_agent`:
- `previous_runs_of_job` also returns **later** runs: 50 of 56 runs have one.
- `disk_usage` / `service_status`: 53 runs have readings on their hosts more than 2 h after the run ended.
- `changes_since`: 7 runs would see commits made after the run.

During a real incident this data wouldn't exist yet. In replay and evaluation it does, so the agent would solve incidents with hindsight and scores would be inflated. New rule in plan §9: nothing newer than the run's `finished_at` + 2 h, from any tool.

**Fix:**
1. Pass `job_run_id` into `_exec_query_ops` (and `_exec_search_incidents`, see 4) and load the run once.
2. Cut-off = `finished_at + 2 h` (`started_at + 2 h` if `finished_at` is null).
3. `recent_runs_on_host`: `started_at <= cut-off`.
4. `previous_runs_of_job`: `started_at < run.started_at` (strictly earlier runs; excludes the run itself).
5. `disk_usage`, `service_status`: `ts <= cut-off`.
6. `changes_since`: `committed_at <= cut-off`.
7. `search_incidents`: only incidents with `confirmed_at <= cut-off` (none exist yet; add it now so M6 can't forget).
8. `get_run`: allow any run (it's metadata), but refuse a run that started after the cut-off, with a semantic error.
9. `total_count` and the 200/201 notice must use the bounded count.
10. Update the `query_ops` and `get_run` tool descriptions (Layer 1) to say results are "as of this job run".

**Done when:** tests insert, for an isolated run, one record of each kind just inside the cut-off and one 1 second after it (a later run of the same job, a disk reading, a service reading, a commit), and assert the exact rows returned: the inside record present, the later record absent. `previous_runs_of_job` must not return the run itself. `verify-m2` reports `future_rows_returned: 0`, computed over every failed run in `ops_agent`.

## G3. Host names come from the inventory, not a naming pattern

**Problem:** `_INFRA_HOST_RE` in `signatures.py` hard-codes the generator's name prefixes (`controller-`, `compute-`, `lab-ctrl-` …). It matches all 23 synthetic hosts, but no real ones: `Connection refused to prod-db01 port 3306` → `prod-db01` is kept; `mq-node-2` → `mq-node-<N>`. The same error on two hosts then gets two different signatures. This is a shortcut fitted to our own data (R6). Also, `find_errors` passes the run's hosts as `known_hosts` while `search_incidents` passes all hosts. Different callers could produce different signatures for the same message.

**Fix (plan §10.1):**
1. Delete `_INFRA_HOST_RE`.
2. Hostnames are replaced from the full `ops.hosts` list, the same list for every caller. Add one helper, e.g. `load_known_hosts(conn)`, and use it in `find_errors`, `search_incidents` and (later) M6 incident storage.
3. Keep the general FQDN rule, but don't limit it to a fixed list of top-level names (`internal|corp|…`). Any dotted name of ≥ 3 labels made of letters, digits and hyphens counts, except version-like strings (e.g. `2.1.0`) and file names with an extension (e.g. `nova.conf`).
4. Host replacement must still run **before** number replacement, so `prod-db01` becomes `<HOST>`, not `prod-db<N>`.

**Done when:** `test_signatures.py` has hand-written literal cases using hosts **outside** the generator's style, passed via `known_hosts`, e.g. `Connection refused to prod-db01 port 3306` → `Connection refused to <HOST> port <N>`, and `AMQP server on mq-node-2 is unreachable` → `AMQP server on <HOST> is unreachable`. Include near-misses that must **not** become `<HOST>`: `nova.conf`, `v2.1.0`, `keystoneauth1`. Also show that the same message on two different inventory hosts gives the same signature hash. Existing tests still pass.

## G4. `query_ops` tests must assert exact rows

**Problem:** `test_query_ops_all_five_named_queries_and_no_incident_ref` only checks `len(rows) >= 1`. It would pass with wrong rows, wrong order or wrong filtering (R3).

**Fix:** for each of the five named queries, insert known rows in the isolated fixture and assert the exact list returned (ids or key fields, in order), including at least one row that must be absent: another host's row, and a too-new row from G2. Also assert one layer-3 error each for an unknown host, an unknown job name and an unknown commit, with literal suggestion lists.

**Done when:** the test fails if you change any query's `ORDER BY`, drop its `WHERE host = %s`, or remove the G2 cut-off. Try each once by hand, then undo, and say so in the handoff report.

## G5. Similarity: take the closest matches first, then rank them

**Problem:** the similarity query orders by `fix_verified, pair_freq, confirmed_at` and then applies `LIMIT`. A 0.76 match with a verified fix can therefore push out a 0.98 match. The code followed the old plan wording; the plan is now fixed (§10.2).

**Fix:** in the similarity branch, select the top `remaining` rows by similarity (`ORDER BY i.embedding <=> %s` with the threshold), then order those rows by `fix_verified DESC, pair_freq DESC, confirmed_at DESC, id DESC`. The exact-match group is unchanged.

**Done when:** a test with 6 incidents above the threshold, where the least similar has `fix_verified = true`, shows that incident is **not** returned and the 5 most similar are, in the stated order.

## Small items

- `test_agent_tools_ro_cannot_write_or_read_cases`: replace `pytest.raises(Exception)` with `pytest.raises(psycopg.errors.InsufficientPrivilege)`, so the test can't pass for a different reason.
- `find_errors` without times: if the run itself is ≥ 6 h long, the default window `[started_at, finished_at]` fails the < 6 h rule. Default instead to the last 6 h minus 1 s ending at `finished_at`. State that in the tool description.

## Handoff

When done, write the R9 handoff report again: what changed per item, deviations (even if none), exact commands and output (pytest 0 failed / 0 skipped, `verify-m2`, `verify-m1`, `ops_agent` counts before and after pytest), and known gaps. For G4, include the deliberate breakages you tried and which test failed for each.
