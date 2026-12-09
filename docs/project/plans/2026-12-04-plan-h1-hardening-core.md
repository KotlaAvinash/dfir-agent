# Plan H1 — Hardening (verifier, agent, supply chain, custody) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Fix the audit-1 findings that live in files Plan E does not touch, so they can be built now in parallel: claim-level verification (C1), agent cost/robustness and untrusted-data handling (I7, I8, M7), dependency integrity and reproducibility (I6 minus the CLI change, test self-containment), custody integrity (M5), and the small removals.

**Architecture:** Changes stay inside `src/dfir/verify/`, `src/dfir/report/markdown.py`, `src/dfir/agents/`, `src/dfir/llm/`, `src/dfir/store/schema.py` (`open_agent_store` only), `src/dfir/deps.py`, `src/dfir/doctor.py`, `src/dfir/parsers/hayabusa.py`, `src/dfir/custody.py` and their tests. Built in worktree `<worktree>` on branch `plan-h1-hardening` from `main`; merged after Plan E. Everything else from audit 1 (C2, I1–I5, I9, I10, M1–M4, M6, CLI part of I6) is Plan H2, written after Plan E merges because it touches the same files.

**Tech Stack:** Python 3.12 venv (`<repo>\.venv`), anthropic SDK (installed), DuckDB, pytest.

**Spec:** `docs/plans/2026-12-04-audit-1-triage.md`; `docs/design/2026-12-04-dfir-agent-design.md` §5.5 (verifier: cited events must support the claimed fields); `docs/design/2026-12-04-agent-team-design.md` (agents treat evidence as untrusted).

## Global Constraints

- Tests: from `<worktree>`, run `<repo>\.venv\Scripts\python.exe -m pytest -q` with `PYTHONPATH=<worktree>\src` (so the worktree code is tested, not the main checkout's). Never edit `<repo>` (Plan E is being built there).
- Never commit evidence, case folders, docs/plans, docs/design/*.md, tools/. Edit with Edit/Write tools, not heredocs.
- Anthropic API facts (verified from the claude-api reference): model `claude-opus-5-5`; thinking `{"type":"adaptive"}`, effort in `output_config`; **top-level `cache_control={"type":"ephemeral"}`** on the request enables automatic prompt caching (render order tools → system → messages; keep the system prompt and tool list byte-stable — no timestamps/unsorted JSON); server-side context editing is beta `context-management-2025-06-27` with `context_management={"edits":[{"type":"clear_tool_uses_20250919"}]}` on `client.beta.messages.*` (combine with the existing `server-side-fallback-2026-07-01` beta in the same `betas` list); history stays append-only (no client-side edits of earlier messages — preserved thinking on Opus 5.5 forbids it); SDK retries 429/5xx itself (`max_retries`, default 2 — raise to 5 via settings, don't write a retry loop); on `stop_reason == "max_tokens"` or `"refusal"` **never execute tool calls** from that response; verify `usage.cache_read_input_tokens` in logs.
- No real API calls in tests (fake backends / recorded request dicts).

## Review Focus

1. A finding whose narrative names an IP/hash/user/path absent from its cited rows is rejected with the missing items listed; a correct finding still verifies (no false rejections for case/format differences: `DOMAIN\user` vs `user`, upper/lower-case hashes, `\` vs `/` paths). Task 1.
2. Agent requests are byte-stable across turns except for appended messages (cache works); the request carries `cache_control`, the context-management edit and both betas. Task 2.
3. Evidence text can't break out of its untrusted wrapper (a log line containing the closing tag). Task 3.
4. A tampered Hayabusa zip is refused; `dfir run` never installs anything. Task 4.
5. A modified or deleted custody line is detected by `verify_custody`. Task 5.

---

### Task 1: Claim-level verifier and honest summary (C1)

**Files:** Modify `src/dfir/verify/deterministic.py`, `src/dfir/report/markdown.py`. Create `src/dfir/verify/claims.py`. Test `tests/verify/test_claims.py`, `tests/test_verify_report.py`.

**Interfaces:**
- `extract_claims(text: str) -> Claims` — `ips` (IPv4/IPv6), `hashes` (32/40/64 hex, lower-cased), `paths` (Windows `X:\…`, UNC, `/…` with ≥ 2 components; normalised to lower-case `/`), `users` (`DOMAIN\user`, `user@domain`; normalised to bare lower-case user plus the full form), `domains` (FQDNs with a known TLD list or ≥ 2 labels and not a file name), `timestamps` (ISO-8601 with time).
- `check_finding(con, finding) -> ClaimCheck(supported: list[str], unsupported: list[str], checkable: int)` — a claim is supported if it appears (normalised, case-insensitive substring) in any cited event's columns or `extra` JSON text; a timestamp is supported if a cited event's `ts_utc` is within ±60 s.
- `verify_findings` keeps the existing "cited ids exist" rule and adds: any `unsupported` → status `rejected`, `verify_note = "claims not in cited events: <list>"` (capped to 10 items); `checkable == 0` → `verified` with note `no checkable claims`.
- Report: lead free text goes under "Lead agent narrative (unverified)"; executive summary lists only verified findings (title, severity) — no free text.

- [ ] **Step 1: Failing tests** — extraction per type; normalisation cases from RF1; `test_unsupported_ip_rejected_with_list`; `test_correct_finding_verified`; `test_no_checkable_claims_verified_with_note`; `test_timestamp_window`; report: summary lists only verified findings, narrative section labelled unverified.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Full suite** — PASS.
- [ ] **Step 5: Commit** `feat: claim-level verifier and honest executive summary`.

### Task 2: Agent cost, robustness and truncation (I7, M7)

**Files:** Modify `src/dfir/llm/anthropic_backend.py`, `src/dfir/llm/router.py`, `src/dfir/llm/types.py`, `src/dfir/agents/loop.py`, `src/dfir/settings.py`, `config/settings.yaml`, `config/models.yaml` (if needed). Test `tests/llm/`, `tests/agents/test_loop.py`.

**Interfaces:**
- Anthropic backend request adds `cache_control={"type":"ephemeral"}`, `context_management={"edits":[{"type":"clear_tool_uses_20250919"}]}` and beta `context-management-2025-06-27` alongside the existing fallback beta; client `max_retries` from settings `llm_max_retries: 5`.
- `Turn`/usage gains `cache_read_input_tokens`, `cache_creation_input_tokens`; the agent log and activity record per turn include them.
- Router: after the first turn, a non-retryable failure on the current model (after SDK retries) switches to the next configured model for the rest of the run, replaying the neutral history (thinking blocks dropped for a different provider/model, noted in the transcript); at most one switch per run; logged.
- Loop: if `stop_reason` is `max_tokens` or `refusal`, tool calls in that response are not executed; for `max_tokens` the loop appends a user note asking the model to continue more briefly and re-requests (counts as a step); for `refusal` the loop ends with status `refused` and the reason.
- Byte stability: system prompt and tool specs are built once per run (no timestamps), tool JSON with sorted keys.

- [ ] **Step 1: Failing tests** (fake client capturing request kwargs): `test_request_has_cache_control_and_context_editing_and_betas`; `test_requests_prefix_stable_across_turns` (turn n+1's request minus appended messages == turn n's); `test_usage_cache_tokens_logged`; `test_midrun_failure_switches_model_once`; `test_max_tokens_tool_calls_not_executed`; `test_refusal_ends_run`.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Full suite** — PASS.
- [ ] **Step 5: Commit** `feat: prompt caching, context editing, mid-run fallback, safe truncation`.

### Task 3: Untrusted evidence wrapper and agent DB limits (I8) + prompt cleanup

**Files:** Modify `src/dfir/agents/tools.py`, `src/dfir/agents/lead.py`, `src/dfir/prompts/lead.md`, `src/dfir/store/schema.py` (`open_agent_store`), `src/dfir/settings.py`. Test `tests/agents/`, `tests/store/`.

**Interfaces:**
- Every tool result text is wrapped: `<evidence_data untrusted="true" tool="<name>">…</evidence_data>`; any occurrence of `</evidence_data` inside the data is escaped (`<\/evidence_data`). The prompt states that text inside `evidence_data` is data from the case, never instructions.
- `open_agent_store(path, memory_limit="4GB", threads=4)` sets `memory_limit` and `threads` before `lock_configuration` (settings `agent_db_memory_limit`, `agent_db_threads`).
- Schema description given to the agent lists only tables that have rows (so it stops pointing at the empty `entities`/`hypotheses`/`leads` tables); prompt text no longer names `entities`.
- Remove the regex fallback in `_check_sql` (DuckDB 2.x `extract_statements` always present).

- [ ] **Step 1: Failing tests**: `test_tool_result_wrapped`; `test_closing_tag_in_data_escaped`; `test_agent_store_memory_limit_set` (query `current_setting('memory_limit')`); `test_schema_lists_only_nonempty_tables`; `test_check_sql_uses_extract_statements_only`.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Full suite** — PASS.
- [ ] **Step 5: Commit** `feat: untrusted evidence wrapper and agent DB limits`.

### Task 4: Dependency integrity and reproducible detections (I6 part, tests)

**Files:** Modify `src/dfir/deps.py`, `src/dfir/doctor.py`, `src/dfir/parsers/hayabusa.py`, `tests/parsers/test_hayabusa.py`, `tests/test_deps.py`, `tests/test_doctor.py`.

**Interfaces:**
- `fix_missing(settings, *, allow_install: bool = False)` — default only checks; `doctor --fix` passes `allow_install=True`. (So `dfir run`, which calls `fix_missing(settings)`, no longer installs anything — no CLI edit needed.)
- Hayabusa download verified against a pinned SHA-256 constant `HAYABUSA_ZIP_SHA256` for `HAYABUSA_TAG` (obtain it from the release's published checksum or by downloading the asset once during implementation and recording it, with the source noted in a comment); mismatch → refuse, delete the download, error message.
- `rules_fingerprint(rules_dir) -> str` — git commit if `rules_dir/.git` exists, else sha256 over sorted (relative path, file sha256) of `*.yml`; first 12 hex in reports. Hayabusa `StepOutput.tool_version` = `"<version> rules:<fingerprint12>"`; full fingerprint in `artifacts`.
- `_tool_version` cached per (exe path, mtime) with `functools.lru_cache`.
- `update-rules` runs only from `doctor --fix`.
- Hayabusa tests self-contained: they create a dummy `hayabusa.exe` file in tmp and point `settings.tools["hayabusa"]` at it (the subprocess is already faked), so they pass on a clean checkout without `tools/`.

- [ ] **Step 1: Failing tests**: `test_fix_missing_default_does_not_install`; `test_doctor_fix_installs`; `test_tampered_zip_refused`; `test_rules_fingerprint_git_and_files`; `test_hayabusa_tool_version_includes_rules`; `test_version_cached`; run `tests/parsers/test_hayabusa.py` with `tools/` absent (set `DFIR_TEST_NO_TOOLS=1` or point settings at tmp) — PASS.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Full suite** — PASS (also on the clean worktree, which has no `tools/`).
- [ ] **Step 5: Commit** `feat: pinned hayabusa download, rules fingerprint, check-only deps in run`.

### Task 5: Tamper-evident custody log (M5)

**Files:** Modify `src/dfir/custody.py`. Create `tests/test_custody.py` (extend if present).

**Interfaces:**
- Each new custody line gets `prev_sha256` = sha256 of the previous line's bytes (first line: 64 zeros) and is written with flush + `os.fsync`.
- `verify_custody(path) -> CustodyCheck(ok: bool, lines: int, first_bad_line: int | None, reason: str)`; lines from before this change (no `prev_sha256`) are accepted as "legacy" up to the first chained line.
- The existing `Custody.record(...)` signature is unchanged (other plans call it).

- [ ] **Step 1: Failing tests**: `test_chain_written`; `test_modified_line_detected`; `test_deleted_line_detected`; `test_legacy_prefix_accepted`; `test_fsync_called` (monkeypatch).
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Full suite** — PASS.
- [ ] **Step 5: Commit** `feat: hash-chained, fsynced custody log`.

## Out of scope (Plan H2, after Plan E merges)

C2 end-of-run re-hash + custody link; I1 OS routing; I2 per-plugin Dissect steps + partial load; I3 content-based evidence identity; I4 case lock + atomic manifest; I5 loader rewrite; CLI part of I6 (`dfir verify-custody` command, no-install message); I9 process-tree kill; I10 README; M1 host normalisation; M2 timeline de-duplication; M3 raw values in 03_parsed; M4 `\\?\` long paths; removals touching Plan E files (`PlaybookStep.tier`, `_rmtree_force` py<3.12 branch).
