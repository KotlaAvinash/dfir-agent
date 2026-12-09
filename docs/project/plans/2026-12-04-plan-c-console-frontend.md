# Plan C — Analyst console front end Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The analyst console UI from the approved prototype — header, phase bar, tabs, drawer, Live overview, the five phase screens and the workspace views — built in React + TypeScript against the console API contract, fully working on a mock case so it can be built now, in parallel with the Python work, and wired to the real server in Plan B.

**Architecture:** A Vite app in `console/` (source, not shipped). `npm run build` writes the bundle to `src/dfir/console/static/` (shipped as package data; the VM needs no Node). All data goes through one typed API client (`src/api/client.ts`) that matches the endpoints of the console design §5.2; a Vite dev-server middleware (`console/mock/`) serves the same endpoints from a fixture case and replays its activity log over SSE, so every screen works without the backend. Live updates are applied incrementally from SSE records; derived phase states come from the API.

**Tech Stack:** Node 24 / npm 11 (installed), Vite, React 18, TypeScript (strict), Vitest + React Testing Library, Playwright (Chromium via the installed Edge channel), react-markdown (raw HTML disabled), ESLint.

**Spec:** `docs/design/2026-12-04-analyst-console-design.md` §5.2 (endpoints), §5.3 (front end), §6a (testing); visual reference `docs/design/console-prototype.html`; case layout 2 (Plan D) and log sources / questions (Plan E) for the data shown.

## Global Constraints

- Work only inside `console/` and `src/dfir/console/static/` (+ `.gitignore`, `pyproject.toml` package-data line, `README.md` section). Never touch Python sources (Plan E is being built in parallel on another branch).
- Never `dangerouslySetInnerHTML`; ESLint rule `react/no-danger: error`. All untrusted text (evidence names, log lines, agent text, report Markdown) renders as text; Markdown via react-markdown with `skipHtml` and links rendered as plain text (no navigation).
- Visual design follows `docs/design/console-prototype.html`: dark forensic theme, its colour tokens, severity/status pills, phase cards with pulsing dot for active phases. Sentence case labels.
- No network access beyond the same origin; no CDNs, no external fonts (CSP `default-src 'self'` in Plan B).
- Fixture data is synthetic (the prototype's illustrative case), never real evidence.
- Commit with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`; never commit `console/node_modules/`.
- Edit files with Edit/Write tools, not shell heredocs.

## Review Focus

1. **Clicks never lost during live updates** (the prototype's bug): SSE records append incrementally; open drawers, selected rows and scroll positions survive new records. Test in Task 3.
2. **Untrusted text is inert**: `<script>`, `<img onerror>`, `javascript:` links and Markdown links in evidence names, log lines, agent text and the report render as text. Test in Task 6.
3. **Big data**: Timeline and Activity Log never render more than one page (≤ 500 rows) and page server-side; a 100k-record activity log stays responsive (virtualised list or paging). Test in Task 5.
4. **Reconnect**: SSE drop → reconnect with `Last-Event-ID`, no duplicate or missing records. Test in Task 3.
5. **Empty / failed states**: case with no activity log ("case predates the console"), failed steps, no findings, no agents, open analyst questions — each screen shows a clear state, never a blank or a crash. Tests in Tasks 4–5.

---

### Task 1: Scaffold, API contract, mock server, theme

**Files:** Create `console/package.json`, `console/vite.config.ts`, `console/tsconfig.json`, `console/eslint.config.js`, `console/index.html`, `console/src/main.tsx`, `console/src/theme.css`, `console/src/api/types.ts`, `console/src/api/client.ts`, `console/src/api/sse.ts`, `console/mock/fixture-case.ts`, `console/mock/server.ts` (Vite plugin middleware), `console/src/App.tsx` (placeholder), tests under `console/src/**/*.test.ts(x)`. Modify `.gitignore` (`console/node_modules/`, `console/dist/`), `pyproject.toml` (package data `dfir/console/static/**`).

**Interfaces:**
- `types.ts`: `CaseSummary`, `PhaseState` (`phase`, `status: "not_started"|"running"|"done"|"failed"|"interrupted"`, `progress: number`, `info: string`), `ActivityRecord` (fields of console design §5.1: seq, action_id, run_id, ts_start, ts_end, duration_s, phase, kind, actor, action, evidence_id, tool, tool_version, command, inputs, outputs `{path, folder, file, format, size_bytes, sha256, md5, rows}`, status, message, error, details), `EvidenceItem` (Plan D/E fields incl. label, host, os, kind, log_type, members count, sha256, md5, acquisition_match, status, notes), `Step`, `Agent`, `TrailEntry`, `Finding` (+ `CitedEvent`), `TimelinePage`, `CustodyRecord`, `Question` (Plan E state shape).
- `client.ts`: one function per endpoint of design §5.2 (`listCases`, `getCase`, `getActivity(params)`, `getEvidence`, `getSteps`, `getAgents`, `getTrail`, `getFindings`, `getFinding`, `getTimeline(params)`, `getCustody`, `getQuestions`, `fileUrl(path)`, `createCase`, `stopCase`), all `fetch` with `credentials: "same-origin"`, typed results, errors → `ApiError(status, message)`. `getQuestions` → `GET /api/cases/{id}/questions` (added to the contract; Plan B implements it).
- `sse.ts`: `subscribeActivity(caseId, lastSeq, onRecord, onState) -> unsubscribe` using `EventSource` on `/api/cases/{id}/stream`, de-duplicates by `seq`, reconnects with `Last-Event-ID` (EventSource default) and exposes `connected|reconnecting|closed`.
- Mock: the prototype's illustrative case (≈ 3 evidence items incl. a BitLocker VHDX flagged encrypted, ≈ 12 tool steps, 5 agents, 6 findings with cited rows, ≈ 400 activity records, 2 open questions); `GET` endpoints per contract with server-side filtering/paging; `/stream` replays records at 20/s from `Last-Event-ID`.
- `npm run dev` (mock), `npm run build` (→ `../src/dfir/console/static/`, `emptyOutDir: true`), `npm test` (Vitest), `npm run lint`, `npm run e2e` (Playwright, Task 6).

- [ ] **Step 1: Failing tests**: `client.test.ts` (each function hits the right URL with params; non-2xx → ApiError), `sse.test.ts` (dedupe by seq; reconnect passes last id — use a fake EventSource), `mock.test.ts` (paging and filters of activity/timeline match the contract).
- [ ] **Step 2: Run** `npm test` in `console/` — FAIL. **Step 3: Implement.** **Step 4: Run** `npm test`, `npm run lint`, `npm run build` — PASS; bundle appears in `src/dfir/console/static/index.html`.
- [ ] **Step 5: Commit** `feat(console): scaffold, API contract, mock server, theme`.

### Task 2: App shell — header, phase bar, tabs, drawer

**Files:** Create `console/src/shell/Header.tsx`, `PhaseBar.tsx`, `WorkspaceBar.tsx`, `Tabs.tsx`, `Drawer.tsx`, `CaseContext.tsx`, tests.

**Interfaces:**
- Header: case switcher (cases list), run status pill, elapsed time, counters (agents active, tools running, events, findings) from `getCase` + live records.
- Phase bar: five cards ①–⑤ with progress bar, info line, pulsing dot while `running`, failed/interrupted styling; click opens/focuses that phase tab.
- Workspace bar: Evidence, Timeline, Findings, Agents, Custody, Activity Log (+ Questions badge when open questions exist).
- Tabs: permanent **Live overview** + closable tabs; open tabs per case persisted in `localStorage` (`dfir.tabs.<caseId>`); keyboard: Ctrl+W closes active closable tab.
- Drawer: right side panel for a tool run / agent / finding / activity record / evidence item; Esc closes; stays open across live updates.

- [ ] **Step 1: Failing tests**: phase card click opens tab once (second click focuses); tabs persist per case across remount; Live overview not closable; drawer opens/closes with Esc; counters update when a live record arrives.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4:** test + lint + build — PASS.
- [ ] **Step 5: Commit** `feat(console): shell with phase bar, tabs and drawer`.

### Task 3: Live overview and live updates

**Files:** Create `console/src/views/LiveOverview.tsx`, `console/src/live/useLiveActivity.ts`, tests.

**Interfaces:**
- `useLiveActivity(caseId)` — loads the latest page, then subscribes via `sse.ts`; keeps an append-only store keyed by `seq` (no full re-render: list components keyed by seq, `React.memo` rows); exposes records, connection state, and derived live counters.
- Live overview: current phase, worker slots (tool per slot from running `step_started` without finish), agents active, live agent feed (latest agent records), latest findings with severity/MITRE/verification, connection indicator.

- [ ] **Step 1: Failing tests**: records stream in without remounting existing rows (RF1: a row's DOM node identity is stable across 50 new records; an open drawer stays open); duplicate seq ignored; reconnect resumes after last seq (RF4); worker slots reflect start/finish pairs.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4:** test + lint + build — PASS.
- [ ] **Step 5: Commit** `feat(console): live overview with incremental SSE updates`.

### Task 4: Phase screens ①–⑤

**Files:** Create `console/src/views/phases/Identification.tsx`, `Preservation.tsx`, `Examination.tsx`, `Analysis.tsx`, `Reporting.tsx`, tests.

**Interfaces (design §5.3 table, plus Plans D/E data):**
- ① Evidence table (label, file, kind/log type + confidence, host/OS, size, playbook, status, notes; encrypted/unsupported shown with reason) + open analyst questions panel (id, text, guesses, the exact `dfir answer` command to copy).
- ② Per-item MD5/SHA-256, acquisition match (match/mismatch/no log), read-only/unchanged state, live custody feed.
- ③ Steps done/total, running, failed, rows; worker slots; tool-run table; row → drawer with command (copy button), version, log tail, output files (path, format, size, SHA-256, MD5, download link via `fileUrl`).
- ④ Agent cards (role, model, status, current action, steps used/budget) — works with today's single lead and with future team roles (role list from data, nothing hard-coded); hypotheses list if present; live feed; card → drawer with reasoning trail and tool calls (paged via `getTrail`).
- ⑤ Verified/rejected/draft counts with reasons, MITRE coverage, output files with download links, report preview (react-markdown, `skipHtml`, links as text).
- Empty/failed states for each (RF5).

- [ ] **Step 1: Failing tests**: one render test per screen against the fixture; empty-state test per screen; failed-step row shows the error; questions panel shows the copyable command; report preview renders headings but not raw HTML.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4:** test + lint + build — PASS.
- [ ] **Step 5: Commit** `feat(console): five phase screens`.

### Task 5: Workspace views

**Files:** Create `console/src/views/Evidence.tsx`, `Timeline.tsx`, `Findings.tsx`, `Agents.tsx`, `Custody.tsx`, `ActivityLog.tsx`, `Questions.tsx`, tests.

**Interfaces:**
- Timeline: server-paged (page size ≤ 500) with filters (from/to, host, user, artifact, text); cited events show finding badges; row → drawer with the event and `raw_ref`/`source_file`.
- Findings: sortable table (severity, confidence, MITRE, status, contested flag if present); row → drawer with narrative and cited rows.
- Agents: all agents across runs, run filter.
- Custody: custody log, run filter.
- Activity Log: filters phase/actor/evidence/kind/status/run; every output path with format and a copy-path button; server-paged / virtualised (RF3).
- Questions: all questions with status and copyable `dfir answer` commands.
- Evidence: same table as ① (shared component).

- [ ] **Step 1: Failing tests**: timeline requests pages with filters and never renders > 500 rows; activity log with a 100k-record mock stays under 1 s initial render (paged); copy-path writes the path to the clipboard (mock `navigator.clipboard`); findings sort; empty states.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4:** test + lint + build — PASS.
- [ ] **Step 5: Commit** `feat(console): workspace views`.

### Task 6: Safety tests, end-to-end smoke, packaging and docs

**Files:** Create `console/e2e/smoke.spec.ts`, `console/playwright.config.ts`, `console/src/security.test.tsx`. Modify `README.md` (console section: how to build, how it is served once Plan B lands, screenshots unchanged).

- [ ] **Step 1: Failing tests**: `security.test.tsx` (RF2) — evidence name `<script>alert(1)</script>`, log line `<img src=x onerror=alert(1)>`, agent text with `javascript:` link and Markdown `[x](javascript:alert(1))` render inert (no `script`/`img`/`a[href^=javascript]` in the DOM); lint fails on a file using `dangerouslySetInnerHTML` (test the ESLint config programmatically). Playwright smoke (mock server, Edge channel): open phase ③ tab, open a tool drawer, open a finding with cited rows, filter the Activity Log, survive live records with the drawer open.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4:** `npm test`, `npm run lint`, `npm run e2e`, `npm run build` — PASS; `src/dfir/console/static/` updated.
- [ ] **Step 5: Commit** `feat(console): safety tests, e2e smoke, packaged bundle`.

## Out of scope

- The Python console server, case data service, run lock, Stop/Re-run and pywebview window → Plan B (after Plans E and F).
- Replay time scrubber (design §7, optional).
- Team-specific views (task board, debate threads, votes, QA notes) → added with the agent-team plans; the Analysis screen is already role-agnostic.
