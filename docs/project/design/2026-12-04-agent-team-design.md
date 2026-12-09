# Agent team — design

Date: 2026-12-04 · Status: draft for approval · Replaces §7 ("Findings per artifact family and
correlation") of `2026-12-04-case-structure-and-log-intelligence-design.md` (becomes Plan G).
Builds on M1 (single lead agent, `agents/loop.py`, `agents/tools.py`, `llm/router.py`, verifier) and
Plan D (layout 2). Local only (never pushed).

## 1. Why

Today one AI agent (the lead) does all planning, hypotheses, analysis and conclusions in one context
with one step budget. The investigator's concerns, in their words: "a single agent doing all planning
and hypothesis can make a mistake"; it "should discuss with other agents and then come to
conclusion"; it should "deploy a team like lead analyst and researcher analyst — a complete team from
receiving to completing the report".

**Goals:** a standing team of AI roles covering every phase from intake to final report; decisions
made by structured discussion and independent agreement, not by one agent; every conclusion's
confidence reflects how strongly independent agents agreed; everything recorded and visible in the
console.

**Non-goals:** a free-form agent swarm that spawns agents at will; agents writing to evidence or
running arbitrary commands; replacing the deterministic pipeline and verifier with LLM judgement.

**Anti-goals:** a report where a single unchallenged model call decides a finding; disagreements
hidden from the report; runaway cost; runs whose reasoning can't be reconstructed afterwards.

**Constraint from the investigator:** possibly only ONE model will be available, and the model gives
different answers to the same question. The design must work with one model and use that variation.

## 2. Approaches considered

- A. One lead with a bigger prompt and more steps. Cheapest; keeps the single point of failure. Rejected.
- B. Free agent swarm (agents create agents, chat freely). Flexible; unbounded cost, unrepeatable,
  hard to audit. Rejected.
- **C. Fixed roles + task board + structured deliberation, orchestrated by code (chosen).** The code
  decides which roles run (from the data present) and when; the Lead steers *what* they work on;
  decisions go through bounded, recorded discussion rounds and independent votes.

## 3. The team

| Role | Phases | Responsibility | Tools (all read-only on evidence) |
|---|---|---|---|
| **Lead Analyst** | all | Owns the case: plan, hypotheses, task board, decisions, when to stop | case overview, task board, all query tools |
| **Evidence Officer** | ① ② | Reviews the evidence register; identifies unknown logs before asking the analyst; flags gaps, encryption, hash/acquisition-log mismatches | register, samples of unknown files (text only), questions |
| **Examiner** | ③ | Chooses extra tool runs from what was found (EZ tools on hives, Hindsight on browser profiles, YARA on suspicious files); retries failed steps with other settings | `request_tool_run` (only registered tools/playbook steps, executed by the pipeline) |
| **Specialist analysts** (one per artifact family with data) | ④ | Deep analysis of their family using skills; propose findings | query tools scoped to their family + skills |
| **Researcher** | ③ ④ | Background research: binaries, service names, ATT&CK, log-format docs, IOC reputation | `web_lookup` (policy-filtered, §7) + skills |
| **Malware Analyst** | ④ | Static analysis of extracted suspicious binaries (capa, FLOSS, Ghidra headless/MCP once installed) | malware tools on `02_extracted` copies |
| **Correlation Analyst** | ④ | Builds the attack story across families from findings + deterministic correlation candidates | entity / pivot / candidates tools |
| **Reviewer** (devil's advocate) | ④ ⑤ | Challenges every hypothesis and finding: alternative explanations, timezone/clock issues, overclaiming | query tools (sees claim + cited rows, not the proposer's reasoning) |
| **Quality Auditor** | gate at the end of every phase | Questions the *process* of each phase (not the conclusions — that is the Reviewer): completeness, failures, coverage gaps, unanswered brief questions; triggers bounded rework through the Lead; writes QA notes and lessons-learned suggestions (§5.6) | phase checklists (code) + read access to register, activity log, step results, task board, findings |
| **Report Writer** | interim + ⑤ | Interim reports per phase and the final report (executive + technical), from verified/decided items only | read-only access to decisions, findings, facts |

Specialist families: `eventlogs`, `execution_persistence`, `filesystem`, `browser`, `edr`, `proxy`,
`linux_logs`, `web`, `cloud` (design §11.1 of the case-structure design). Roles without work are not
started (no browser data → no browser specialist; no suspicious binaries → no malware analyst).

## 4. How the team works

### 4.1 Task board
Tables `tasks` (id, phase, title, detail, assigned_role, created_by, status
open/working/done/blocked, result, parent_task, round) — extends the existing `leads` table. The Lead
creates tasks; the orchestrator dispatches each open task to its role's agent; results return to the
Lead. Agents can propose tasks; only the Lead accepts them. Console shows the board live.

### 4.2 Case lifecycle (orchestrator = code)
1. **Identification:** Evidence Officer reviews register → questions / notes. Lead reads brief + register.
2. **Planning meeting** (§5.1) → plan, hypotheses, first tasks.
3. **Examination:** pipeline runs; Examiner reviews results and requests extra tool runs (bounded).
4. **Analysis rounds:** specialists, Researcher, Malware Analyst work tasks → propose findings →
   **hypothesis debates** (§5.2) → Lead creates follow-up tasks. Repeat up to `max_rounds` (default 3)
   or until the Lead declares the plan answered.
5. **Correlation:** Correlation Analyst assembles the story; debated like any finding.
6. **Case conference** (§5.3) → final decisions.
7. **Reporting:** deterministic verifier, then Report Writer. Interim reports after each phase.

### 4.3 Bounds
`team.max_agents_parallel` (default 1 in this milestone; agents run in sequence on one locked DB
connection, see Plan G notes), per-role step budgets, `max_rounds`, `max_debate_rounds` (2),
`votes` (3), and `cost_limit_usd` per case (stop starting new work when reached; finish and report).

## 5. Deliberation (the core of reliability)

### 5.1 Planning meeting
Lead drafts plan + hypotheses → Evidence Officer ("what the evidence can / can't answer"),
each specialist ("what my artifacts can test"), Researcher ("known patterns that fit the brief")
comment independently → Lead revises. Recorded: draft, comments, final plan, objections not adopted.

### 5.2 Hypothesis debate
For each hypothesis or proposed finding:
1. **Proposer** (specialist) states the claim with cited event ids.
2. **Challenger** (Reviewer) — fresh instance, sees the claim and the cited rows (not the proposer's
   reasoning) — argues alternatives and may query.
3. **Witnesses** — other specialists whose families have relevant data — add evidence for/against.
4. **Vote** (§5.4) on the decision: supported / refuted / needs more work.
5. "Needs more work" → Lead creates tasks. At most `max_debate_rounds` exchanges per item.

### 5.3 Case conference
All findings and the attack story reviewed once more. **Two-agent rule:** a finding enters the report
only if its proposer and at least one independent agent (another family's specialist or the Reviewer)
agree. Unresolved disagreement → reported as **contested**, with both positions and their evidence.

### 5.4 Independent votes with one model (self-consistency)
Decisions that change a status are asked `votes` (3) times to independent instances (fresh context,
same claim + cited rows + the debate transcript summary, no access to each other's votes).
3/3 → accepted, high confidence; 2/3 → accepted, medium confidence, dissent kept; otherwise
contested / needs more work. Votes are short (a decision + one-paragraph reason), so the extra cost
is small. Works with a single model; if several models are configured, votes are spread across them.

### 5.5 Independence rules
Separate instances per role; the Challenger never sees the Proposer's chain of thought; voters don't
see other votes; role prompts and skills differ per role. Optional per-role models in `models.yaml`.

### 5.6 Quality gates (Quality Auditor)
At the end of every phase, before the interim report, the orchestrator runs a gate:
1. **Deterministic checklist (code)** — always the same checks, e.g.
   ① unidentified items, missing hostnames, unknown-timezone sources, unanswered questions;
   ② items without hashes, acquisition-hash mismatches, custody gaps;
   ③ failed/partial steps, suspiciously empty outputs (0 rows where data is expected, e.g. no
   Security.evtx events), skipped extractions, unexamined evidence;
   ④ hypotheses never tested, families with data but no specialist work, brief questions without an
   answer, large gaps in the timeline;
   ⑤ claims without citations in the text, confidence wording vs vote basis, contested items
   missing from the report.
2. **Auditor agent (LLM)** reviews checklist results plus the phase's records and judges what is
   incomplete or weak, using the phase's QA skill (`qa-identification` … `qa-reporting`).
3. **Rework:** the Auditor proposes tasks (re-run step with other settings, extra tool via the
   Examiner, new analysis task, report section rewrite); the Lead accepts or declines each (recorded).
   At most **one rework loop per gate**; what remains goes in the QA notes.
4. **Output:** a "QA notes" section in that phase's interim report — what was checked, what was
   fixed, what remains open — plus `06_analysis\qa\<phase>.md`.
5. **Lessons learned (across cases):** improvement suggestions for skills, playbooks, settings or
   tools are appended to `07_reports\lessons-learned.md` and to a tool-wide
   `config\lessons\pending.md`. They are never applied automatically — an analyst reviews and
   applies them (a forensic tool must not change itself between cases).
The Auditor never alters evidence, findings or votes directly; it only creates proposals.

## 6. Skills (analysis playbooks)

`skills\<name>\SKILL.md` (built-in under `src/dfir/skills/`, user skills in `config\skills\`, user
overrides by name). Frontmatter: `name`, `description` (when to use), `roles`, `families`, `mitre`.
Body: goal, steps with ready-made queries against our tables, what confirms / rules out, common
mistakes, when to record a finding. Agents see the list (name + description) for their role and load
with `load_skill(name)`; each finding records the skills used.

Starter set (≈18): method — `case-triage`, `hypothesis-testing`, `timeline-analysis`,
`pivoting-and-correlation`, `writing-findings`, `reviewing-findings` (Reviewer's checklist);
attack stages — `initial-access`, `execution-evidence`, `persistence-hunting`, `credential-access`,
`windows-lateral-movement`, `data-exfiltration`, `anti-forensics`, `ransomware-triage`;
sources — `windows-event-logs`, `crowdstrike-fdr`, `zscaler-proxy`, `linux-auth-syslog`,
`aws-cloudtrail`; quality — `qa-identification`, `qa-preservation`, `qa-examination`,
`qa-analysis`, `qa-reporting`.

## 7. Researcher internet policy

Default **A — public, non-identifying lookups only** (investigator did not choose; designer's call,
one setting `research.policy: A|B|C`): file hashes, ATT&CK ids, tool / file / service names, log
format documentation. Never hostnames, usernames, internal IPs, file contents or case text.
B adds public IPs/domains for reputation; C = offline. A deterministic filter checks every outgoing
query against case entities (hosts, users, private IP ranges, internal domains) and blocks matches.
Every lookup (query, source, result summary) goes into the activity log.

## 8. Records and visibility

New tables: `tasks`, `discussions` (id, kind planning/debate/conference, subject, status),
`messages` (discussion id, role, instance, text, cited event ids, ts), `votes` (subject, instance,
decision, reason). Findings gain `confidence_basis` (votes), `contested`, `skills_used`,
`proposed_by`, `confirmed_by`. Every agent has its own transcript (`06_analysis\agents\`) and per-phase
agent log (Plan A). Report sections: method (team + who decided what), findings by family with
confidence and confirmations, correlated story, contested items, research performed.
Console (Plan C): team panel, task board, discussion threads, vote tallies.

## 9. Reliability properties (what this buys)

- No finding from a single unchallenged model call (two-agent rule + votes).
- Confidence is earned (vote agreement), not self-declared.
- Disagreement is visible (contested section) instead of silently resolved.
- Deterministic guards stay: evidence-row citation check, single-family "correlation" rejected,
  read-only locked DB, research filter.

## 10. Delivery

Plan G1 — team core: role registry, task board, orchestrator lifecycle, per-role toolboxes, records.
Plan G2 — deliberation: planning meeting, debates, votes, case conference, report sections,
quality gates (checklists, Auditor, one rework loop, QA notes, lessons-learned files).
Plan G3 — skills: loader + `load_skill` + starter set content.
Plan G4 — Examiner tool requests, Researcher (policy filter), Malware Analyst (after tools installed).
All testable with scripted fake models; real-model evaluation on public benchmark case when a model is available.

## 11. Decisions after the builder check (designer's calls)

1. **G1 without G2 stays honest.** Until deliberation exists, every finding is stored as
   `unreviewed` and the report lists it under "Unreviewed findings (single agent, not debated)".
   G2 switches findings to the debate/vote path; §9's guarantees hold from G2 on.
2. **Cost.** Each instance (role run, challenger, witness, voter) has its own budget from settings;
   a vote is a single model call. Backends report token usage into `Turn` (add to `llm/types.py` and
   both backends); price per model in `models.yaml` (`price_in`, `price_out` per 1M tokens). Default
   `cost_limit_usd: 25`; with no prices configured, `token_limit` (default 5M) applies instead.
   Spend is logged per agent in the activity log.
3. **Voters have no tools.** One call each: the claim, the full cited rows, a condensed debate
   summary; answer = decision + one-paragraph reason. Challenger and witnesses do have query tools.
4. **Verifier runs twice.** Before a debate (cited rows must exist — a failing claim is rejected and
   never debated) and at reporting (data may have changed; a conference-accepted finding that now
   fails is rejected with the reason). New columns are additive; M1-era findings load as `unreviewed`.
5. **Contested findings** must pass the citation check; they appear only in the "Contested" section,
   never in the executive summary. The Report Writer reads `supported` (with confidence) and
   `contested` items only.
6. **Sequential this milestone.** One orchestrator-held store connection; agents run one at a time;
   records are append-only and keyed by agent instance id so parallel execution can be added later
   (DuckDB cursors) without changing the record format.
7. **Family scope** uses `events.family` (added in Plan D). Family-scoped tools add
   `family IN (...)` by default; the read-only SQL tool stays unrestricted.
8. **models.yaml.** Per-role entries already exist (`roles:`); add optional `voters:` list. Votes
   go round-robin over the voter models that are available, in config order; default = the role's
   own model list.

## 12. Left to the builder

Prompt wording per role; exact budgets; table column details beyond the listed; how debate
summaries are condensed for voters.
