# DFIR Agent — Status Report (8 Dec 2026)

**Repository:** KotlaAvinash/dfir-agent (private)
- `main` = `4009d38`, pushed.
- Backup branch: `wip/ez-tools`.

**Tests on `main`:** 1,602 Python passed, 4 skipped; 234 console tests passed; type-check and lint clean.

**Real-data benchmark** (public benchmark case case: 2 disk images, 2 memory dumps, 1 pcap, 2 Autoruns CSVs):
- 16 minutes, about 2.6 million events.
- All evidence re-verified unchanged at the end; custody chain intact.

---

## 1. Milestones: how many are done

**9 of 18 milestones done (50%). 1 in progress. 8 to go.**

| # | Milestone | Status |
|---|---|---|
| 1 | M1 thin slice: first end-to-end run (disk → report) | ✅ Done |
| 2 | Plan D: case folder layout | ✅ Done |
| 3 | Plan E: log intelligence (any log format, archives, FTK logs, MD5) | ✅ Done |
| 4 | Plan C: analyst console UI | ✅ Done |
| 5 | Plan H1: hardening core (claim verifier, custody chain, prompt safety) | ✅ Done |
| 6 | Plan H2: pipeline hardening (re-verify, locks, deterministic loader, antivirus detection) | ✅ Done |
| 7 | Plan B: console server (`dfir console`) | ✅ Done |
| 8 | Agent team G1: team core (10 roles, debates, 3 votes, quality gates) | ✅ Done |
| 9 | Quick wins + Memory/PCAP: MFT/USN/registry/SRUM/Defender, Linux disks, Volatility 3, PCAP | ✅ Done |
| 10 | **EZ tools + tool platform**: Eric Zimmerman tools, YARA, capa, FLOSS, one-command installer, custom tools | 🔧 **In progress** (tasks 1–3 of ~7 done) |
| 11 | Benchmark 3: re-run public benchmark case with EZ tools | ⏳ After #10 |
| 12 | Plan F: run control (kill switch, auto-restart, up-front key/tool check, interim reports) | ⏳ Not started |
| 13 | Agent team G2: team inside run control, team report sections, console team panel | ⏳ Not started |
| 14 | Agent team G3: ~15 more analysis skills | ⏳ Not started |
| 15 | Agent team G4: tool-using agents, threat-intel lookups, malware analyst, real-model evaluation | ⏳ Not started (needs API key) |
| 16 | New PCAP rules: brute force, executable over HTTP, long C2 sessions | ⏳ Not started |
| 17 | Alert-driven collection (Velociraptor) | ⏳ Not started (needs your A/B/C decision) |
| 18 | Final audit of the whole system | ⏳ Last |

---

## 2. The 5 investigation phases: what works, what is missing

### Phase 1 — Preservation (intake, hashing, custody): **~95% complete**

**Works**
- **Identification:** every input is identified (disk, memory, pcap, logs, archives, FTK logs).
- **Hashing:** MD5 and SHA-256 of every evidence item and every file the agent writes.
- **Re-verification:** all evidence is re-checked at the end of the run.
- **Custody:** a hash-chained custody log with an end-of-run anchor; `dfir verify-custody` checks it.
- **Case handling:**
  - one run per case (case lock);
  - crash-safe state;
  - moved evidence keeps its ID only if its content is the same;
  - missing evidence is flagged.

**Missing / pending**
- Live or remote collection (alert-driven collection with Velociraptor), in milestone 17.
- Up-front check of API keys and tools before a run starts (Plan F).

### Phase 2 — Examination (parsing): **~80% complete**

**Works**
- **Windows disk:** event logs, Hayabusa/Sigma detections, prefetch, amcache, shimcache, services, run keys, tasks, users, LNK, browser history, MFT, USN journal, shellbags, userassist, BAM, MRU, Defender logs, SRUM.
- **Linux disk:** auth/syslog/journal/audit logs, logins, shell history, users, cron/services, SSH keys, package logs.
- **Memory (Volatility 3):** processes, hidden processes, command lines, network, DLLs, services, registry, injected code (malfind).
- **PCAP:** flows, DNS, HTTP, TLS server names; detections for rare domains, beaconing, cleartext logins.
- **Pipeline:** parallel steps; timeouts keep partial results; antivirus quarantine is detected and re-run; results are reproducible.

**Missing / pending**
- Eric Zimmerman tools as the main Windows parsers (**milestone 10, in progress**).
- YARA scanning of extracted files, plus capa/FLOSS for malware triage (**milestone 10**).
- Three new PCAP detection rules (milestone 16).
- Linux parsing not yet tried on a real Linux image (no test image available).
- Memory analysis for Linux/macOS dumps (Windows only today).

### Phase 3 — Analysis (agents): **~40% complete**

**Works**
- **Single lead agent:** queries the case database, searches, builds timelines, records cited findings, and asks you questions.
- **Agent team core** (switch on with `agent_mode: team`):
  - 10 roles;
  - planning meeting and task board;
  - blind reviewer debates;
  - 3 independent votes;
  - quality auditor;
  - safe research filter.
- **Model handling:** prompt caching, cost limits, a fallback model, and protection against hostile text in evidence.

**Missing / pending**
- **No API key yet**, so the agents have not run on a real case. This is the biggest gap.
- **Team in day-to-day use:** running it under run control, its report sections and a console team panel (G2).
- **More skills:** memory, network, Linux and more (G3).
- **Agents using tools and threat intel:** EZ/YARA/capa/FLOSS from agents (milestone 10 + G4), and VirusTotal/MISP lookups (G4).

### Phase 4 — Verification: **~90% complete**

**Works**
- Every finding must cite events.
- A claim checker rejects any IP, hash, path, user, domain or time that is not in the cited events.
- Rejected findings are listed with the reason.

**Missing / pending**
- Verification of team votes and debates inside the report (G2).

### Phase 5 — Reporting: **~75% complete**

**Works**
- `report.md`: summary (verified findings only), findings with citations, unverified narrative, rejected findings, evidence register, limitations, integrity section.
- CSV exports, timeline, `CASE_README`.

**Missing / pending**
- Team report sections: method, contested findings, research, QA (G2).
- Interim reports during long runs (Plan F).
- A report that is not Markdown (PDF/DOCX) — not in the plan yet; can be added if you want it.

### Console (web UI): **~75% complete**

**Works**
- Live view of every phase, activity log, timeline, findings, custody, questions, phase logs and downloads.
- Start, resume and stop runs through the server.

**Missing / pending**
- New case / Stop / Resume buttons, EZ tool cards, artifact coverage view, "open in Timeline Explorer" (**milestone 10, in progress**).
- Timeline and finding detail during a live run (Plan F).
- Stop for runs started from the command line (Plan F).
- Agent team panel (G2).

### Installation / packaging: **~60% complete**

**Works**
- `install.ps1` installs Python, Dissect, Hayabusa (pinned) and the Python packages.
- `dfir doctor` checks everything.

**Missing / pending**
- One-command install of all EZ tools, YARA + rules, capa and FLOSS, with signature checks, an offline bundle and custom-tool support (**milestone 10, about half done**).

---

## 3. What only YOU can do (blocking items)

| # | Action | Why it matters |
|---|---|---|
| 1 | **Add Defender exclusions** (elevated PowerShell): `Add-MpPreference -ExclusionPath '<cases-root>', '<repo>\tools'`, then allow the current detections | Defender deletes evidence-derived files: Hayabusa detections and the parsed PowerShell log. These are the attacker's scripts from the evidence, not an infection. Without this, every case with malicious PowerShell loses results. |
| 2 | **Give model access**: `ANTHROPIC_API_KEY` or `ant auth login` | Agents and the team cannot analyse anything without it. |
| 3 | **GitGuardian**: mark the 2 incidents as "test credential / false positive" | They were fake test values, already removed from the current code. |
| 4 | **Choose the A/B/C rule for alert-driven collection** | Needed before milestone 17. |
| 5 | (later) VirusTotal / MISP / OTX keys | Threat-intel lookups (G4). |
| 6 | (optional) delete old test cases and `tools\Unconfirmed 234853.crdownload` | Disk space. |

---

## 4. Known issues found so far (all tracked for the final audit)
- **Linux** support is untested on a real Linux image.
- **Memory:**
  - each plugin re-scans for the kernel (slower);
  - one rare parent-process ambiguity is left blank on purpose.
- **PCAP:** some URL secret formats are not masked yet; pcapng files with several interfaces are only partly supported.
- **Console:** worker slot not shown; about 6 open case tabs can stall the browser.
- **Agent team:**
  - the research filter blocks too much by design;
  - one rare crash window can leave a finding as a draft.
- **Docs:** the README needs a refresh once EZ tools merges.

## 5. Next steps (in order)
1. Finish EZ tools → merge into `main` → run all tests → push.
2. Benchmark 3 on public benchmark case with EZ tools (after your Defender exclusions).
3. Plan F (run control), then G2, G3 and G4 (agents; G4 needs the API key).
4. New PCAP rules, then alert-driven collection, then the final audit.
