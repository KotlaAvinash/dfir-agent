# Quick Wins (extra Dissect plugins, single-read raw hashing, Linux disk playbook) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** More Windows artifacts from the existing per-group Dissect steps, no second full read of a raw image, and a working `linux_disk` playbook that Linux disks are routed to.

**Architecture:** Windows: new groups in `DEFAULT_DISSECT_PLUGIN_GROUPS` (the playbook's `expand: dissect_plugin_groups` turns each into a parallel `dissect_<group>` step; nothing else is needed). `record_to_row` gains better source/ref/message/user/ip mapping that also serves Linux records. Hashing: the `hash` step of a `raw_disk` item computes SHA-1 in the same pass and `media_hash` reuses those digests (content == container for raw). Linux: a `dissect_linux` parser (subclass of `DissectWindows` with another OS gate and group setting), a `linux_plugin_groups` setting, an `extract_triage_linux` parser (subclass of `ExtractTriage`), `playbooks/linux_disk.yaml`, and `apply_os_routing` sending OS `linux`/`unix`/`proxmox`/`vyos` there.

**Tech Stack:** Python 3.12, dissect.target 3.25.1 (installed), pytest, PyYAML.

**Spec:** the controller's task brief (quick-wins milestone) — copied into the Global Constraints and tasks below.

## Global Constraints

- Worktree: `<worktree>` (branch `claude/quick-wins-plugins-linux-0a54ec`). Never touch the main checkout.
- Test command (from the worktree, PowerShell): `$env:PYTHONPATH="<worktree>\src"; & "<repo>\.venv\Scripts\python.exe" -m pytest -q -p no:cacheprovider`
- Do NOT modify: `src/dfir/console/`, `console/`, `src/dfir/agents/`, `src/dfir/llm/`, `src/dfir/prompts/`.
- Never commit evidence, case folders, `docs/plans/`, `docs/design/*.md`, `tools/`. Never use real evidence values in tests (synthetic only; fake Dissect targets).
- Edit files with the Edit/Write tools only (no sed/heredoc edits: they corrupt bytes on this machine).
- Every recorded file keeps MD5 + SHA-256. No hash that is recorded today may disappear.
- No new dependency (if one is unavoidable: bounded `>=x,<y` in `pyproject.toml` and registered in `src/dfir/deps.py`).
- A failure anywhere becomes a limitation / step note, never an abort.
- `config/settings.yaml` documents defaults only as comments; `tests/test_settings.py::test_documented_values_in_the_yaml_equal_the_defaults` and `::test_shipped_yaml_equals_dataclass_defaults` must keep passing (every new setting documented commented-out with its exact default).
- Edits to `manifest.py` / `cli.py` routing stay minimal and local to the disk/OS path (another session adds memory/PCAP routing).
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. A default plugin name that does not exist in the installed dissect.target → every run notes "skipped" for it forever. Pinned by `test_default_plugin_names_exist_in_installed_dissect` (Task 1 and Task 3).
2. An MFT of millions of records: the `mft` group must be its own step (own timeout; partial rows kept) and must not emit 8 rows per file. Pinned by `test_mft_runs_with_macb_aggregation` (Task 1).
3. A raw image whose `hash` step ran in an older run (artifacts without `sha1`) or whose file list differs → `media_hash` must still read and hash the content, never report hashes it did not compute. Pinned by `test_media_hash_raw_reads_when_hash_artifacts_incomplete` (Task 2).
4. A Linux image whose syslog lines carry no year / local time: rows must still get UTC timestamps from Dissect's tz-aware datetimes; a record with no datetime keeps `ts_utc=None` (never crashes). Pinned by `test_linux_log_record_row` (Task 3).
5. An item first routed `unsupported` (old note "OS linux: no playbook yet (Linux playbook planned)") and re-intaken after this change → routed to `linux_disk`, status `pending`, no stale note. Pinned by `test_os_routing_linux_reroutes_old_unsupported_item` (Task 5).

---

### Task 1: Extra Windows plugin groups and record mapping

**Files:**
- Modify: `src/dfir/settings.py` (`DEFAULT_DISSECT_PLUGIN_GROUPS`, `DEFAULT_ARTIFACT_CATEGORIES`)
- Modify: `config/settings.yaml` (commented defaults for the two settings)
- Modify: `src/dfir/parsers/dissect_windows.py` (`record_to_row`, `_call_plugin`)
- Test: `tests/parsers/test_dissect_windows.py`, `tests/pipeline/test_runner.py` (step-list assertion uses `_GROUP_STEPS`; update if it hard-codes the default groups)

**Interfaces:**
- Produces: `record_to_row(rec: dict, plugin: str, evidence_id: str, host: str) -> dict` (same signature, improved mapping, used by Task 3); `_call_plugin(target, name: str)` now passes `PLUGIN_KWARGS.get(name, {})`; module constant `PLUGIN_KWARGS: dict[str, dict] = {"mft.records": {"macb": True}}` (Dissect's MACB aggregation: one row per distinct (path, timestamp) with a `macb` flag string over $SI/$FN, instead of up to 8 rows per file name).

New default groups appended AFTER the existing six (existing groups unchanged, so existing cases only run the new steps). Names verified in dissect.target 3.25.1:

```python
"mft": ["mft.records"],
"usnjrnl": ["usnjrnl"],
"registry_activity": ["shellbags", "userassist", "bam", "recentfilecache",
                      "mru.opensave", "mru.lastvisited", "mru.recentdocs", "mru.run",
                      "mru.acmru", "mru.mstsc", "mru.networkdrive", "mru.msoffice"],
"defender": ["defender.evtx", "defender.quarantine", "defender.exclusions",
             "defender.mplog", "defender.mpcmdrun"],
"sru": ["sru.application", "sru.network_data", "sru.network_connectivity"],
```

New `DEFAULT_ARTIFACT_CATEGORIES` keys (existing keys unchanged; `mft`, `usnjrnl`, `bam` already exist): `shellbags: filesystem`, `userassist: execution`, `recentfilecache: execution`, `mru: registry`, `defender: edr`, `sru: execution`, `sru.network_data: network`, `sru.network_connectivity: network`.

`record_to_row` mapping changes (all additive; existing fixture tests must still pass unchanged):
- source file: first non-empty of `_source`, `source_log`, `regf_hive_path`, then `source` only if it contains `/` or `\` (usnjrnl's `source` is a flag string), then `path`.
- ref (after `#` in raw_ref): first of `record_id`, `offset`, `usn`, `segment`, `order`, `index` that is not None / `""` (a 0 is a valid ref; keep `""` when none).
- user: `_USER_KEYS` extended to `("username", "user", "user_id", "ut_user", "requested_by_user")`.
- src_ip: first of `remote_ip`, `ut_addr`, `ut_host` whose `str()` parses with `ipaddress.ip_address`; else None.
- message: when the record has a non-empty str `message` field, `f"{plugin}: {prefix}{message}"` where prefix is `f"{svc}[{pid}]: "` (or `f"{svc}: "` without a pid) from the first of `service`, `syslog_identifier` and of `pid`, `syslog_pid` when present (else no prefix); otherwise the existing `k=v` form.
- timestamp: unchanged (`ts`, else first non-None datetime field in record order — correct for shellbags `ts_mtime…`, mru `regf_mtime`, mpcmdrun `ts_start`).

- [ ] **Step 1: Write failing tests** in `tests/parsers/test_dissect_windows.py`:
  - `test_default_plugin_names_exist_in_installed_dissect`: every plugin in `Settings(workers=1, tools={}).dissect_plugin_groups` resolves as an exported function of the installed dissect.target plugin registry (no target needed: build the set of `namespace.export` / `export` names from `dissect.target.plugin` — e.g. iterate `plugin.plugins()` descriptors, `namespace` + `exports` — and also accept OS-plugin exports such as `users`), and the five new group names are present.
  - `test_mft_runs_with_macb_aggregation`: fake target where `get_function("mft.records")` returns a func recording its kwargs; run `DissectWindows` with group `["mft.records"]`; assert called with `macb=True`, rows written, status done.
  - `test_new_windows_records_map`: synthetic dicts → `record_to_row`:
    shellbag `{"ts_mtime": None, "ts_atime": dt1, "regf_mtime": dt2, "path": "C:\\x", "username": "bob", "regf_hive_path": "sysvol/users/bob/ntuser.dat"}` → ts from `ts_atime`, user `bob`, source_file the hive path;
    usnjrnl `{"ts": dt, "usn": 0, "path": "c:/a.txt", "reason": "FILE_CREATE", "source": "DATA_MANAGEMENT"}` → raw_ref ends `#0`, source_file `c:/a.txt`;
    mplog `{"ts": dt, "source_log": "sysvol/programdata/x/MPLog-1.log", "threat": "x"}` → source_file the log.
  - `test_message_field_record_message`: `{"ts": dt, "service": "sshd", "pid": 42, "message": "Accepted password for bob from 192.0.2.7", "source": "/var/log/auth.log"}` with plugin `authlog` → message `"authlog: sshd[42]: Accepted password for bob from 192.0.2.7"`, pid 42, source_file `/var/log/auth.log`.
  - `test_src_ip_from_utmp`: `{"ts": dt, "ut_user": "bob", "ut_addr": "192.0.2.9", "ut_host": "x"}` → user `bob`, src_ip `192.0.2.9`; with `ut_addr: "not-an-ip"` and `ut_host: "198.51.100.1"` → `198.51.100.1`.
- [ ] **Step 2: Run** `pytest tests/parsers/test_dissect_windows.py tests/test_settings.py -q` → new tests FAIL.
- [ ] **Step 3: Implement** the settings defaults, yaml comments, `PLUGIN_KWARGS` + `_call_plugin(target, name)` (`func(**PLUGIN_KWARGS.get(name, {}))`; property path unchanged), and the `record_to_row` changes above.
- [ ] **Step 4: Run** the full suite → PASS (fix `tests/pipeline/test_runner.py` group-step expectations if they enumerate the defaults).
- [ ] **Step 5: Commit** `feat: Windows plugin groups mft, usnjrnl, registry_activity, defender, sru; richer dissect record mapping (quick wins task 1)`.

### Task 2: One read for a raw image's container and content hashes

The duplication: for `raw_disk` the `hash` step (container SHA-256+MD5 over `[path, *segments]`) and `media_hash` (content MD5+SHA-1+SHA-256 over the same files in the same order) read identical bytes twice. Intake already skips playbook items (`hash_unplaybooked` in cli.py); EWF container vs content are different bytes (both kept); the end-of-run re-verification is a deliberate second read after parsing (kept).

**Files:**
- Modify: `src/dfir/intake/hashing.py` (add `hash_files_all`)
- Modify: `src/dfir/parsers/hash_step.py`, `src/dfir/parsers/media_hash.py`
- Test: `tests/parsers/test_media_hash.py`, new `tests/parsers/test_hash_step.py`

**Interfaces:**
- Produces: `hash_files_all(paths: list[Path], chunk: int = 8 << 20) -> dict` with keys `sha256, md5, sha1, bytes` (one pass). `hash_files` unchanged (used by intake, reverify, manifest).
- `HashStep` artifacts for a non-member item whose `kind == "raw_disk"`: existing `sha256`, `md5` plus `sha1`, `bytes`, `files` (list of `str` paths in hashed order); command `["dfir-hash", "sha256+md5+sha1", ...]` for raw. Other kinds unchanged (no SHA-1 cost).
- `MediaHash.run` for `raw_disk`: if `ctx.dep_artifacts.get("hash")` has non-empty `sha256`, `md5`, `sha1`, int `bytes`, and `files == [str(p) for p in <media's sorted paths>]` → return `done` with `media_md5/media_sha1/media_sha256/media_bytes` from them, `duration_s: 0.0`, note `"raw image: content = container; digests of the hash step reused (no second read)"`, same command. Otherwise read as today.

- [ ] **Step 1: Write failing tests:** `test_hash_step_raw_adds_sha1_one_pass` (raw item → artifacts sha1 == hashlib.sha1(data), bytes, files; sha256/md5 as before); `test_hash_step_ewf_no_sha1` (kind `ewf` → no `sha1` key); `test_media_hash_raw_reuses_hash_step` (monkeypatch `media_hash._raw_stream` to raise; ctx.dep_artifacts `{"hash": {...full...}}` → done, digests equal `_digests(data)`, the reuse note present); `test_media_hash_raw_reads_when_hash_artifacts_incomplete` (artifacts without `sha1`, or `files` mismatched → reads and returns correct digests); `test_media_hash_ewf_never_reuses` (ewf item with full hash artifacts → still reads via `open_ewf`, monkeypatched).
- [ ] **Step 2: Run** them → FAIL.
- [ ] **Step 3: Implement** as in Interfaces. The runner needs no change (`media_hash` already `needs: [hash]`, gets `dep_artifacts`, and the hash step's artifacts are persisted for resumed runs) — verify by reading `runner.py` around `StepContext(` and `persist`.
- [ ] **Step 4: Run** full suite → PASS.
- [ ] **Step 5: Commit** `feat: raw image hashed once - hash step adds SHA-1, media_hash reuses it (quick wins task 2)`.

### Task 3: `dissect_linux` parser, Linux plugin groups

**Files:**
- Create: `src/dfir/parsers/dissect_linux.py`
- Modify: `src/dfir/parsers/dissect_windows.py` (generalise `_open_windows` → `_open_target`), `src/dfir/parsers/__init__.py` (import the new module), `src/dfir/intake/manifest.py` (add `LINUX_OSES` constant only), `src/dfir/settings.py`, `config/settings.yaml`
- Test: `tests/parsers/test_dissect_linux.py`

**Interfaces:**
- Consumes: `record_to_row`, `_run_plugin`, `_UnsplitCommands`, `_close_all`, `_version` (Task 1 module).
- Produces:
  - `dfir.intake.manifest.LINUX_OSES: frozenset[str] = frozenset({"linux", "unix", "proxmox", "vyos"})` (Dissect `OperatingSystem` values whose layout the unix/linux plugins read; android, bsd, esxi, fortios, citrix-netscaler, macos/osx, ios stay unsupported).
  - `_open_target(item, holder, command, accept: frozenset[str], what: str)` → `(target, host, None)` or `(None, None, failed StepOutput)`; failure note `f"OS detected: {os}; this step supports {what} only"`. `_open_windows(item, holder, command)` stays as a thin wrapper (`accept={"windows"}`, `what="windows"`) so `extract_triage`/existing tests keep working (check existing tests asserting the old note text and keep them passing or update them).
  - `DissectWindows` gains class attributes `groups_setting = "dissect_plugin_groups"`, `os_accept = frozenset({"windows"})`, `os_what = "windows"`; `_plugins(ctx, setting="dissect_plugin_groups")` uses the setting name for the no-params fallback; behaviour for Windows unchanged.
  - `@register class DissectLinux(DissectWindows)`: `name = "dissect_linux"`, `groups_setting = "linux_plugin_groups"`, `os_accept = LINUX_OSES`, `os_what = "linux/unix"`.
  - `Settings.linux_plugin_groups: dict[str, list[str]]` validated in `__post_init__` by `check_plugin_groups(..., "linux_plugin_groups")`, default `DEFAULT_LINUX_PLUGIN_GROUPS`:

```python
DEFAULT_LINUX_PLUGIN_GROUPS = {
    "auth": ["authlog"],
    "syslog": ["messages"],
    "journal": ["journal"],
    "audit": ["audit"],
    "logins": ["wtmp", "btmp", "lastlog"],
    "shell_history": ["commandhistory"],
    "accounts": ["users"],
    "persistence": ["cronjobs", "services"],
    "ssh": ["ssh.authorized_keys", "ssh.known_hosts"],
    "packages": ["packagemanager.logs", "dpkg.log", "dpkg.status"],
}
```
  - New `DEFAULT_ARTIFACT_CATEGORIES` keys: `authlog: auth`, `messages: syslog`, `journal: syslog`, `audit: auth`, `wtmp: auth`, `btmp: auth`, `lastlog: auth`, `commandhistory: execution`, `cronjobs: persistence`, `ssh: persistence`, `dpkg: other`, `packagemanager: other`.

- [ ] **Step 1: Write failing tests** (`tests/parsers/test_dissect_linux.py`, reuse the `_FakeTarget` pattern of `test_dissect_windows.py`):
  - `test_default_linux_plugin_names_exist_in_installed_dissect` (same resolver as Task 1 — move it to a small shared helper in the test module or `tests/parsers/conftest.py`).
  - `test_dissect_linux_runs_on_linux_target`: fake target os `linux`, plugins `authlog` (one record with tz-aware `ts`, `service`, `pid`, `message`, `source`) and `users` (`name`, `uid`, `home`, no datetime) → status done, 2 rows, artifact names, host from target.
  - `test_dissect_linux_refuses_windows_target`: os `windows` → failed, note contains `"supports linux/unix only"`.
  - `test_dissect_linux_unix_flavours`: os `proxmox` / `unix` accepted.
  - `test_linux_log_record_row`: `record_to_row` on `{"ts": datetime(2024,3,1,12,0,tzinfo=timezone(timedelta(hours=2))), "service": "CRON", "pid": 7, "message": "(root) CMD (x)", "source": "/var/log/syslog"}` with plugin `messages` → `ts_utc` `2024-03-01T10:00:00+00:00`, message `"messages: CRON[7]: (root) CMD (x)"`; a record with no datetime → `ts_utc is None`.
  - `test_linux_plugin_groups_setting_validated`: `Settings(workers=1, tools={}, linux_plugin_groups={"bad name": ["x"]})` raises ValueError naming `linux_plugin_groups`.
  - `test_dissect_windows_still_refuses_linux` (existing behaviour kept).
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement** per Interfaces; document `linux_plugin_groups` (commented defaults) in `config/settings.yaml` next to `dissect_plugin_groups`.
- [ ] **Step 4: Run** full suite → PASS.
- [ ] **Step 5: Commit** `feat: dissect_linux parser and linux_plugin_groups (quick wins task 3)`.

### Task 4: Linux triage extraction

**Files:**
- Modify: `src/dfir/parsers/extract_triage.py`, `src/dfir/settings.py`, `config/settings.yaml`
- Test: `tests/parsers/test_extract_triage.py`

**Interfaces:**
- Consumes: `_open_target`, `LINUX_OSES` (Task 3).
- Produces:
  - `ExtractTriage` refactored with overridable class attributes/hooks: `targets_setting = "triage_targets"`, `_open(item, holder, command)`, `_roots(target) -> list[tuple[str, path]]` (Windows: today's module `_roots`), `_in_image(drive: str, rel: list[str]) -> str` (Windows: `f"{drive}:/" + "/".join(rel)`), `start_notes` (Windows: `[_NOTE_USN]`). Index rows keep `"step": "extract_triage"` (the step id in both playbooks). Windows behaviour unchanged.
  - `@register class ExtractTriageLinux(ExtractTriage)`: `name = "extract_triage_linux"`, `targets_setting = "linux_triage_targets"`, opens with `LINUX_OSES`, single root `("rootfs", target.fs.path("/"))`, `_in_image` → `"/" + "/".join(rel)`, `start_notes = []`. Files land in `02_extracted/<label>/rootfs/<original path>`. Same caps (`extract_max_bytes`), same index/MD5+SHA-256 handling, same unsafe-path rules.
  - `Settings.linux_triage_targets: list[str]`, default `DEFAULT_LINUX_TRIAGE_TARGETS`:

```python
DEFAULT_LINUX_TRIAGE_TARGETS = [
    "var/log/{auth.log,secure,syslog,messages,kern.log,wtmp,btmp,lastlog}*",
    "var/log/audit/audit.log*",
    "var/log/journal/**",
    "etc/{passwd,group,shadow,sudoers,crontab,hosts,hostname,fstab,os-release}",
    "etc/sudoers.d/*",
    "etc/cron.{d,daily,hourly,weekly,monthly}/*",
    "var/spool/cron/**",
    "etc/systemd/system/**",
    "etc/ssh/sshd_config",
    "{root,home/*}/.{bash_history,zsh_history}",
    "{root,home/*}/.ssh/{authorized_keys,known_hosts}",
]
```
  (`expand_braces` handles the sets; `*` / `**` per the existing `_walk`.)

- [ ] **Step 1: Write failing tests:** `test_linux_triage_extracts_logs_and_configs` (fake tree rooted at `/` with `var/log/auth.log`, `var/log/auth.log.1`, `etc/passwd`, `home/bob/.bash_history`, `home/bob/.ssh/authorized_keys`, `etc/unrelated.conf`; fake target os `linux` → done, the 5 files under `extract_dir/rootfs/...`, `unrelated.conf` absent, index part rows have `path_in_image` like `/var/log/auth.log`, sha256 and md5 equal hashlib of the bytes, no USN note); `test_linux_triage_refuses_windows_target`; existing Windows triage tests keep passing.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** full suite → PASS.
- [ ] **Step 5: Commit** `feat: Linux triage extraction (extract_triage_linux, linux_triage_targets) (quick wins task 4)`.

### Task 5: `linux_disk` playbook and OS routing

**Files:**
- Create: `src/dfir/playbooks/linux_disk.yaml`
- Modify: `src/dfir/intake/manifest.py` (`apply_os_routing`), `src/dfir/cli.py` (the one `os_routing` activity message only)
- Test: `tests/intake/test_identity_routing.py` (update the tests asserting the old linux note), `tests/pipeline/test_runner.py`

**Interfaces:**
- Consumes: parsers `hash`, `extract_triage_linux`, `dissect_linux`, `media_hash`, `listing_check`; setting `linux_plugin_groups`; `LINUX_OSES`.
- Playbook (no Hayabusa / EVTX steps; write it block-style with comments like `windows_disk.yaml`):

```yaml
name: linux_disk
steps:
  - {id: hash, parser: hash, needs: [], timeout_s: null}
  - {id: extract_triage, parser: extract_triage_linux, needs: []}
  - {id: dissect_linux, parser: dissect_linux, needs: [], expand: linux_plugin_groups, expand_id: "dissect_{group}"}
  - {id: media_hash, parser: media_hash, needs: [hash], after: [dissect_linux, extract_triage], when: acquisition_log, timeout_s: null}
  - {id: listing_check, parser: listing_check, needs: [], after: [extract_triage], when: acquisition_listing}
```
- `apply_os_routing(item) -> bool`: same guards as today; OS (lower-cased, stripped) in `LINUX_OSES` → `item.playbook = "linux_disk"` (status unchanged, stays `pending`), drop any old `"OS <os>: no playbook yet…"` note, return True if anything changed (False when already routed); other recognised non-windows OS → unsupported with note `f"OS {os_}: no playbook yet"` (the "(Linux playbook planned)" suffix removed; an older note with the suffix is replaced, not duplicated). windows/default/empty unchanged.
- `cli.py` os_routing event message: `f"{it.path.name}: OS {it.os}: " + (f"routed to {it.playbook}" if it.playbook else "no playbook yet")`; nothing else in cli.py changes.

- [ ] **Step 1: Write failing tests:** `test_os_routing_linux_goes_to_linux_disk` (os `linux`, `Linux`, `unix`, `proxmox`, `vyos` → playbook `linux_disk`, status `pending`, returns True first time, False second time); `test_os_routing_other_unix_unsupported` (os `macos`, `android`, `esxi` → unsupported, note `"OS macos: no playbook yet"`, idempotent); `test_os_routing_linux_reroutes_old_unsupported_item` (item status `pending`, playbook `windows_disk`, notes contain the old "(Linux playbook planned)" note → routed, note gone); update `test_os_routing_non_windows_is_unsupported` and `test_os_routing_reaches_the_report_as_a_limitation` to use os `macos`; `test_linux_disk_playbook_expands` in test_runner (`load_playbook("linux_disk")` step ids `["hash", "extract_triage", *("dissect_" + g for g in DEFAULT_LINUX_PLUGIN_GROUPS), "media_hash", "listing_check"]`, media_hash after == group ids + `extract_triage`, no `hayabusa`, parsers resolve with `get_parser`).
  - `test_linux_disk_pipeline_end_to_end` (in `tests/pipeline/test_runner.py` or a new file): an item kind `raw_disk`, playbook `linux_disk`, a fake linux target (one `authlog` record, one triage file), `linux_plugin_groups={"auth": ["authlog"]}` → `run_pipeline`: `hash` done, `dissect_auth` done with 1 event row in the store (artifact `authlog`, category `auth`), `extract_triage` done. Follow how existing runner/e2e tests inject fakes into spawned workers (read them first); if fakes cannot reach worker processes, assert the wiring with test parsers registered the way existing runner tests do and state that in the report.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** full suite → PASS.
- [ ] **Step 5: Commit** `feat: linux_disk playbook and Linux OS routing (quick wins task 5)`.

## Gaps (declared, not tasks)

- No real Linux image on this machine: Linux plugins verified only by name against the installed dissect.target and with fake targets. A smoke run on a small real Linux image is still needed.
- EWF images are still read twice (container hash + content hash are different bytes); the end-of-run re-verification is a deliberate extra read.
- `shadow` (`passwords`) is not parsed into rows (password hashes); `/etc/shadow` is extracted as a file only.
