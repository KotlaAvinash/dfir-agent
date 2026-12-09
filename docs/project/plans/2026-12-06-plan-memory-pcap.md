# Memory + PCAP Milestone Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Memory images (kind `memory`) and packet captures (kind `pcap`) go from intake through parse steps to rows in the case DuckDB and the `03_parsed` / `04_detections` exports, instead of being `unsupported`.

**Architecture:** Two new playbooks. `memory.yaml`: `hash`, then `memory_info` (Volatility 3 `windows.info` + hostname; it also warms the symbol cache), then one parallel `volatility_<group>` step per `settings.memory_plugin_groups` entry (same `expand` mechanism as `dissect_plugin_groups`). Volatility 3 runs **as a library inside the step process** (its JSONL renderer buffers everything until the end; the library's `TreeGrid.populate` visitor streams rows, so a timed-out step keeps them). `pcap.yaml`: `hash` + `pcap_parse`, a single streaming dpkt pass that writes flow / DNS / HTTP / TLS-SNI event rows and cheap detections. Routing is two `elif`s in `build_manifest`.

**Tech Stack:** Python 3.12, volatility3 2.28.x (pure Python, pulls `pefile`), dpkt 1.9.8, DuckDB loader, pytest.

**Spec:** the controller's brief for this session (memory + PCAP milestone), restated in Goal / Global Constraints. Base branch `plan-h2-hardening` (commit 446de5e).

## Global Constraints

- Worktree: `<worktree>`, branch `claude/memory-pcap-2a9861`. Never touch the main checkout's branch or files.
- Run tests from the worktree: `$env:PYTHONPATH="<worktree>\src"; & "<repo>\.venv\Scripts\python.exe" -m pytest -q`
- Do NOT modify: `src/dfir/console/`, `console/`, `src/dfir/agents/`, `src/dfir/llm/`, `src/dfir/prompts/`, `src/dfir/playbooks/windows_disk.yaml`, `src/dfir/parsers/dissect_windows.py` (importing helpers from it is fine).
- `src/dfir/intake/manifest.py`: minimal edits only (a Linux-disk routing change lands there in parallel).
- Never commit evidence, case folders, `docs/plans/`, `docs/design/*.md`, `tools/`. Never use real evidence values in tests (synthetic IPs from 10.0.0.0/8 / 192.0.2.0/24 / fd00::/8, names under `.example` or `.test`). Never download memory images. `*.pcap`, `*.mem` etc. are gitignored: tests build their inputs at runtime in `tmp_path`.
- Every file a step writes is declared with `dfir.activity.declare_file` (the runner fills sha256 + md5).
- New dependencies bounded in `pyproject.toml` AND in `src/dfir/deps.py` `PINS` + registry (tests enforce): `volatility3>=2.28.2,<2.29`, `dpkt>=1.9.8,<1.10`. Add exact versions to `requirements.lock` (`volatility3==2.28.2`, `pefile==2024.8.26`, `dpkt==1.9.8`). Both are already installed in the shared venv.
- A failure anywhere is a limitation (step `failed`/`partial` with a note), never an exception out of a parser, never an abort of the run.
- Parser modules are imported by every step process (`dfir/parsers/__init__.py`): import `volatility3` and `dpkt` lazily inside functions, never at module top level.
- Edit with Edit/Write tools only (no shell heredocs/sed). Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. No push, no merge, no PR.
- Row shape: the loader's columns (`src/dfir/store/loader.py` `_EVENT_FIELDS`): `kind`, `ts_utc` (ISO-8601 UTC with offset), `ts_source_tz`, `host`, `artifact`, `event_type`, `user`, `process`, `pid` (int), `parent_process`, `src_ip`, `dst_ip`, `object_path`, `action`, `message`, `extra` (dict), `raw_ref`, `source_file`. Detection rows: `{"kind": "detection", "rule_id", "rule_name", "severity", "mitre": [..], "event": {event fields}}` (see `hayabusa.csv_to_rows`); the loader creates the event from `event`, so a detection's event is never also written as its own event row.

## Review Focus

1. **Offline / no symbols:** a memory image whose kernel symbols cannot be obtained → `memory_info` fails with a note naming what is missing and how to fix it (symbol pack dir, internet once); the plugin steps are skipped by the runner; other evidence in the run still completes. (Task 5 `test_memory_info_symbols_missing_is_limitation`, Task 6 `test_memory_without_symbols_is_limitation_not_abort`.)
2. **Not a Windows memory image / junk `.mem`:** classified as "no Windows kernel found", not a traceback. (Task 4 `test_run_plugin_on_junk_file_classifies_no_kernel`.)
3. **Truncated or corrupt pcap:** rows before the cut are kept, step `partial` with a note; bad packets are counted and skipped. (Task 3 `test_truncated_pcap_keeps_rows_partial`, Task 2 `test_malformed_packet_counted`.)
4. **Large pcap with many flows:** flow table bounded (idle eviction + max size), rows flushed as they go. (Task 2 `test_flow_table_evicts_when_full`, `test_flow_table_idle_eviction`.)
5. **Link types and IPv6:** pcapng, Linux SLL, raw IP and IPv6 decode; an unknown link type fails the step with a note. (Task 2 `test_iter_packets_link_types`, `test_unknown_linktype_raises_clear_error`.)

---

### Task 1: Dependencies, settings, categories, doctor checks

**Files:**
- Modify: `pyproject.toml`, `requirements.lock`, `src/dfir/deps.py`, `src/dfir/settings.py`, `config/settings.yaml`
- Test: `tests/test_deps.py`, `tests/test_settings.py`, `tests/export/test_parsed.py`

**Interfaces:**
- Produces (used by Tasks 4–6):
  - `DEFAULT_MEMORY_PLUGIN_GROUPS = {"processes": ["windows.pslist.PsList", "windows.pstree.PsTree"], "psscan": ["windows.psscan.PsScan"], "cmdline": ["windows.cmdline.CmdLine"], "network": ["windows.netscan.NetScan"], "dlls": ["windows.dlllist.DllList"], "malfind": ["windows.malware.malfind.Malfind"], "services": ["windows.svcscan.SvcScan"], "registry": ["windows.registry.hivelist.HiveList", "windows.registry.userassist.UserAssist"]}`. `handles` is optional and heavy: documented in the yaml as an extra group `handles: [windows.handles.Handles]`, not a default. (Check each name against `framework.list_plugins()`; if `windows.svcscan.SvcScan` or any other is a `deprecation.PluginRenameClass`, use its replacement class's name instead.)
  - `Settings.memory_plugin_groups: dict[str, list[str]]` (validated in `__post_init__` with `check_plugin_groups(..., "memory_plugin_groups")`)
  - `Settings.volatility_symbols_dir: Path | None = None` (extra Volatility symbol directory; `load_settings` resolves a relative path against the repo root like `tools`)
  - `Settings.volatility_offline: bool = False` (never try to download symbols)
  - `Settings.volatility_backend: str = "dfir.parsers.vol_backend:run_plugin"` (`"module:function"`; tests point it at a fake)
  - Categories: `DEFAULT_ARTIFACT_CATEGORIES["memory"] = "memory"`, `["pcap"] = "network"`; `DEFAULT_CATEGORY_FAMILIES["memory"] = "memory"`, `["network"] = "network"` (was `"other"`).
  - deps registry entries: `volatility3` and `dpkt` package deps (`_package_dep`), `volatility_symbols` (required=False), `tshark` and `zeek` (required=False, detection only).

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_settings.py
def test_memory_plugin_groups_default_and_validation():
    s = Settings(workers=1, tools={})
    assert s.memory_plugin_groups["processes"] == ["windows.pslist.PsList", "windows.pstree.PsTree"]
    assert "handles" not in s.memory_plugin_groups
    with pytest.raises(ValueError, match="memory_plugin_groups"):
        Settings(workers=1, tools={}, memory_plugin_groups={"bad name": ["x"]})

def test_volatility_symbols_dir_relative_to_repo_root(tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "config/settings.yaml").write_text("workers: 1\nvolatility_symbols_dir: tools/vol/symbols\n", encoding="utf-8")
    s = load_settings(tmp_path / "config/settings.yaml")
    assert s.volatility_symbols_dir == tmp_path / "tools/vol/symbols"

def test_default_memory_plugins_exist_and_not_deprecated():
    import volatility3.framework as fw, volatility3.plugins as vp
    from volatility3.framework import deprecation
    fw.require_interface_version(2, 0, 0); fw.import_files(vp, True)
    avail = fw.list_plugins()
    for group in DEFAULT_MEMORY_PLUGIN_GROUPS.values():
        for name in group:
            assert name in avail and not issubclass(avail[name], deprecation.PluginRenameClass), name
    assert "windows.handles.Handles" in avail and "windows.info.Info" in avail and "windows.envars.Envars" in avail

# tests/test_deps.py
def test_memory_pcap_deps_registered_and_optional_tools():
    names = {d.name: d for d in deps.REGISTRY}
    assert {"volatility3", "dpkt", "volatility_symbols", "tshark", "zeek"} <= set(names)
    assert not names["volatility_symbols"].required and not names["tshark"].required and not names["zeek"].required
    assert deps.PINS["volatility3"] == "volatility3>=2.28.2,<2.29" and deps.PINS["dpkt"] == "dpkt>=1.9.8,<1.10"

def test_volatility_symbols_check(tmp_path, monkeypatch):
    monkeypatch.setattr(deps, "_volatility_default_symbol_dirs", lambda: [])
    s = Settings(workers=1, tools={}, volatility_symbols_dir=tmp_path, volatility_offline=True)
    r = deps._volatility_symbols_check(s)
    assert not r.ok and str(tmp_path) in r.detail          # offline, no pack: names the dir to fill
    (tmp_path / "windows.zip").write_bytes(b"PK\x05\x06" + bytes(18))
    assert deps._volatility_symbols_check(s).ok
    s2 = Settings(workers=1, tools={}, volatility_symbols_dir=tmp_path / "none")
    r2 = deps._volatility_symbols_check(s2)
    assert r2.ok and "internet" in r2.detail               # online, no pack: downloads on first use

def test_optional_tool_check_reports_absence(monkeypatch):
    monkeypatch.setattr(deps.shutil, "which", lambda n: None)
    r = deps._optional_tool_check("tshark")(Settings(workers=1, tools={}))
    assert not r.ok and "optional" in r.detail

# tests/export/test_parsed.py
def test_memory_and_pcap_categories():
    assert categorise("memory.pslist") == ("memory", "memory")
    assert categorise("pcap.flow") == ("network", "network")
```

- [ ] **Step 2: Run them; expect failures** (`AttributeError` / missing keys).

- [ ] **Step 3: Implement.**
  - `pyproject.toml` deps + `PINS` (keep them equal; `test_pyproject_runtime_deps_are_bounded` asserts it), `requirements.lock` lines in sorted position.
  - `deps.py`: `("volatility3", "volatility3")`, `("dpkt", "dpkt")` in `_register_builtins`'s package list. `_volatility_default_symbol_dirs() -> list[Path]` (lazy-imports `volatility3.framework.constants.SYMBOL_BASEPATHS`; `[]` if import fails). `_volatility_symbols_check(settings) -> ToolCheck("volatility_symbols", ...)`: looks in `settings.volatility_symbols_dir` + default dirs for `windows*.zip` or a `windows/` folder containing `*.json.xz`/`*.json`; found → ok, detail lists where; none and `volatility_offline` → not ok, detail `no Windows symbol pack in <dirs>; offline mode cannot download kernel symbols: put a Volatility 3 Windows symbol pack (windows.zip) in <volatility_symbols_dir, or the first dir>`; none and online → ok, detail `no local Windows symbol pack: kernel symbols are downloaded from the Microsoft symbol server on first use (needs internet)`. No installer. `_optional_tool_check(name) -> Callable[[Settings], ToolCheck]`: `settings.tools.get(name)` existing file or `shutil.which(name)` → ok with the path; else not ok `not found (optional: <purpose>)`. Register `volatility_symbols`, `tshark`, `zeek` with `required=False`.
  - `settings.py`: fields above; `load_settings` resolves `volatility_symbols_dir` (relative → `root / p`); `volatility_offline` must be a bool (else `ValueError` naming the key).
  - `config/settings.yaml`: commented documentation of `memory_plugin_groups` (default groups; the optional `handles` group described in a prose line that the drift test does not uncomment), `volatility_offline: false`, `volatility_backend: dfir.parsers.vol_backend:run_plugin`, and `volatility_symbols_dir` in prose only (no default to compare). `test_documented_values_in_the_yaml_equal_the_defaults` and `test_shipped_yaml_equals_dataclass_defaults` must still pass.

- [ ] **Step 4: Run the touched test files and the full suite; all pass.** `python -m dfir.doctor` prints the new lines and still exits 0 when only optional checks fail.

- [ ] **Step 5: Commit** `feat: volatility3 + dpkt dependencies, memory plugin groups, symbol/tshark/zeek doctor checks (memory-pcap task 1)`

---

### Task 2: PCAP decoding library

**Files:**
- Create: `src/dfir/parsers/pcap_decode.py`
- Test: `tests/parsers/test_pcap_decode.py`, `tests/parsers/pcap_builders.py` (helpers that build synthetic pcap / pcapng files with dpkt writers, plus `client_hello(sni)` bytes; reused by Tasks 3 and 6)

**Interfaces:**
- Produces:
  - `class LinkTypeError(ValueError)`, `class TruncatedCapture(Exception)` with `.frames_read: int`.
  - `linktype(path: Path) -> int` — raises `LinkTypeError` (message contains the number) for a link type `decode_ip` cannot handle, so the step fails before reading packets.
  - `iter_packets(path: Path) -> Iterator[tuple[int, float, bytes]]` — (frame number from 1, epoch seconds, link-layer bytes); pcap vs pcapng by magic; streams; a truncated tail raises `TruncatedCapture` after the complete frames.
  - `decode_ip(linktype: int, buf: bytes) -> object | None` — a dpkt `IP`/`IP6` or `None`: Ethernet (1, incl. 802.1Q), raw IP (101, 12, 228, 229), Linux SLL (113), null/loopback (0, 108); non-IP or undecodable frames → `None`; never raises.
  - `@dataclass Packet: frame: int, ts: float, src: str, dst: str, proto: str ("tcp"|"udp"|"icmp"|"icmp6"|"ip:<n>"), sport: int|None, dport: int|None, length: int (IP total length), tcp_flags: int|None, payload: bytes`; `to_packet(frame, ts, ip) -> Packet | None`.
  - `parse_dns(payload: bytes) -> dict | None` — `{"id", "qr": "query"|"response", "qname", "qtype" (e.g. "A"), "rcode", "answers": [{"name","type","data","ttl"}]}`; `None` if not DNS.
  - `parse_http_request(payload: bytes) -> dict | None` — first segment only: `{"method","uri","host","user_agent","authorization","body"}`; `None` unless it starts with a request line.
  - `parse_tls_sni(payload: bytes) -> dict | None` — ClientHello in the first record: `{"sni": str|None, "version": "TLS1.0".."TLS1.3"}`; hand-written walk (record 0x16, handshake 1, extension 0x0000; version from `supported_versions` when present); `None` otherwise; never raises.
  - `find_credentials(pkt: Packet, http: dict | None) -> dict | None` — `{"protocol": "http-basic"|"http-form"|"ftp"|"pop3"|"imap", "username": str|None, "password_length": int}` from HTTP `Authorization: Basic`, an HTTP body form field `password|passwd|pwd|pass=`, FTP (21) / POP3 (110) `USER` / `PASS` lines, IMAP (143) `<tag> LOGIN user pass`. The password itself is never returned.
  - `class FlowTable(idle_s: float = 300.0, max_flows: int = 200_000)`: `add(pkt: Packet) -> list[Flow]` (flows evicted by this call), `drain() -> list[Flow]`; bidirectional key, the first packet's sender is the initiator; idle eviction against packet time; over `max_flows` the least recently seen flow goes. `@dataclass Flow: proto, src, sport, dst, dport, first_ts, last_ts, first_frame, packets_fwd, packets_rev, bytes_fwd, bytes_rev, tcp_flags` (OR of all flags).

- [ ] **Step 1: Write the failing tests:**
  - `test_iter_packets_pcap_and_pcapng`: 3 packets each → frames `[1, 2, 3]`, timestamps as written.
  - `test_iter_packets_link_types`: one UDP packet each as Ethernet + 802.1Q, raw IP (101), Linux SLL (113), null (0), and IPv6/UDP over Ethernet → `to_packet(...)` src/dst `"10.0.0.1"` / `"fd00::1"`, ports right.
  - `test_unknown_linktype_raises_clear_error`: link type 147 → `LinkTypeError`, `"147" in str(e)`.
  - `test_truncated_capture`: file cut 10 bytes into the last of 3 packets → 2 frames, then `TruncatedCapture` with `frames_read == 2`.
  - `test_parse_dns_query_and_response`: query `A beacon.example` → `qr "query"`, `qtype "A"`; response with A `192.0.2.10` and a CNAME → both answers, A `data == "192.0.2.10"`; random bytes → `None`.
  - `test_parse_http_request`: `GET /a?b=1 HTTP/1.1` with Host and User-Agent → all fields; `b"\x16\x03\x01..."` → `None`.
  - `test_parse_tls_sni`: `client_hello("c2.example")` → `{"sni": "c2.example", "version": "TLS1.2"}`; the same bytes cut in half → `None`.
  - `test_find_credentials`: Basic `dXNlcjE6czNjcmV0` (user1:s3cret) → `{"protocol": "http-basic", "username": "user1", "password_length": 6}`; FTP `PASS s3cret\r\n` to port 21 → protocol `ftp`, length 6; `"s3cret"` appears in no returned value.
  - `test_flow_table_bidirectional`: SYN 10.0.0.1:50000→10.0.0.2:443, SYN-ACK, ACK → one flow, initiator 10.0.0.1, `packets_fwd == 2`, `packets_rev == 1`.
  - `test_flow_table_idle_eviction`: two packets of one flow 400 s apart, `idle_s=300` → the second `add` returns the first flow; `drain()` returns the new one.
  - `test_flow_table_evicts_when_full`: `max_flows=2`, three distinct flows → the third `add` returns the least recently seen.
  - `test_malformed_packet_counted`: Ethernet frame whose IPv4 header claims more bytes than the buffer holds, and 3 bytes of garbage → `decode_ip` returns without raising (an object or `None`) and `to_packet` returns `None` or a Packet, never raises.
- [ ] **Step 2: Run; expect ImportError.**
- [ ] **Step 3: Implement `pcap_decode.py`** (dpkt imported inside functions; `socket.inet_ntop` for addresses; DNS type names from `dpkt.dns` constants with fallback `TYPE<n>`).
- [ ] **Step 4: Run the file; all pass.**
- [ ] **Step 5: Commit** `feat: streaming pcap/pcapng decoding, DNS/HTTP/TLS-SNI/credential extractors, bounded flow table (memory-pcap task 2)`

---

### Task 3: `pcap_parse` step, detections, `pcap.yaml`

**Files:**
- Create: `src/dfir/parsers/pcap_parse.py`, `src/dfir/playbooks/pcap.yaml`
- Modify: `src/dfir/parsers/__init__.py` (import `pcap_parse`)
- Test: `tests/parsers/test_pcap_parse.py`

**Interfaces:**
- Consumes: Task 2 (all of it), `declare_file`, `register`, `StepContext`/`StepOutput`.
- Produces: parser `pcap_parse` (class `PcapParse`, `describe()` like `DissectWindows.describe`: tool `dpkt`, version from `importlib.metadata`, command `["dpkt", "pcap_parse", <path>]`); playbook `pcap` with steps `hash` (`timeout_s: null`) and `pcap_parse` (`needs: []`). Artifacts `{"host": host, "packets": n, "flows": n}`. Module constants `RARE_TLDS: frozenset[str]`, `BEACON_MIN_CONNECTIONS = 8`, `BEACON_MIN_INTERVAL_S = 5.0`, `BEACON_MAX_JITTER = 0.1`.

Rows (events `ts_source_tz "UTC"`, `host = item.host or item.label or item.evidence_id`, `source_file = item.path.name`, `raw_ref = f"{evidence_id}:pcap:frame#{frame}"`, the flow's `first_frame` for flows):

| artifact / event_type | src_ip, dst_ip | object_path | action | extra (besides src_port, dst_port, proto) |
|---|---|---|---|---|
| `pcap.flow` / `pcap.flow` (ts = first seen) | initiator, responder | — | proto | packets/bytes fwd+rev, first_seen, last_seen, duration_s, tcp_flags |
| `pcap.dns` / `dns.query` or `dns.response` | packet src, dst | qname | qtype | id, rcode, answers |
| `pcap.http` / `http.request` | src, dst | `http://<host><uri>` | method | host, uri, user_agent |
| `pcap.tls` / `tls.client_hello` | src, dst | sni | TLS version | sni |

Messages: one readable line, e.g. `flow tcp 10.0.0.1:50000 -> 10.0.0.2:443 packets=3 bytes=180`, `dns query A beacon.example`, `dns response A beacon.example -> 192.0.2.10`, `http GET http://site.example/a UA=...`, `tls client hello sni=c2.example`.

Detections (kind `detection`, nested `event` built like the rows above with artifact `pcap.detection`, event_type = rule_id):
- `pcap.dns_rare_tld` "DNS query to a rarely used TLD", `low`, `["T1071.004"]` — once per distinct qname whose last label is in `RARE_TLDS` (top, xyz, tk, ml, ga, cf, gq, zip, mov, click, icu, cyou, buzz, monster, rest, su, work, party, loan, gdn).
- `pcap.beacon` "Beacon-like regular connections", `medium`, `["T1071"]` — per (src, dst, dport, proto) over flow start times: ≥ `BEACON_MIN_CONNECTIONS`, mean interval ≥ `BEACON_MIN_INTERVAL_S`, stdev/mean ≤ `BEACON_MAX_JITTER`; extra `{count, mean_interval_s, jitter}`; at most 10 000 start times per pair and 100 000 pairs kept.
- `pcap.cleartext_credentials` "Cleartext credentials on the wire", `medium`, `["T1552"]` — from `find_credentials`; extra `{protocol, username, password_length}`.

Status: `done`; `partial` when packets failed to decode or the capture was truncated (notes `N packet(s) could not be decoded`, `capture truncated after N packets: rows up to there are kept`); `failed` on `LinkTypeError` or an unreadable file (note with the reason). Rows are flushed at least once a second (`_FLUSH_S = 1.0`) so a step killed on timeout keeps them; flows still in the table at a kill are lost (say so in the module docstring). Per-packet exceptions are counted, never raised.

- [ ] **Step 1: Write the failing tests** (`PcapParse().run(item, ctx)` in-process, `StepContext(case_dir=tmp_path, work_dir=tmp_path / "w", settings=Settings(workers=1, tools={}))`, read `rows.jsonl`):
  - `test_pcap_rows_flow_dns_http_tls`: one TCP flow with an HTTP GET, one with a TLS ClientHello (SNI `c2.example`), a UDP DNS query/response → expected artifact counts (3 flows incl. the DNS one, 2 dns, 1 http, 1 tls); flow ports/packets/bytes match; every row has `ts_utc` ending `+00:00` and `raw_ref` starting `E001:pcap:frame#`.
  - `test_detection_rare_tld_once_per_name`: two queries for `x.top`, one for `ok.example` → one `pcap.dns_rare_tld`.
  - `test_detection_beacon`: 10 flows 10.0.0.5→10.0.0.9:8443 every 60 s (±1 s, new source port each) → one `pcap.beacon`, `extra.count == 10`; same with seeded random 5–300 s gaps → none.
  - `test_detection_credentials_redacted`: FTP USER/PASS and HTTP Basic → two detections; `"s3cret"` not in the text of `rows.jsonl`.
  - `test_truncated_pcap_keeps_rows_partial`: status `partial`, earlier rows present, a note contains `truncated`.
  - `test_unknown_linktype_fails_with_note`: status `failed`, a note contains the link type number.
  - `test_outputs_declared`: `rows.jsonl` declared with format `jsonl` and the row count.
  - `test_playbook_pcap_loads`: `load_playbook("pcap")` step ids `["hash", "pcap_parse"]`, hash `timeout_s is None`.
- [ ] **Step 2: Run; expect failures.**
- [ ] **Step 3: Implement** `pcap_parse.py`, `pcap.yaml`, the register import.
- [ ] **Step 4: Run the file and `tests/pipeline`; all pass.**
- [ ] **Step 5: Commit** `feat: pcap_parse step with flow/DNS/HTTP/TLS rows and beacon/rare-TLD/cleartext-credential detections (memory-pcap task 3)`

---

### Task 4: Volatility 3 library backend

**Files:**
- Create: `src/dfir/parsers/vol_backend.py`
- Test: `tests/parsers/test_vol_backend.py`

**Interfaces:**
- Produces:
  - `class VolError(Exception)` with `.reason: str` in `{"missing", "no_kernel", "symbols", "plugin", "unknown_plugin"}` and a one-line `str()`.
  - `classify_unsatisfied(paths: list[str]) -> str` — any path containing `layer_name` → `"no_kernel"`; else any containing `symbol_table_name` → `"symbols"`; else `"plugin"`.
  - `convert_value(v) -> object` — Volatility absent values (`interfaces.renderers.BaseAbsentValue`) → `None`; `datetime` kept (naive → UTC-aware); `int` subclasses (`format_hints.Hex`, …) → plain `int`; `bytes`/`HexBytes` → hex string; anything else → `str`; strings over 4096 chars cut to 4096 + `"…"`.
  - `run_plugin(image: Path, plugin: str, *, symbol_dirs: list[Path], offline: bool, log_path: Path | None) -> Iterator[tuple[int, dict]]` — yields `(depth, {column name: converted value})` while the plugin runs. Lazily imports volatility3; sets `constants.OFFLINE`; prepends `symbol_dirs` to `volatility3.symbols.__path__`; `framework.import_files(plugins, True)`; looks the plugin up in `framework.list_plugins()` (missing → `VolError("unknown_plugin")`); sets `automagic.LayerStacker.single_location` to the image's `file:` URL as `volatility3/cli/__init__.py` does; chooses automagic; `plugins.construct_plugin(...)`; `UnsatisfiedException` → `VolError(classify_unsatisfied(list(e.unsatisfied)))`; import failure → `VolError("missing")`. Rows come from `grid.populate(visitor)` run in a daemon thread feeding a `queue.Queue(maxsize=1000)`, so they stream; an exception in the thread is re-raised in the generator as `VolError("plugin")` with its message (`UnsatisfiedException` classified as above). Volatility's `logging` goes to `log_path` (a `FileHandler` on the `volatility3` logger at INFO, removed afterwards).
  - `load_backend(spec: str) -> Callable` — imports `"module:function"`; `VolError("missing")` naming the spec if it cannot be imported.

- [ ] **Step 1: Write the failing tests:**
  - `test_classify_unsatisfied`: `["plugins.PsList.kernel.layer_name"]` → `no_kernel`; `["plugins.PsList.kernel.symbol_table_name"]` → `symbols`; `["plugins.X.foo"]` → `plugin`.
  - `test_convert_value`: `renderers.NotApplicableValue()` / `renderers.UnreadableValue()` → `None`; `format_hints.Hex(255)` → `255`, `type(...) is int`; naive `datetime(2026, 1, 2, 3, 4, 5)` → tzinfo UTC; `b"\x01\xff"` → `"01ff"`; 5000-char string → length 4097.
  - `test_unknown_plugin_name`: `next(run_plugin(f, "windows.nope.Nope", symbol_dirs=[], offline=True, log_path=None))` → `VolError` reason `unknown_plugin`.
  - `test_run_plugin_on_junk_file_classifies_no_kernel`: 1 MiB of seeded random bytes as `junk.mem`, `windows.info.Info`, offline → `VolError` reason `no_kernel`; the log file exists afterwards. (If it takes over 30 s here, mark `@pytest.mark.slow`.)
  - `test_load_backend`: `"dfir.parsers.vol_backend:run_plugin"` → that function; `"nope.mod:fn"` → `VolError` reason `missing`.
- [ ] **Step 2: Run; expect ImportError.**
- [ ] **Step 3: Implement `vol_backend.py`.**
- [ ] **Step 4: Run the file; all pass.**
- [ ] **Step 5: Commit** `feat: Volatility 3 library backend streaming TreeGrid rows with symbol/kernel failure classification (memory-pcap task 4)`

---

### Task 5: Memory parsers and `memory.yaml`

**Files:**
- Create: `src/dfir/parsers/memory.py`, `src/dfir/playbooks/memory.yaml`
- Modify: `src/dfir/parsers/__init__.py` (import `memory`)
- Test: `tests/parsers/test_memory.py`, `tests/parsers/fake_vol.py` (fake backend with `run_plugin`'s signature: canned rows per plugin name; behaviour chosen by the image file name, e.g. `nosymbols.mem` raises `VolError("symbols")`, `halfbad.mem` makes the second plugin raise `VolError("plugin")` after one row)

**Interfaces:**
- Consumes: Task 1 settings (`memory_plugin_groups`, `volatility_symbols_dir`, `volatility_offline`, `volatility_backend`), Task 4 (`load_backend`, `VolError`).
- Produces:
  - `short_name(plugin: str) -> str` — second-to-last dotted part, lower-case: `"windows.pslist.PsList"` → `"pslist"`, `"windows.malware.malfind.Malfind"` → `"malfind"`, `"windows.registry.userassist.UserAssist"` → `"userassist"`.
  - `vol_row(plugin: str, values: dict, evidence_id: str, host: str, seq: int, depth: int = 0, names: dict[int, str] | None = None, source_file: str | None = None) -> dict` — pure; one event row (for malfind a detection row). `artifact = event_type = "memory." + short`; `ts_source_tz "UTC"`; `raw_ref = f"{evidence_id}:memory.{short}:{offset}#{seq}"` (offset = first of `Offset(V)`, `Offset(P)`, `Offset`, `Hive Offset` as `hex()`, else empty); `extra` = all values JSON-safe (datetimes ISO) plus `depth` when > 0; message `f"{short}: "` + first 8 non-null `key=value`. Mapping (unknown plugins use the fallback row):

  | short | ts_utc | pid | process | object_path | other |
  |---|---|---|---|---|---|
  | pslist, psscan, pstree | CreateTime | PID | ImageFileName | Path (pstree) | parent_process = `names[PPID]` when known |
  | cmdline | — | PID | Process | — | message carries Args |
  | netscan | Created | PID | Owner | — | src_ip LocalAddr, dst_ip ForeignAddr, action State |
  | dlllist | LoadTime | PID | Process | Path | |
  | malfind | — | PID | Process | — | action Protection; **detection** `memory.malfind` "Injected code candidate (malfind)", severity `high` if Hexdump starts with `4d 5a` (MZ) else `medium`, mitre `["T1055"]` |
  | svcscan | — | PID | — | Binary | action State; message carries Name/Display/Start |
  | handles | — | PID | Process | Name | action Type |
  | hivelist | — | — | — | FileFullPath | |
  | userassist | Last Updated | — | — | Name | |
  | fallback | first datetime value | PID | Process / ImageFileName / Owner | Path / Name | |

  - Parser `memory_info` (class `MemoryInfo`): runs `windows.info.Info` and writes ONE `memory.info` event (extra = {Variable: Value}; ts = `SystemTime` value when present); then streams `windows.envars.Envars` until the first `COMPUTERNAME` value (close the generator; give up after 120 s) → host. Artifacts `{"host": host or None, "os": "windows", "build": <NtBuildLab / NTBuildLab / NtMajorVersion.NtMinorVersion if present>}`. Status `done` when info ran (no host → note `hostname not found in memory`); `VolError` → `failed` with the limitation text; never raises.
  - Parser `volatility` (class `Volatility`, `describe()` like `DissectWindows.describe`, tool `volatility3`): plugins from `ctx.params["plugins"]` (else every configured plugin, in order); `host = ctx.dep_artifacts.get("memory_info", {}).get("host") or item.host or item.label or item.evidence_id`; streams each plugin's rows into `rows.jsonl` (flush ≥ once a second), keeps `names` pid → process for the parent column, writes `volatility.log` (one line per plugin `plugin=… rows=… status=… reason=…`, like `dissect.log`) and has the backend log Volatility's own messages to `volatility_framework.log`; both declared. A failing plugin is noted and the next one runs. Status: all ok → `done`; some rows and some failure → `partial`; no rows and every failure `symbols`/`no_kernel`/`missing` → `failed` with the limitation; no rows and plugins ran clean → `done`, note `no data`.
  - Limitation texts (module constants, used by both parsers): `symbols` → `Volatility could not load Windows kernel symbols for this image (<offline mode is on | the Microsoft symbol server could not be reached>). Put a Volatility 3 Windows symbol pack (windows.zip) in <the volatility_symbols_dir value, or 'a folder set as volatility_symbols_dir in settings'>, or re-run once with internet access.`; `no_kernel` → `no Windows kernel found in this memory image (not Windows, or an unsupported format; Linux/macOS memory needs symbol tables built for that kernel and is not supported yet)`; `missing` → `volatility3 is not available (<detail>): run dfir doctor --fix`.
  - `src/dfir/playbooks/memory.yaml`:

```yaml
name: memory
steps:
  - id: hash
    parser: hash
    needs: []
    timeout_s: null
  # finds the kernel and fetches its symbols once (cached) before the parallel plugin steps
  - id: memory_info
    parser: memory_info
    needs: []
  # one step per settings.memory_plugin_groups entry: volatility_<group>, run in parallel
  - id: volatility
    parser: volatility
    needs: [memory_info]
    expand: memory_plugin_groups
    expand_id: "volatility_{group}"
```

- [ ] **Step 1: Write the failing tests** (backend wired with `Settings(workers=1, tools={}, volatility_backend="fake_vol:run_plugin")`, `tests/parsers` on `sys.path` the way `tests/pipeline` is for `fake_parsers`; synthetic values only):
  - `test_short_name` (three cases above).
  - `test_vol_row_pslist_parent_and_ts`: `{"PID": 4321, "PPID": 600, "ImageFileName": "evil.exe", "CreateTime": datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc), "Offset(V)": 0xffff8000}`, `names={600: "services.exe"}`, seq 0 → `pid 4321`, `process "evil.exe"`, `parent_process "services.exe"`, `ts_utc "2026-01-02T03:04:05+00:00"`, `raw_ref "E001:memory.pslist:0xffff8000#0"`.
  - `test_vol_row_netscan`: src/dst ip, action `ESTABLISHED`, process from Owner.
  - `test_vol_row_malfind_is_detection`: Hexdump `"4d 5a 90 00"` → `kind "detection"`, severity `high`, mitre `["T1055"]`, `event["artifact"] == "memory.malfind"`.
  - `test_vol_row_fallback_unknown_plugin`: `windows.foo.Foo` with `Path` → artifact `memory.foo`, object_path set.
  - `test_memory_info_sets_host`: fake info rows + envars `COMPUTERNAME=WS-TEST01` → artifacts host `WS-TEST01`, exactly one `memory.info` row.
  - `test_memory_info_symbols_missing_is_limitation`: `nosymbols.mem` → `failed`, a note contains `symbol pack` and `volatility_symbols_dir`; no exception.
  - `test_volatility_group_rows_and_log`: params `{"group": "processes", "plugins": ["windows.pslist.PsList", "windows.pstree.PsTree"]}` → rows of both, `volatility.log` has two lines, outputs declare `rows.jsonl` (jsonl, row count) and both logs.
  - `test_volatility_one_plugin_fails_partial`: `halfbad.mem` → `partial`, rows of both plugins kept, a note names the failing plugin.
  - `test_playbook_memory_expands_groups`: `load_playbook("memory")` → `hash`, `memory_info`, then one `volatility_<group>` per default group in order, each `needs == ["memory_info"]`, params carrying the plugin list.
- [ ] **Step 2: Run; expect failures.**
- [ ] **Step 3: Implement** `memory.py`, `memory.yaml`, the register import.
- [ ] **Step 4: Run the file and `tests/pipeline`; all pass.**
- [ ] **Step 5: Commit** `feat: memory playbook with memory_info and per-group Volatility steps, plugin row mapping, symbol limitations (memory-pcap task 5)`

---

### Task 6: Routing and end-to-end

**Files:**
- Modify: `src/dfir/intake/manifest.py` (two `elif` branches in `make()`; `"pcap"` added to `MOVABLE_KINDS`), `src/dfir/intake/identify.py` (drop the stale comment `# no playbook yet: the item is unsupported` only), and the existing tests asserting memory/pcap are unsupported (`tests/intake/test_identity_routing.py::test_pcap_is_unsupported_with_network_label`, the `("memory", "unsupported")` assertion in `tests/intake/test_archives.py`) — updated to the new routing, keeping their other assertions (label prefix `N`, etc.).
- Create: `tests/pipeline/test_memory_pcap_e2e.py`

**Interfaces:**
- Consumes: playbooks `memory` and `pcap`; `run_pipeline`; `export_parsed`, `export_detections` (`src/dfir/export/parsed.py`); `tests/parsers/pcap_builders.py`; `tests/parsers/fake_vol.py`.
- Produces: `build_manifest` gives kind `memory` → `status "pending"`, `playbook "memory"`; kind `pcap` → `status "pending"`, `playbook "pcap"`; an encrypted item still wins (checked first, as now).

- [ ] **Step 1: Write the failing tests:**
  - `tests/intake/test_identity_routing.py::test_pcap_routed_to_pcap_playbook` and `::test_memory_routed_to_memory_playbook` (a `.vmem` of seeded random bytes; a LiME-header file) → playbook/status as above; labels start `N` / `M`.
  - `test_pcap_end_to_end` (`Case.open`, `build_manifest` on a synthetic pcap, `assign_labels`, `Settings(workers=2, tools={}, step_timeout_s=120)`, `open_store`, `run_pipeline`): `hash` and `pcap_parse` done; events have `pcap.flow`, `pcap.dns`, `pcap.http`, `pcap.tls` with `category = 'network'`; a `pcap.beacon` row in `detections`; `export_parsed` writes `03_parsed/<label>/network/pcap.flow.csv`; `export_detections` writes a file under `04_detections/<label>/`.
  - `test_memory_end_to_end_with_fake_backend`: `volatility_backend="fake_vol:run_plugin"` (sys.path holds `tests/parsers`; spawned step processes inherit it); `memory_info` and every `volatility_*` step done; `memory.pslist` events with host `WS-TEST01` (normalised), `category = 'memory'`; a `memory.malfind` detection.
  - `test_memory_without_symbols_is_limitation_not_abort`: `nosymbols.mem` plus a pcap in one manifest → `memory_info` failed with the symbol note, every `volatility_*` step skipped (note starts `dependency memory_info`), the pcap's steps done, `run_pipeline` returns normally.
- [ ] **Step 2: Run; expect failures** (items unsupported).
- [ ] **Step 3: Implement the routing** — in `make()`, right after the `DISK_KINDS` branch:

```python
        elif idn.kind == "memory":
            status, playbook = "pending", "memory"
        elif idn.kind == "pcap":
            status, playbook = "pending", "pcap"
```

  and `MOVABLE_KINDS = DISK_KINDS | {"memory", "pcap", "archive"}`.
- [ ] **Step 4: Run the full suite; all pass.**
- [ ] **Step 5: Commit** `feat: route memory and pcap evidence to their playbooks; end-to-end tests (memory-pcap task 6)`
