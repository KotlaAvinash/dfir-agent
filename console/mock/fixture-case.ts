// Synthetic fixture cases for the mock server and tests. Everything here is invented
// (the prototype's illustrative case); none of it is real evidence.
import type {
  ActivityRecord,
  Agent,
  CaseDetail,
  CitedEvent,
  Coverage,
  CustodyRecord,
  Detection,
  EvidenceItem,
  Finding,
  FindingDetail,
  OutputFile,
  PhaseState,
  Question,
  Step,
  TimelineRow,
  TrailEntry,
} from "../src/api/types";
import { findingKey, recordFindingKey, recordText } from "../src/live/records";

export const FIXTURE_CASE_ID = "hackathon-01";
export const LEGACY_CASE_ID = "legacy-case";
export const ACTIVITY_TARGET = 400;

export interface FixtureCase {
  detail: CaseDetail;
  evidence: EvidenceItem[];
  steps: Step[];
  agents: Agent[];
  trails: Record<string, TrailEntry[]>;
  findings: FindingDetail[];
  timeline: TimelineRow[];
  custody: CustodyRecord[];
  questions: Question[];
  activity: ActivityRecord[];
  coverage: Coverage;
  detections: Detection[];
}

function coverageOf(steps: Step[]): Coverage {
  const st = (id: string) => steps.find((s) => s.step_id === id);
  const row = (key: string, family: string, tool: string, engine: string, found: number, stepId: string | null, state: Coverage["items"][number]["artifacts"][number]["state"]) => {
    const s = stepId ? st(stepId) : undefined;
    return { key, family, tool, engine, found, parsed_rows: s?.rows ?? 0, step_id: stepId, step_status: s?.status ?? null, state };
  };
  return {
    items: [
      {
        evidence_id: "E001", label: "WS01 system disk", artifacts: [
          row("evtx", "eventlogs", "EvtxECmd", "ez", 100, "E001-evtxecmd", "failed"),
          row("prefetch", "execution", "PECmd", "dissect", 214, null, "engine_dissect"),
          row("amcache", "execution", "AmcacheParser", "ez", 0, null, "missing"),
          row("mft", "filesystem", "MFTECmd", "ez", 1, "E001-mft", "not_parsed"),
          row("registry", "persistence", "RECmd", "ez", 9, "E001-recmd", "not_parsed"),
          row("yara", "malware", "yara", "yara", 5120, "E001-yara_scan", "parsed"),
        ],
      },
    ],
  };
}

// ---- deterministic helpers -------------------------------------------------

function prng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function hex(rand: () => number, len: number): string {
  let s = "";
  while (s.length < len) s += Math.floor(rand() * 16).toString(16);
  return s;
}

const iso = (ms: number) => new Date(ms).toISOString();
const pick = <T>(rand: () => number, xs: readonly T[]): T => xs[Math.floor(rand() * xs.length)];

const CASE_DIR = "C:/cases/hackathon-01";
/** Paths the log records are absolute Windows paths (Python str(Path)). */
const CASE_DIR_WIN = "C:\\cases\\hackathon-01";
const RUN_ID = "20261204T100000Z";
const T0 = Date.UTC(2026, 11, 4, 10, 0, 0);
/** The synthetic matched file's hash (low entropy on purpose). */
const YARA_SHA = "5e".repeat(32);

// ---- timeline --------------------------------------------------------------

interface Special {
  key: string;
  ts: string;
  host: string;
  user: string | null;
  artifact: string;
  event_type: string | null;
  message: string;
  raw: string;
}

const SPECIALS: Special[] = [
  { key: "recon1", ts: "2026-12-02T10:00:30.000Z", host: "WS01", user: "alice", artifact: "EVTX", event_type: "Security:4688", message: 'Process created: net.exe group "domain admins" /domain', raw: "E001:Security:4688#87100" },
  { key: "recon2", ts: "2026-12-02T10:00:31.000Z", host: "WS01", user: "alice", artifact: "Hayabusa", event_type: "Sigma:net-group", message: "Domain group discovery via net.exe", raw: "E001:Hayabusa:net-group#12" },
  { key: "rdp1", ts: "2026-12-02T10:01:44.000Z", host: "WS01", user: "alice", artifact: "EVTX", event_type: "Security:4624", message: "Logon type 10 from 10.0.0.12", raw: "E001:Security:4624#88213" },
  { key: "rdp2", ts: "2026-12-02T10:01:46.000Z", host: "WS01", user: "alice", artifact: "EVTX", event_type: "Security:4624", message: "Logon type 10 from 10.0.0.12 (second session)", raw: "E001:Security:4624#88215" },
  { key: "dump1", ts: "2026-12-02T10:03:12.000Z", host: "WS01", user: "alice", artifact: "Prefetch", event_type: null, message: "PROCDUMP64.EXE executed", raw: "E001:Prefetch:PROCDUMP64.EXE#1" },
  { key: "dump2", ts: "2026-12-02T10:03:12.500Z", host: "WS01", user: "alice", artifact: "EVTX", event_type: "Security:4688", message: "Process created: procdump64.exe -ma lsass.exe lsass.dmp", raw: "E001:Security:4688#88410" },
  { key: "dump3", ts: "2026-12-02T10:03:15.000Z", host: "WS01", user: "alice", artifact: "Memory", event_type: null, message: "lsass handle opened by procdump64 (pid 5120)", raw: "E001:Memory:handles#5120" },
  { key: "dump4", ts: "2026-12-02T10:03:16.000Z", host: "WS01", user: "alice", artifact: "MFT", event_type: null, message: "File created: C:\\Users\\alice\\lsass.dmp", raw: "E001:MFT:lsass.dmp#771" },
  { key: "run0", ts: "2026-12-02T10:04:55.000Z", host: "WS01", user: "alice", artifact: "MFT", event_type: null, message: "File created: C:\\Users\\Public\\upd.exe", raw: "E001:MFT:upd.exe#902" },
  { key: "yara1", ts: "2026-12-02T10:04:55.500Z", host: "WS01", user: null, artifact: "yara", event_type: "yara_match", message: "YARA Synthetic_Dropper matched C:/Users/Public/upd.exe (core)", raw: `E001:yara:core:Synthetic_Dropper:WS01/Users/Public/upd.exe#sha256=${YARA_SHA}` },
  { key: "run1", ts: "2026-12-02T10:05:02.000Z", host: "WS01", user: "alice", artifact: "Registry", event_type: null, message: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run "Updater" = C:\\Users\\Public\\upd.exe', raw: "E001:Registry:NTUSER#Run/Updater" },
  { key: "run2", ts: "2026-12-02T10:05:20.000Z", host: "WS01", user: "alice", artifact: "Prefetch", event_type: null, message: "UPD.EXE executed", raw: "E001:Prefetch:UPD.EXE#1" },
  { key: "clear", ts: "2026-12-02T10:07:40.000Z", host: "WS01", user: "alice", artifact: "EVTX", event_type: "Security:1102", message: "The audit log was cleared", raw: "E001:Security:1102#88990" },
  { key: "ps1", ts: "2026-12-02T10:08:10.000Z", host: "WS01", user: "alice", artifact: "EVTX", event_type: "PowerShell:4104", message: "Script block: powershell -enc <redacted base64>", raw: "E001:PowerShell:4104#5521" },
];

const HOSTS = ["WS01", "WS02", "DC01"] as const;
const USERS = ["alice", "bob", "SYSTEM", null] as const;
const PROCS = ["svchost.exe", "chrome.exe", "explorer.exe", "taskhostw.exe", "OneDrive.exe", "msedge.exe", "Teams.exe"];
const KEYS = [
  "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip",
  "HKCU\\Software\\Microsoft\\Office\\16.0\\Common",
  "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
];

function buildTimeline(): { rows: TimelineRow[]; idByKey: Map<string, number> } {
  const rand = prng(7);
  type Raw = Omit<TimelineRow, "event_id" | "cited_by"> & { key?: string };
  const raws: Raw[] = SPECIALS.map((s) => ({
    key: s.key, ts_utc: s.ts, host: s.host, user: s.user, artifact: s.artifact,
    event_type: s.event_type, message: s.message, raw_ref: s.raw,
  }));
  const start = Date.UTC(2026, 11, 2, 8, 0, 0);
  const span = 3 * 3600 * 1000;
  for (let i = 0; i < 1500; i++) {
    const ts = iso(start + Math.floor(rand() * span));
    const host = pick(rand, HOSTS);
    const user = pick(rand, USERS);
    const n = 10000 + i;
    switch (Math.floor(rand() * 5)) {
      case 0:
        raws.push({ ts_utc: ts, host, user, artifact: "EVTX", event_type: "Security:4624", message: "An account was successfully logged on (type 2)", raw_ref: `E001:Security:4624#${n}` });
        break;
      case 1: {
        const p = pick(rand, PROCS);
        raws.push({ ts_utc: ts, host, user, artifact: "EVTX", event_type: "Security:4688", message: `Process created: ${p}`, raw_ref: `E001:Security:4688#${n}` });
        break;
      }
      case 2: {
        const p = pick(rand, PROCS).toUpperCase();
        raws.push({ ts_utc: ts, host, user, artifact: "Prefetch", event_type: null, message: `${p} executed`, raw_ref: `E001:Prefetch:${p}#${n}` });
        break;
      }
      case 3:
        raws.push({ ts_utc: ts, host, user, artifact: "Registry", event_type: null, message: `Key last write: ${pick(rand, KEYS)}`, raw_ref: `E001:Registry:SOFT#${n}` });
        break;
      default:
        raws.push({ ts_utc: ts, host, user, artifact: "MFT", event_type: null, message: `File created: C:\\Windows\\Temp\\tmp${n}.tmp`, raw_ref: `E001:MFT:tmp${n}#${n}` });
    }
  }
  raws.sort((a, b) => (a.ts_utc < b.ts_utc ? -1 : a.ts_utc > b.ts_utc ? 1 : 0));
  const idByKey = new Map<string, number>();
  const rows = raws.map((r, i): TimelineRow => {
    const { key, ...rest } = r;
    if (key) idByKey.set(key, i + 1);
    return { ...rest, source_file: `02_extracted/E001/${r.artifact.toLowerCase()}/source`, event_id: i + 1, cited_by: [] };
  });
  return { rows, idByKey };
}

// ---- findings --------------------------------------------------------------

const FINDING_DEFS: {
  id: string; title: string; severity: Finding["severity"]; status: Finding["status"]; agent: string;
  mitre: string[]; keys: string[]; summary: string; reason: string | null;
}[] = [
  { id: "F1", title: 'Recon: net group "domain admins" /domain', severity: "low", status: "verified", agent: "lead", mitre: ["T1069.002"], keys: ["recon1", "recon2"], summary: "alice enumerated domain admins from WS01 shortly before the RDP session.", reason: null },
  { id: "F2", title: "Security log cleared (1102)", severity: "medium", status: "verified", agent: "windows", mitre: ["T1070.001"], keys: ["clear"], summary: "The Security event log was cleared on WS01 at 10:07:40.", reason: null },
  { id: "F3", title: "RDP logon from WS02 (10.0.0.12) as alice", severity: "medium", status: "verified", agent: "windows", mitre: ["T1021.001"], keys: ["rdp1", "rdp2"], summary: "Two type 10 logons for alice from 10.0.0.12.", reason: null },
  { id: "F4", title: "Credential dumping: lsass access by procdump64.exe", severity: "high", status: "verified", agent: "memory", mitre: ["T1003.001"], keys: ["dump1", "dump2", "dump3", "dump4"], summary: "procdump64.exe opened lsass and wrote lsass.dmp.", reason: null },
  { id: "F5", title: 'Persistence via HKCU Run key "Updater"', severity: "high", status: "draft", agent: "windows", mitre: ["T1547.001"], keys: ["run0", "run1", "run2"], summary: "A Run key launches C:\\Users\\Public\\upd.exe at logon.", reason: null },
  { id: "F6", title: "Encoded PowerShell command", severity: "medium", status: "rejected", agent: "windows", mitre: ["T1059.001"], keys: ["ps1", "#99999"], summary: "An encoded PowerShell script block ran on WS01.", reason: "Cited event 99999 does not exist in the case database." },
];

// ---- steps and evidence ----------------------------------------------------

type StepDef = Omit<Step, "action_id" | "log_tail" | "outputs"> & {
  files: { file: string; format: string; rows: number | null }[];
  log_tail?: string;
};

const STEP_DEFS: StepDef[] = [
  { step_id: "E001-hayabusa", tool: "hayabusa", tool_version: "2.17.0", action: "scan_evtx", evidence_id: "E001", status: "done", rows: 1204, elapsed_s: 41, timeout_s: 3600, command: ["hayabusa.exe", "csv-timeline", "-d", `${CASE_DIR}/02_extracted/E001/evtx`, "-o", `${CASE_DIR}/03_parsed/E001/hayabusa.csv`, "-U", "-w", "-q"], log_path: "logs/3-examination/tools/E001-hayabusa-20261204T100000Z.log", error: null, worker_slot: 0, files: [{ file: "hayabusa.csv", format: "csv", rows: 1204 }] },
  { step_id: "E001-prefetch", tool: "dissect.target", tool_version: "3.20", action: "prefetch", evidence_id: "E001", status: "done", rows: 388, elapsed_s: 12, timeout_s: 3600, command: ["dissect.target", "Target.open", "WS01-disk.E01", "plugins=prefetch"], log_path: "logs/3-examination/tools/E001-prefetch-20261204T100000Z.log", error: null, worker_slot: 1, files: [{ file: "prefetch.jsonl", format: "jsonl", rows: 388 }] },
  { step_id: "E001-registry", tool: "dissect.target", tool_version: "3.20", action: "registry", evidence_id: "E001", status: "done", rows: 9100, elapsed_s: 55, timeout_s: 3600, command: ["dissect.target", "Target.open", "WS01-disk.E01", "plugins=regf"], log_path: "logs/3-examination/tools/E001-registry-20261204T100000Z.log", error: null, worker_slot: 2, files: [{ file: "registry.jsonl", format: "jsonl", rows: 9100 }] },
  { step_id: "E001-evtx-extract", tool: "dissect.target", tool_version: "3.20", action: "extract_evtx", evidence_id: "E001", status: "done", rows: null, elapsed_s: 23, timeout_s: 3600, command: ["dissect.target", "Target.open", "WS01-disk.E01", "extract=evtx"], log_path: "logs/3-examination/tools/E001-evtx-extract-20261204T100000Z.log", error: null, worker_slot: 3, files: [] },
  { step_id: "E001-mft", tool: "MFTECmd", tool_version: "1.2.2", action: "parse_mft", evidence_id: "E001", status: "running", rows: 812000, elapsed_s: 190, timeout_s: 7200, command: ["MFTECmd.exe", "-f", `${CASE_DIR}/02_extracted/E001/$MFT`, "--csv", `${CASE_DIR}/03_parsed/E001/mft`], log_path: "logs/3-examination/tools/E001-mft-20261204T100000Z.log", error: null, worker_slot: 4, files: [], log_tail: "processing… 812,000 records" },
  { step_id: "E001-recmd", tool: "RECmd", tool_version: "2.0.0", action: "registry_batch", evidence_id: "E001", status: "running", rows: 22400, elapsed_s: 62, timeout_s: 7200, command: ["RECmd.exe", "-d", `${CASE_DIR}/02_extracted/E001/hives`, "--bn", "Kroll_Batch.reb", "--csv", `${CASE_DIR}/03_parsed/E001/recmd`], log_path: "logs/3-examination/tools/E001-recmd-20261204T100000Z.log", error: null, worker_slot: 5, files: [], log_tail: "processing… 22,400 records" },
  { step_id: "E001-services", tool: "dissect.target", tool_version: "3.20", action: "services", evidence_id: "E001", status: "running", rows: 0, elapsed_s: 115, timeout_s: 3600, command: ["dissect.target", "Target.open", "WS01-disk.E01", "plugins=services"], log_path: "logs/3-examination/tools/E001-services-20261204T100000Z.log", error: null, worker_slot: 6, files: [] },
  { step_id: "E001-amcache", tool: "dissect.target", tool_version: "3.20", action: "amcache", evidence_id: "E001", status: "running", rows: 0, elapsed_s: 81, timeout_s: 3600, command: ["dissect.target", "Target.open", "WS01-disk.E01", "plugins=amcache"], log_path: "logs/3-examination/tools/E001-amcache-20261204T100000Z.log", error: null, worker_slot: 7, files: [] },
  { step_id: "E001-browser", tool: "dissect.target", tool_version: "3.20", action: "browser_history", evidence_id: "E001", status: "done", rows: 2750, elapsed_s: 19, timeout_s: 3600, command: ["dissect.target", "Target.open", "WS01-disk.E01", "plugins=browser"], log_path: "logs/3-examination/tools/E001-browser-20261204T100000Z.log", error: null, worker_slot: 1, files: [{ file: "browser.jsonl", format: "jsonl", rows: 2750 }] },
  { step_id: "E002-log-parse", tool: "log_parse", tool_version: null, action: "log_parse", evidence_id: "E002", status: "done", rows: 5300, elapsed_s: 8, timeout_s: 1800, command: ["log_parse", "crowdstrike_fdr", "crowdstrike-fdr-ws01.csv"], log_path: "logs/3-examination/tools/E002-log-parse-20261204T100000Z.log", error: null, worker_slot: 2, files: [{ file: "crowdstrike.jsonl", format: "jsonl", rows: 5300 }] },
  { step_id: "E001-evtxecmd", tool: "EvtxECmd", tool_version: "1.5.0", action: "parse_evtx", evidence_id: "E001", status: "failed", rows: 0, elapsed_s: 5, timeout_s: 7200, command: ["EvtxECmd.exe", "-d", `${CASE_DIR}/02_extracted/E001/evtx`, "--csv", `${CASE_DIR}/03_parsed/E001/evtxecmd`], log_path: "logs/3-examination/tools/E001-evtxecmd-20261204T100000Z.log", error: "EvtxECmd exited with code 1: unsupported log format", worker_slot: 3, files: [], log_tail: "[ERROR] unsupported log format\nEvtxECmd exited with code 1" },
  { step_id: "E001-yara_scan", tool: "yara-python", tool_version: "4.5.4", action: "yara_scan", evidence_id: "E001", status: "done", rows: 1, elapsed_s: 34, timeout_s: 3600, command: [], log_path: "logs/3-examination/tools/E001-yara_scan-20261204T100000Z.log", error: null, worker_slot: 2, files: [{ file: "yara/yara_matches.jsonl", format: "jsonl", rows: 1 }] },
  { step_id: "E001-plaso", tool: "log2timeline", tool_version: "20240308", action: "plaso", evidence_id: "E001", status: "queued", rows: null, elapsed_s: null, timeout_s: 14400, command: ["log2timeline.py", "--storage-file", `${CASE_DIR}/_system/work/E001.plaso`, "WS01-disk.E01"], log_path: null, error: null, worker_slot: null, files: [] },
];

/** [family, tool_name] per step, as the server's derive.step_meta gives them (null = other). */
const STEP_META: Record<string, [string | null, string | null]> = {
  "E001-hayabusa": ["eventlogs", null],
  "E001-prefetch": ["execution", null],
  "E001-registry": ["persistence", null],
  "E001-evtx-extract": ["eventlogs", null],
  "E001-mft": ["filesystem", "MFTECmd"],
  "E001-recmd": ["persistence", "RECmd"],
  "E001-services": ["persistence", null],
  "E001-amcache": ["execution", null],
  "E001-browser": ["browser", null],
  "E001-evtxecmd": ["eventlogs", "EvtxECmd"],
  "E001-yara_scan": ["malware", "yara"],
};

function evidenceItems(): EvidenceItem[] {
  const rand = prng(11);
  return [
    { evidence_id: "E001", path: "D:/evidence/WS01-disk.E01", segments: ["D:/evidence/WS01-disk.E02", "D:/evidence/WS01-disk.E03", "D:/evidence/WS01-disk.E04"], kind: "ewf", encrypted: false, size: 48_200_000_000, mtime_ns: 1_764_000_000_000_000_000, sha256: hex(rand, 64), md5: hex(rand, 32), playbook: "windows_disk", status: "pending", notes: [], label: "WS01 system disk", host: "WS01", os: "Windows 10", filesystems: ["NTFS"], probed: true, processing: "parsed_with_limitations" },
    { evidence_id: "E002", path: "D:/evidence/crowdstrike-fdr-ws01.csv", segments: [], kind: "log_source", encrypted: false, size: 91_000_000, mtime_ns: 1_764_000_100_000_000_000, sha256: hex(rand, 64), md5: hex(rand, 32), playbook: "log_source", status: "pending", notes: ["timestamps have no timezone: assuming UTC"], label: "CrowdStrike FDR export", host: "WS01", os: null, filesystems: [], probed: true, log_type: "crowdstrike_fdr", log_status: "tentative", log_score: 0.62, members: ["D:/evidence/crowdstrike-fdr-ws01.csv", "D:/evidence/crowdstrike-fdr-ws01-2.csv"], acquisition_match: null, processing: "parsed" },
    { evidence_id: "E003", path: "D:/evidence/backup.vhdx", segments: [], kind: "vhdx", encrypted: true, size: 120_000_000_000, mtime_ns: 1_764_000_200_000_000_000, sha256: null, md5: null, playbook: null, status: "encrypted", notes: ["encrypted: BitLocker, keys required (not supported in M1)"], label: null, host: null, os: null, filesystems: [], probed: false, processing: "not_started" },
  ];
}

// ---- activity log ----------------------------------------------------------

const AGENT_DEFS = [
  { name: "lead", role: "Lead investigator", model: "Opus 5.5", status: "running" as const, weight: 2 },
  { name: "windows", role: "Windows specialist", model: "Opus 5.5", status: "running" as const, weight: 3 },
  { name: "memory", role: "Memory specialist", model: "DeepSeek", status: "running" as const, weight: 2 },
  { name: "correlation", role: "Correlation", model: "Opus 5.5", status: "queued" as const, weight: 0 },
  { name: "verifier", role: "Verifier", model: "Kimi", status: "queued" as const, weight: 0 },
];
const STEP_BUDGET = 60;

const THOUGHTS: Record<string, string[]> = {
  lead: ["planning round 1: dispatch Windows and Memory specialists", "opened H2 lateral movement from WS02", "reviewing specialist results against H1", "re-tasking Windows specialist on H1"],
  windows: ["logons of type 10 cluster around 10:01", "all from 10.0.0.12 (WS02), supports H2", "checking Run keys written near 10:05", "search for upd.exe returns 6 rows"],
  memory: ["scanning for handles to lsass", "RWX region in a rundll32 process", "timeline around 10:05 +/- 15m", "netscan shows 10.0.0.12:3389 established"],
};
const SQL: Record<string, string[]> = {
  lead: ["SELECT count(*) FROM events", "SELECT artifact, count(*) FROM events GROUP BY 1"],
  windows: ["SELECT ts_utc, src_ip, user FROM events WHERE event_type='Security:4624'", "SELECT * FROM events WHERE message ILIKE '%upd.exe%'"],
  memory: ["SELECT * FROM events WHERE artifact='Memory' LIMIT 50", "SELECT * FROM events WHERE message ILIKE '%lsass%'"],
};

function buildActivity(idByKey: Map<string, number>): ActivityRecord[] {
  const rand = prng(23);
  const out: ActivityRecord[] = [];
  let clock = T0;

  type Fields = Partial<Omit<ActivityRecord, "seq" | "run_id">> &
    Pick<ActivityRecord, "phase" | "kind" | "actor" | "action" | "status">;

  const push = (f: Fields): ActivityRecord => {
    const seq = out.length + 1;
    const rec: ActivityRecord = {
      action_id: seq, ts_start: iso(clock), ts_end: iso(clock), duration_s: 0,
      evidence_id: null, tool: null, tool_version: null, command: null, inputs: null,
      outputs: [], message: null, error: null, details: null,
      ...f, seq, run_id: RUN_ID,
    };
    out.push(rec);
    return rec;
  };
  const tick = (s: number) => { clock += Math.round(s * 1000); };
  const startRec = (f: Omit<Fields, "status">): ActivityRecord =>
    push({ ...f, status: "started", ts_end: null, duration_s: null, outputs: [] });
  const FINISHED: Partial<Record<ActivityRecord["kind"], ActivityRecord["kind"]>> = { step_started: "step_finished", phase_started: "phase_finished" };
  const finish = (start: ActivityRecord, durS: number, f: Partial<ActivityRecord> & Pick<ActivityRecord, "status">) => {
    tick(durS);
    return push({
      ...start, ...f, action_id: start.seq, kind: FINISHED[start.kind] ?? start.kind,
      ts_start: start.ts_start, ts_end: iso(clock), duration_s: durS,
    });
  };
  const sha = () => hex(rand, 64);
  const md5 = () => hex(rand, 32);
  const outFile = (rel: string, format: string, rows: number | null, size?: number): OutputFile => {
    const full = `${CASE_DIR_WIN}\\${rel.replace(/\//g, "\\")}`;
    const i = full.lastIndexOf("\\");
    return { path: full, folder: full.slice(0, i), file: full.slice(i + 1), format, size_bytes: size ?? 1000 + Math.floor(rand() * 5_000_000), sha256: sha(), md5: md5(), rows };
  };

  // case opened
  push({ phase: "system", kind: "case_opened", actor: "system:intake", action: "open_case", status: "done", message: "case opened: brief.md copied", outputs: [outFile("00_brief/brief.md", "md", null, 812)] });
  push({ phase: "system", kind: "run_started", actor: "system:dfir", action: "run", status: "done", message: `run ${RUN_ID}`, tool: "", tool_version: "", details: { case: FIXTURE_CASE_ID, evidence: ["D:\\evidence\\WS01-disk.E01"] } });

  // 1 identification
  const p1 = startRec({ phase: "identification", kind: "phase_started", actor: "system:intake", action: "identification", message: "identification started" });
  for (const [id, label, kind] of [["E001", "WS01-disk.E01", "ewf"], ["E002", "crowdstrike-fdr-ws01.csv", "log_source"], ["E003", "backup.vhdx", "vhdx"]] as const) {
    tick(0.3);
    const s = startRec({ phase: "identification", kind: "step_started", actor: "system:intake", action: "identify", evidence_id: id, message: `identifying ${label}` });
    finish(s, 0.6, { status: "done", message: `${label}: ${kind}${id === "E003" ? " (BitLocker, encrypted)" : ""}` });
  }
  tick(0.2);
  finish(p1, 0.2, { status: "done", message: "3 items: 2 routed, 1 encrypted" });

  // 2 preservation
  const p2 = startRec({ phase: "preservation", kind: "phase_started", actor: "system:intake", action: "preservation", message: "preservation started" });
  for (const [id, dur] of [["E002", 6], ["E001", 340]] as const) {
    const s = startRec({ phase: "preservation", kind: "step_started", actor: "tool:hash", action: "hash", evidence_id: id, tool: "hash", message: `hashing ${id}` });
    finish(s, dur, { status: "done", message: `${id} sha256 and md5 computed` });
  }
  push({ phase: "preservation", kind: "artifact_written", actor: "system:intake", action: "write_register", status: "done", message: "evidence register written", outputs: [outFile("01_evidence/evidence_register.csv", "csv", 3, 604)] });
  finish(p2, 0.1, { status: "done", message: "2/2 hashed, custody ok" });

  // 3 examination
  startRec({ phase: "examination", kind: "phase_started", actor: "system:runner", action: "examination", message: "examination started" });
  for (const d of STEP_DEFS) {
    const { files } = d;
    if (d.status !== "queued") {
      tick(1);
      // The log writes the step start with blank tool, version and message (and action = step id);
      // tool, version and command are filled in by the finish record.
      const base = { phase: "examination" as const, kind: "step_started" as const, actor: `tool:${d.tool}`, action: d.step_id, evidence_id: d.evidence_id, tool: "", tool_version: "", command: null, message: "" };
      const s = startRec(base);
      const filled = { tool: d.tool, tool_version: d.tool_version ?? "", command: d.command };
      if (d.status === "done") {
        const outputs = files.map((f) => outFile(`03_parsed/${d.evidence_id}/${f.file}`, f.format, f.rows));
        if (d.step_id === "E001-evtx-extract") {
          finish(s, d.elapsed_s ?? 1, { ...filled, status: "done", outputs: [], message: "100 EVTX files extracted" });
          for (let i = 0; i < 100; i++) {
            const name = `Microsoft-Windows-Fake${String(i).padStart(3, "0")}%4Operational.evtx`;
            tick(0.1);
            push({ phase: "examination", kind: "artifact_written", actor: "tool:dissect.target", action: "extract_file", evidence_id: "E001", status: "done", message: `extracted ${name}`, outputs: [outFile(`02_extracted/E001/evtx/${name}`, "evtx", null)] });
          }
        } else {
          finish(s, d.elapsed_s ?? 1, { ...filled, status: "done", outputs, message: `${d.rows ?? 0} rows loaded` });
        }
      } else if (d.status === "failed") {
        finish(s, d.elapsed_s ?? 5, { ...filled, status: "failed", error: d.error, message: `${d.tool} failed` });
        push({ phase: "examination", kind: "stage_failed", actor: "system:runner", action: "step_failed", evidence_id: d.evidence_id, status: "failed", error: d.error, message: `${d.step_id} failed: exit code 1` });
      }
    }
  }

  // 4 analysis
  tick(30);
  startRec({ phase: "analysis", kind: "phase_started", actor: "system:runner", action: "analysis", message: "analysis round 1 started" });
  for (const a of AGENT_DEFS.filter((x) => x.weight > 0)) {
    tick(1);
    // The log writes a start record and, when the agent ends, a finish record of the same kind;
    // these agents are still running, so only the start exists.
    startRec({ phase: "analysis", kind: "agent_started", actor: `agent:${a.name}`, action: "run", message: "", details: { model: a.model, max_steps: STEP_BUDGET } });
  }

  const findingPositions = [20, 45, 70, 95, 120, 150];
  const verifyPositions = [60, 85, 110, 135, 170];
  const specials = new Map<number, () => void>();
  FINDING_DEFS.forEach((f, i) => {
    specials.set(findingPositions[i], () => {
      tick(2);
      push({ phase: "analysis", kind: "finding_recorded", actor: `agent:${f.agent}`, action: "record_finding", status: "done", message: `recorded ${f.id} (${f.severity}) ${f.title}`, details: { finding_id: Number(f.id.slice(1)), title: f.title, severity: f.severity, event_ids: f.keys.map((k) => idByKey.get(k) ?? 99999) } });
    });
  });
  [0, 1, 2, 3, 5].forEach((fi, i) => {
    const f = FINDING_DEFS[fi];
    specials.set(verifyPositions[i], () => {
      tick(1);
      const rejected = f.status === "rejected";
      push({ phase: "reporting", kind: "finding_verified", actor: "system:verifier", action: "verify_finding", status: rejected ? "failed" : "done", error: null, message: rejected ? `${f.id} rejected: ${f.reason}` : `${f.id} verified (all cited events exist)`, details: { finding_id: Number(f.id.slice(1)), decision: rejected ? "rejected" : "verified", verify_note: rejected ? `rejected: missing event ids [99999]` : `ok: ${f.keys.length} events`, missing_ids: rejected ? [99999] : [] } });
    });
  });

  specials.set(175, () => {
    tick(3);
    push({ phase: "reporting", kind: "artifact_written", actor: "system:report", action: "write_report", status: "done", message: "report written", outputs: [outFile("07_reports/final/report.md", "md", null, 4200), outFile("07_reports/final/report.html", "html", null, 9100)] });
  });

  const weighted = AGENT_DEFS.flatMap((a) => Array(a.weight).fill(a.name) as string[]);
  const counters: Record<string, number> = { lead: 0, windows: 0, memory: 0 };
  let n = 0;
  while (out.length < ACTIVITY_TARGET) {
    const sp = specials.get(n);
    if (sp) sp();
    else {
      const who = weighted[n % weighted.length];
      const c = counters[who]++;
      tick(1 + rand() * 4);
      if (c % 3 === 0) {
        const text = THOUGHTS[who][Math.floor(c / 3) % THOUGHTS[who].length];
        push({ phase: "analysis", kind: "agent_step", actor: `agent:${who}`, action: "turn", status: "done", message: text, details: { step: Math.floor(c / 3) + 1, stop: "tool_use", usage: { input_tokens: 1200 + c * 40, output_tokens: 180 }, text } });
      } else {
        // the log writes an empty message for a tool call; the tool name is the action
        const sql = SQL[who][c % SQL[who].length];
        const rows = Math.floor(rand() * 200);
        const error = c % 11 === 5;
        const result = error ? "error: no such column" : `${rows} rows`;
        push({ phase: "analysis", kind: "agent_tool_call", actor: `agent:${who}`, action: "sql", status: error ? "failed" : "done", message: "", details: { arguments: { query: sql }, result_chars: result.length, result } });
      }
    }
    n++;
  }
  return out;
}

// ---- assembling the case ---------------------------------------------------

function deriveAgents(activity: ActivityRecord[]): { agents: Agent[]; trails: Record<string, TrailEntry[]> } {
  const trails: Record<string, TrailEntry[]> = {};
  const agents = AGENT_DEFS.map((a): Agent => {
    const mine = activity.filter((r) => r.actor === `agent:${a.name}`);
    const entries: TrailEntry[] = [];
    let step = 0;
    for (const r of mine) {
      const add = (kind: TrailEntry["kind"], text: string, extra: Partial<TrailEntry> = {}) =>
        entries.push({ index: entries.length + 1, ts: r.ts_start, step, kind, text, tool: null, args: null, is_error: false, ...extra });
      if (r.kind === "agent_step") { step++; add("thought", r.message ?? ""); }
      else if (r.kind === "agent_tool_call") {
        const d = r.details as { arguments: Record<string, unknown>; result: string };
        add("tool_call", `${r.action}(${JSON.stringify(d.arguments)})`, { tool: r.action, args: d.arguments });
        add("tool_result", d.result, { is_error: r.status === "failed" });
      } else if (r.kind === "finding_recorded") add("finding", r.message ?? "");
    }
    trails[a.name] = entries;
    const steps = mine.filter((r) => r.kind === "agent_step").length;
    return {
      name: a.name, role: a.role, model: a.model, status: a.status, run_id: mine.length ? RUN_ID : null,
      current_action: mine.length ? recordText(mine[mine.length - 1]) : "waiting for round 1 to finish",
      steps_used: steps, step_budget: STEP_BUDGET,
      log_path: mine.length ? `logs/4-analysis/agents/${a.name}-${RUN_ID}.log` : null,
    };
  });
  return { agents, trails };
}

function custodyRecords(activity: ActivityRecord[], evidence: EvidenceItem[]): CustodyRecord[] {
  const seqOf = (action: string, ev?: string) => activity.find((r) => r.action === action && (!ev || r.evidence_id === ev) && r.status !== "started")?.seq ?? null;
  const rec = (ts: string, event: string, ev: string | null, detail: string, e?: EvidenceItem, seq?: number | null): CustodyRecord =>
    ({ ts, event, evidence_id: ev, detail, sha256: e?.sha256 ?? null, md5: e?.md5 ?? null, activity_seq: seq ?? null, run_id: RUN_ID });
  const [e1, e2] = evidence;
  return [
    rec(iso(T0), "case_opened", null, "brief.md copied", undefined, 1),
    rec(iso(T0 + 3000), "intake", null, "3 items, 1 encrypted", undefined, seqOf("identify", "E003")),
    rec(iso(T0 + 12000), "hash", "E002", "sha256 and md5 computed", e2, seqOf("hash", "E002")),
    rec(iso(T0 + 360000), "hash", "E001", "sha256 and md5 computed", e1, seqOf("hash", "E001")),
    rec(iso(T0 + 365000), "parse", "E001", "hayabusa 2.17.0, 1204 rows, command recorded", undefined, seqOf("scan_evtx", "E001")),
  ];
}

function reportingState(findings: Finding[]): PhaseState {
  const count = (st: Finding["status"]) => findings.filter((f) => f.status === st).length;
  const checked = count("verified") + count("rejected");
  return {
    phase: "reporting",
    status: "running",
    progress: findings.length ? Math.round((checked / findings.length) * 100) : 0,
    info: `${count("verified")} verified, ${count("rejected")} rejected, ${count("draft")} draft`,
  };
}

function phasesFor(steps: Step[], agents: Agent[], findings: Finding[]): PhaseState[] {
  // the server's step_counts / evidence_counts wording (derive._phase_info); queued steps have not started
  const started = steps.filter((s) => s.status !== "queued");
  const c = {
    total: started.length,
    finished: started.filter((s) => ["done", "failed", "skipped", "interrupted"].includes(s.status)).length,
    done: started.filter((s) => s.status === "done").length,
    running: started.filter((s) => s.status === "running").length,
  };
  return [
    { phase: "identification", status: "done", progress: 100, info: "3 items" },
    { phase: "preservation", status: "done", progress: 100, info: "2/3 hashed" },
    { phase: "examination", status: "running", progress: Math.round((c.finished / Math.max(1, c.total)) * 100), info: `${c.finished}/${c.total} steps finished (${c.done} done), ${c.running} running`, counts: c },
    { phase: "analysis", status: "running", progress: 35, info: `round 1, ${agents.filter((a) => a.status === "running").length} agents` },
    reportingState(findings),
  ];
}

function questions(): Question[] {
  return [
    { id: "Q1", kind: "confirm_log_type", evidence_id: "E002", label: "CrowdStrike FDR export", text: "E002 looks like a CrowdStrike FDR export (62%). Is that right?", samples: ["timestamp,ComputerName,event_simpleName", "2026-12-02T10:03:12,WS01,ProcessRollup2"], guesses: [{ profile: "crowdstrike_fdr", score: 0.62 }, { profile: "generic_csv", score: 0.31 }], status: "open", answer: null, answered_utc: null, applied: false },
    { id: "Q2", kind: "timezone", evidence_id: "E002", label: "CrowdStrike FDR export", text: "Timestamps in E002 have no timezone. Which timezone are they in?", samples: ["2026-12-02 10:03:12", "2026-12-02 10:03:15"], guesses: [], status: "open", answer: null, answered_utc: null, applied: false },
    { id: "Q3", kind: "host", evidence_id: "E002", label: "CrowdStrike FDR export", text: "Which host does E002 come from?", samples: [], guesses: [], status: "answered", answer: "WS01", answered_utc: "2026-12-04T10:05:00.000Z", applied: true },
  ];
}

export function buildFixtureCases(): Record<string, FixtureCase> {
  const { rows: timeline, idByKey } = buildTimeline();
  const activity = buildActivity(idByKey);
  const evidence = evidenceItems();
  const { agents, trails } = deriveAgents(activity);
  // steps take their ids and outputs from the log, so both views agree
  const steps: Step[] = [];
  const startsByStep = new Map<string, number>();
  for (const r of activity) {
    if (r.kind === "step_started" && r.phase === "examination") startsByStep.set(r.action, r.seq);
  }
  for (const d of STEP_DEFS) {
    const { files, log_tail, ...rest } = d;
    const id = startsByStep.get(d.step_id) ?? 0;
    const fin = activity.find((r) => r.action_id === id && r.kind === "step_finished");
    const outputs = fin?.outputs ?? [];
    const meta = STEP_META[d.step_id] ?? [null, null];
    steps.push({
      ...rest, action_id: id, outputs, log_tail: log_tail ?? null,
      family: meta[0], tool_name: meta[1],
      raw_files: outputs.map((o) => o.path.replace(`${CASE_DIR_WIN}\\`, "").replace(/\\/g, "/")).filter((p) => p.startsWith("03_parsed/")),
      log: d.log_path, notes: [],
    });
  }

  const byId = new Map(timeline.map((r) => [r.event_id, r]));
  const findings: FindingDetail[] = FINDING_DEFS.map((f) => {
    const ids = f.keys.map((k) => idByKey.get(k) ?? Number(k.replace("#", "")));
    ids.forEach((id) => byId.get(id)?.cited_by.push(f.id));
    const cited: CitedEvent[] = ids.map((id) => {
      const r = byId.get(id);
      return r
        ? { event_id: id, ts_utc: r.ts_utc, host: r.host, user: r.user, artifact: r.artifact, event_type: r.event_type, message: r.message, raw_ref: r.raw_ref, source_file: r.source_file, exists: true }
        : { event_id: id, ts_utc: "", host: null, user: null, artifact: "", event_type: null, message: "", raw_ref: `missing:${id}`, exists: false };
    });
    return { id: f.id, title: f.title, severity: f.severity, status: f.status, agent: f.agent, mitre: f.mitre, event_ids: ids, summary: f.summary, reason: f.reason, confidence: f.severity === "high" ? "high" : "medium", recorded_ts: activity.find((r) => r.kind === "finding_recorded" && recordFindingKey(r) === findingKey(f.id))?.ts_start ?? null, cited_events: cited };
  });

  const qs = questions();
  const detail: CaseDetail = {
    id: FIXTURE_CASE_ID, status: "running", phase: "examination", started: iso(T0),
    evidence_count: evidence.length, finding_count: findings.length, event_count: timeline.length,
    run_id: RUN_ID, runs: [RUN_ID], has_activity_log: true, elapsed_s: Math.round((Date.parse(activity[activity.length - 1].ts_start) - T0) / 1000),
    brief: "Triage WS01 after an alert about credential dumping. Establish what the intruder did and how they persisted.",
    phases: phasesFor(steps, agents, findings),
    agents_active: agents.filter((a) => a.status === "running").length,
    tools_running: steps.filter((s) => s.status === "running").length,
    case_dir: CASE_DIR_WIN, last_seq: activity.length, open_questions: qs.filter((q) => q.status === "open").length,
    analysis: { state: "not_started", reason: null, fix: null },
    evidence_paths: ["D:\\evidence\\WS01-disk.E01"],
    settings_problem: null,
  };

  return {
    [FIXTURE_CASE_ID]: {
      detail, evidence, steps, agents, trails, findings, timeline, custody: custodyRecords(activity, evidence), questions: qs, activity,
      coverage: coverageOf(steps), detections: yaraDetections(timeline),
    },
    [LEGACY_CASE_ID]: emptyCase(LEGACY_CASE_ID, "idle"),
  };
}

/** A case with no activity log (it predates the console, or was just created). */
export function emptyCase(id: string, status: CaseDetail["status"] = "running"): FixtureCase {
  const phases: PhaseState[] = (["identification", "preservation", "examination", "analysis", "reporting"] as const).map(
    (phase) => ({ phase, status: "not_started", progress: 0, info: "" }),
  );
  return {
    detail: {
      id, status, phase: null, started: null, evidence_count: 0, finding_count: 0, event_count: 0,
      run_id: null, has_activity_log: false, elapsed_s: null, brief: "", phases,
      agents_active: 0, tools_running: 0, last_seq: 0, open_questions: 0,
    },
    evidence: [], steps: [], agents: [], trails: {}, findings: [], timeline: [], custody: [], questions: [], activity: [],
    coverage: { items: [] }, detections: [],
  };
}

/** One detection per yara timeline row, shaped like the server's /detections rows. */
function yaraDetections(timeline: TimelineRow[]): Detection[] {
  return timeline
    .filter((r) => r.artifact === "yara")
    .map((r, i) => {
      const m = /#sha256=([0-9a-f]{64})$/.exec(r.raw_ref);
      return {
        id: i + 1, rule_id: "yara:core:Synthetic_Dropper", rule_name: "Synthetic_Dropper", severity: "high", mitre: [],
        parser: "yara_scan", evidence_id: "E001", event_id: r.event_id, ts: r.ts_utc, object_path: "C:/Users/Public/upd.exe",
        message: r.message, raw_ref: r.raw_ref, file_sha256: m ? m[1] : null,
      };
    });
}
