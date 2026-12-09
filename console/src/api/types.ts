// API contract for the analyst console (design §5.1–5.2). Fields mirror what the Python side
// writes: logs/activity.jsonl records (src/dfir/activity.py), the manifest (EvidenceItem in
// src/dfir/intake/manifest.py) and Plan E log sources / questions.

export type PhaseName =
  | "identification"
  | "preservation"
  | "examination"
  | "analysis"
  | "reporting";

/** `system` is used for deps/config records that belong to no phase. */
export type ActivityPhase = PhaseName | "system";

export const PHASES: readonly PhaseName[] = [
  "identification",
  "preservation",
  "examination",
  "analysis",
  "reporting",
];

export type PhaseStatus = "not_started" | "running" | "done" | "failed" | "interrupted";

export interface PhaseState {
  phase: PhaseName;
  status: PhaseStatus;
  /** 0..100 */
  progress: number;
  /** One-line summary shown on the phase card, e.g. "7/12 steps · 4 tools". */
  info: string;
  /** Examination only: the numbers behind `info` (server's step_counts, A7). */
  counts?: StepCounts;
}

/** The one definition of step counts (server `derive.step_counts`). */
export interface StepCounts {
  total: number;
  /** Any final status: done, partial, failed, skipped, interrupted. */
  finished: number;
  /** done or partial. */
  done: number;
  running: number;
}

export type AnalysisState = "ran" | "skipped" | "failed" | "not_started";

/** The run's AI analysis status (A2); never carries a key, only fixed text and redacted errors. */
export interface AnalysisStatus {
  state: AnalysisState;
  reason: string | null;
  fix: string | null;
}

export type ActivityKind =
  | "phase_started"
  | "phase_finished"
  | "step_started"
  | "step_finished"
  | "agent_started"
  | "agent_step"
  | "agent_tool_call"
  | "finding_recorded"
  | "finding_verified"
  | "artifact_written"
  | "stage_failed"
  | "case_opened"
  | "run_started"
  | "run_finished"
  // written by the log itself when a run died without a finish record
  | "interrupted";

export type ActivityStatus =
  | "started"
  | "done"
  | "partial"
  | "failed"
  | "skipped"
  | "interrupted";

export interface ActivityInput {
  path: string;
  evidence_id?: string | null;
  sha256?: string | null;
}

export interface OutputFile {
  path: string;
  folder: string | null;
  file: string | null;
  format: string;
  size_bytes: number | null;
  sha256: string | null;
  md5?: string | null;
  rows: number | null;
  /** Inventory fallback: the format was guessed from the extension. */
  undeclared?: boolean;
  /** The file keeps changing after this record, so size/hash are as of this record. */
  point_in_time?: boolean;
}

export interface ActivityRecord {
  seq: number;
  /** seq of the start record of this action (equal to `seq` on a start record). */
  action_id: number;
  run_id: string;
  ts_start: string;
  ts_end: string | null;
  duration_s: number | null;
  phase: ActivityPhase;
  kind: ActivityKind;
  actor: string;
  action: string;
  evidence_id: string | null;
  tool: string | null;
  tool_version: string | null;
  command: string[] | null;
  inputs: ActivityInput[] | null;
  outputs: OutputFile[];
  status: ActivityStatus;
  message: string | null;
  error: string | null;
  details: Record<string, unknown> | null;
}

export interface ActivityPage {
  records: ActivityRecord[];
  /** Pass as `after_seq` for the next page; null on the last page. */
  next_after_seq: number | null;
  /** Number of records matching the filters. */
  total: number;
}

export interface ActivityParams {
  after_seq?: number;
  phase?: ActivityPhase;
  actor?: string;
  evidence_id?: string;
  kind?: ActivityKind;
  status?: ActivityStatus;
  run_id?: string;
  limit?: number;
}

export type RunStatus = "running" | "done" | "failed" | "stopped" | "idle";

export interface CaseSummary {
  id: string;
  status: RunStatus;
  /** Phase the latest run is in (or ended in); null when nothing ran. */
  phase: PhaseName | null;
  started: string | null;
  evidence_count: number;
  finding_count: number;
  event_count: number;
  /** The latest run's AI analysis status (A2); absent on older servers. */
  analysis?: AnalysisStatus;
}

export interface CaseDetail extends CaseSummary {
  /** Evidence paths the latest run was started with (what Resume posts again). */
  evidence_paths?: string[];
  /** Set when the console's settings.yaml could not be loaded (defaults used). */
  settings_problem?: string | null;
  run_id: string | null;
  /** Every run id of the case, newest first (Plan B). Absent on older servers. */
  runs?: string[];
  /** False for cases that predate the console: no logs/activity.jsonl. */
  has_activity_log: boolean;
  elapsed_s: number | null;
  brief: string;
  phases: PhaseState[];
  agents_active: number;
  tools_running: number;
  last_seq: number;
  /** Count of questions still open (Plan E). */
  open_questions: number;
  /**
   * Absolute path of the case folder. Plan B provides it; REQUIRED for downloads (the files route
   * takes case-relative paths, derived from this) and used in `dfir answer` commands.
   */
  case_dir?: string | null;
  /** Analysis hypotheses once the agent team records them (later milestone); absent today. */
  hypotheses?: Hypothesis[];
}

export interface Hypothesis {
  id: string;
  text: string;
  status: string;
  agent: string | null;
}

/** As written by the manifest; progress through the phases is derived from the activity log. */
export type EvidenceStatus =
  | "pending"
  | "unsupported"
  | "encrypted"
  | "attached"
  | "merged"
  | "listed"
  | "unpacked"
  | "missing";

export interface PhaseLogFile {
  path: string;
  name: string;
  size_bytes: number;
  kind: "phase_log" | "phase_jsonl" | "tool_log" | "agent_log";
}

export interface PhaseLogChunk {
  path: string;
  size: number;
  offset: number;
  next_offset: number;
  text: string;
  truncated: boolean;
}

export interface PhaseLogResponse {
  phase: PhaseName;
  files: PhaseLogFile[];
  log: PhaseLogChunk;
}

export type LogStatus = "identified" | "tentative" | "unknown";

export interface EvidenceItem {
  evidence_id: string;
  path: string;
  segments: string[];
  kind: string;
  encrypted: boolean;
  size: number;
  mtime_ns: number;
  sha256: string | null;
  md5: string | null;
  playbook: string | null;
  status: EvidenceStatus;
  notes: string[];
  label: string | null;
  host: string | null;
  os: string | null;
  filesystems: string[];
  probed: boolean;
  // Plan E (loose logs and log sources)
  log_type?: string | null;
  log_status?: LogStatus | null;
  log_score?: number | null;
  members?: string[];
  acquisition_match?: string | { log?: string; verified?: boolean; detail?: string } | null;
  /** Derived from the item's examination steps (A3); absent on older servers. */
  processing?: ProcessingStatus;
}

export type ProcessingStatus = "parsed" | "parsed_with_limitations" | "failed" | "not_started";

export type StepStatus = "queued" | "running" | "done" | "failed" | "skipped" | "interrupted";

export interface Step {
  step_id: string;
  /** seq of the step_started record. */
  action_id: number;
  tool: string;
  tool_version: string | null;
  action: string;
  evidence_id: string | null;
  status: StepStatus;
  rows: number | null;
  elapsed_s: number | null;
  timeout_s: number | null;
  command: string[];
  outputs: OutputFile[];
  /** Case-relative or absolute path of the tool's own log (logs/3-examination/tools/…). */
  log_path: string | null;
  log_tail: string | null;
  error: string | null;
  worker_slot: number | null;
  /** Console grouping (eventlogs, execution, ... malware); null = other. Absent on older servers. */
  family?: string | null;
  /** Catalog / registry tool name (PECmd, capa, yara); null when the step is not a registry tool. */
  tool_name?: string | null;
  /** Case-relative raw output files under 03_parsed/. */
  raw_files?: string[];
  /** Case-relative tool log (same as log_path). */
  log?: string | null;
  notes?: string[];
  /** The engine the step reported ("ez", "dissect-fallback"); null when it reported none. */
  engine?: string | null;
}

export type CoverageState = "parsed" | "no_records" | "not_parsed" | "missing" | "failed" | "engine_dissect";

export interface CoverageArtifact {
  key: string;
  family: string;
  tool: string;
  engine: string;
  found: number;
  parsed_rows: number;
  step_id: string | null;
  step_status: string | null;
  state: CoverageState;
}

export interface CoverageItem {
  evidence_id: string;
  label: string;
  artifacts: CoverageArtifact[];
}

export interface Coverage {
  items: CoverageItem[];
}

export interface TimelineFacets {
  families: string[];
  parsers: string[];
  artifacts: string[];
}

export interface Detection {
  id: number;
  rule_id: string | null;
  rule_name: string | null;
  severity: string | null;
  mitre: string[];
  parser: string | null;
  evidence_id: string | null;
  event_id: number | null;
  ts: string | null;
  object_path: string | null;
  message: string | null;
  raw_ref?: string | null;
  /** The matched file's sha256 (from a yara_scan raw_ref), else null. */
  file_sha256?: string | null;
}

export interface DetectionParams {
  parser?: string;
  page?: number;
  page_size?: number;
}

export interface DetectionPage {
  rows: Detection[];
  page: number;
  page_size: number;
  total: number;
}

export interface AnswerResponse {
  ok: boolean;
  id: string;
  kind: string;
  answer: string | null;
  status: string;
}

export interface KeyProviderStatus {
  name: string;
  present: boolean;
  /** Where the key comes from (credential store, environment ...); never any part of the key. */
  source: string | null;
}

export interface KeyStatus {
  providers: KeyProviderStatus[];
}

export type AgentStatus = "queued" | "running" | "done" | "failed" | "stopped";

export interface Agent {
  name: string;
  role: string;
  model: string | null;
  status: AgentStatus;
  run_id: string | null;
  /** Latest message from the agent's activity records. */
  current_action: string | null;
  steps_used: number;
  step_budget: number | null;
  log_path: string | null;
}

export type TrailKind = "thought" | "tool_call" | "tool_result" | "finding" | "note";

export interface TrailEntry {
  index: number;
  ts: string;
  step: number;
  kind: TrailKind;
  text: string;
  tool: string | null;
  args: Record<string, unknown> | null;
  is_error: boolean;
}

export interface TrailPage {
  entries: TrailEntry[];
  /** Pass as `after` for the next page; null at the end. */
  next_after: number | null;
}

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type FindingStatus = "draft" | "verified" | "rejected";

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  status: FindingStatus;
  agent: string;
  /** MITRE ATT&CK technique ids, e.g. T1547.001. */
  mitre: string[];
  event_ids: number[];
  summary: string;
  /** Why the verifier rejected it (or what is missing). */
  reason: string | null;
  recorded_ts: string | null;
  /** The agent's own confidence (the findings table stores low/medium/high text). */
  confidence?: string | null;
  /** Set when another agent or the verifier disputes the finding; absent when nobody does. */
  contested?: boolean;
}

export interface CitedEvent {
  event_id: number;
  ts_utc: string;
  host: string | null;
  user: string | null;
  artifact: string;
  event_type: string | null;
  message: string;
  raw_ref: string;
  /** Case-relative file the event was parsed from (events.source_file); absent for older cases. */
  source_file?: string | null;
  /** False when the verifier could not find this id in the case database. */
  exists: boolean;
}

export interface FindingDetail extends Finding {
  cited_events: CitedEvent[];
}

export interface TimelineRow {
  event_id: number;
  ts_utc: string;
  host: string | null;
  user: string | null;
  artifact: string;
  event_type: string | null;
  message: string;
  raw_ref: string;
  /** Case-relative file the event was parsed from (events.source_file); absent for older cases. */
  source_file?: string | null;
  /** Ids of the findings that cite this event. */
  cited_by: string[];
}

export interface TimelineParams {
  from?: string;
  to?: string;
  host?: string;
  user?: string;
  artifact?: string;
  q?: string;
  family?: string;
  /** Source tool (events.parser). */
  parser?: string;
  /** True (the server's default) hides events without a timestamp (A6). */
  has_ts?: boolean;
  page?: number;
  page_size?: number;
}

export interface TimelinePage {
  rows: TimelineRow[];
  page: number;
  page_size: number;
  total: number;
}

export interface CustodyRecord {
  ts: string;
  event: string;
  evidence_id: string | null;
  detail: string;
  sha256: string | null;
  md5: string | null;
  activity_seq: number | null;
  /** Run that wrote the record, when the server can tell (the run filter uses it). */
  run_id?: string | null;
}

export type QuestionKind =
  | "log_type"
  | "confirm_log_type"
  | "timezone"
  | "year"
  | "host"
  | "archive"
  | "summary";

export interface QuestionGuess {
  profile: string;
  score: number;
}

/** Plan E state shape (`_system/state/questions.json`). */
export interface Question {
  id: string;
  kind: QuestionKind;
  evidence_id: string | null;
  label: string | null;
  text: string;
  samples: string[];
  guesses: QuestionGuess[];
  status: "open" | "answered";
  answer: string | null;
  answered_utc: string | null;
  applied: boolean;
}

export interface CreateCaseRequest {
  case: string;
  evidence_paths: string[];
  brief: string;
}

export interface CreateCaseResponse {
  id: string;
  run_id: string | null;
}

export type ConnectionState = "connected" | "reconnecting" | "closed";
