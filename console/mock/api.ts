// Pure request handler for the mock API: same endpoints and filtering rules as the console
// server contract (design §5.2), without any HTTP plumbing so it can be unit tested.
import type {
  ActivityPage,
  ActivityRecord,
  CaseSummary,
  PhaseLogFile,
  PhaseLogResponse,
  PhaseName,
  TimelinePage,
  TrailPage,
} from "../src/api/types";
import { emptyCase, type FixtureCase } from "./fixture-case";

export interface ApiResult {
  status: number;
  body: unknown;
  headers?: Record<string, string>;
}

const DEFAULT_ACTIVITY_LIMIT = 200;
const MAX_ACTIVITY_LIMIT = 1000;
const DEFAULT_PAGE_SIZE = 100;
const MAX_PAGE_SIZE = 500;
const TRAIL_PAGE = 50;
const CASE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

const json = (status: number, body: unknown): ApiResult => ({ status, body });
const notFound = (what: string) => json(404, { detail: `${what} not found` });
const badRequest = (detail: string) => json(400, { detail });

function intParam(v: string | null, def: number, min: number, max: number): number {
  if (v === null || v.trim() === "") return def;
  const n = Number.parseInt(v, 10);
  if (!Number.isFinite(n)) return def;
  return Math.min(max, Math.max(min, n));
}

function summary(c: FixtureCase): CaseSummary {
  const d = c.detail;
  return {
    id: d.id, status: d.status, phase: d.phase, started: d.started,
    evidence_count: d.evidence_count, finding_count: d.finding_count, event_count: d.event_count,
  };
}

/** Records strictly after `afterSeq`, in order (what an SSE stream resumes with). */
export function streamAfter(activity: ActivityRecord[], afterSeq: number): ActivityRecord[] {
  return activity.filter((r) => r.seq > afterSeq);
}

function activityPage(c: FixtureCase, q: URLSearchParams): ActivityPage {
  const after = intParam(q.get("after_seq"), 0, 0, Number.MAX_SAFE_INTEGER);
  const limit = intParam(q.get("limit"), DEFAULT_ACTIVITY_LIMIT, 1, MAX_ACTIVITY_LIMIT);
  const f = {
    phase: q.get("phase"), actor: q.get("actor"), evidence_id: q.get("evidence_id"),
    kind: q.get("kind"), status: q.get("status"), run_id: q.get("run_id"),
  };
  const matching = c.activity.filter(
    (r) =>
      (!f.phase || r.phase === f.phase) && (!f.actor || r.actor === f.actor) &&
      (!f.evidence_id || r.evidence_id === f.evidence_id) && (!f.kind || r.kind === f.kind) &&
      (!f.status || r.status === f.status) && (!f.run_id || r.run_id === f.run_id),
  );
  const rest = matching.filter((r) => r.seq > after);
  const records = rest.slice(0, limit);
  return {
    records,
    next_after_seq: rest.length > records.length ? records[records.length - 1].seq : null,
    total: matching.length,
  };
}

/** The family and parser (source tool) the server stores per event, for the fixture's artifacts. */
const ARTIFACT_META: Record<string, [string, string]> = {
  EVTX: ["eventlogs", "ez_evtxecmd"],
  Hayabusa: ["eventlogs", "hayabusa"],
  Prefetch: ["execution", "dissect_prefetch"],
  Registry: ["persistence", "ez_recmd"],
  MFT: ["filesystem", "ez_mftecmd"],
  yara: ["malware", "yara_scan"],
};
const familyOf = (artifact: string) => ARTIFACT_META[artifact]?.[0] ?? null;
const parserOf = (artifact: string) => ARTIFACT_META[artifact]?.[1] ?? null;

function facets(c: FixtureCase) {
  const uniq = (xs: (string | null)[]) => [...new Set(xs.filter((x): x is string => !!x))].sort();
  return {
    families: uniq(c.timeline.map((r) => familyOf(r.artifact))),
    parsers: uniq(c.timeline.map((r) => parserOf(r.artifact))),
    artifacts: uniq(c.timeline.map((r) => r.artifact)),
  };
}

function detectionPage(c: FixtureCase, q: URLSearchParams) {
  const page = intParam(q.get("page"), 1, 1, Number.MAX_SAFE_INTEGER);
  const pageSize = intParam(q.get("page_size"), DEFAULT_PAGE_SIZE, 1, MAX_PAGE_SIZE);
  const parser = q.get("parser");
  const matching = c.detections.filter((d) => !parser || d.parser === parser);
  const start = (page - 1) * pageSize;
  return { rows: matching.slice(start, start + pageSize), page, page_size: pageSize, total: matching.length };
}

function timelinePage(c: FixtureCase, q: URLSearchParams): TimelinePage {
  const page = intParam(q.get("page"), 1, 1, Number.MAX_SAFE_INTEGER);
  const pageSize = intParam(q.get("page_size"), DEFAULT_PAGE_SIZE, 1, MAX_PAGE_SIZE);
  const from = q.get("from") ? Date.parse(q.get("from")!) : NaN;
  const to = q.get("to") ? Date.parse(q.get("to")!) : NaN;
  const host = q.get("host");
  const user = q.get("user");
  const artifact = q.get("artifact");
  const text = (q.get("q") ?? "").toLowerCase();
  const family = q.get("family");
  const parser = q.get("parser");
  const hasTs = !["false", "0", "no", "off"].includes((q.get("has_ts") ?? "").trim().toLowerCase());
  const matching = c.timeline.filter((r) => {
    if (hasTs && !r.ts_utc) return false;
    if (family && familyOf(r.artifact) !== family) return false;
    if (parser && parserOf(r.artifact) !== parser) return false;
    const t = Date.parse(r.ts_utc);
    if (!Number.isNaN(from) && t < from) return false;
    if (!Number.isNaN(to) && t > to) return false;
    if (host && r.host !== host) return false;
    if (user && r.user !== user) return false;
    if (artifact && r.artifact !== artifact) return false;
    if (text) {
      const hay = [r.message, r.host, r.user, r.artifact, r.event_type, r.raw_ref].join("\n").toLowerCase();
      if (!hay.includes(text)) return false;
    }
    return true;
  });
  const start = (page - 1) * pageSize;
  return { rows: matching.slice(start, start + pageSize), page, page_size: pageSize, total: matching.length };
}

function trailPage(entries: FixtureCase["trails"][string], q: URLSearchParams): TrailPage {
  const after = intParam(q.get("after"), 0, 0, Number.MAX_SAFE_INTEGER);
  const rest = entries.filter((e) => e.index > after);
  const page = rest.slice(0, TRAIL_PAGE);
  return { entries: page, next_after: rest.length > page.length ? page[page.length - 1].index : null };
}

const PHASE_DIRS: Record<PhaseName, string> = {
  identification: "1-identification",
  preservation: "2-preservation",
  examination: "3-examination",
  analysis: "4-analysis",
  reporting: "5-reporting",
};

const oneLine = (s: string | null | undefined) => String(s ?? "").replace(/\s+/g, " ").trim();

/** One record as src/dfir/activity.py `_block` writes it to phase.log. */
function logBlock(r: ActivityRecord): string {
  const who = r.tool_version ? `${oneLine(r.actor)} ${oneLine(r.tool_version)}` : oneLine(r.actor);
  const dur = r.duration_s === null || r.duration_s === undefined ? "…" : `${Math.round(r.duration_s * 10) / 10}s`;
  const head =
    `[${r.ts_start} → ${r.ts_end ?? "…"} | ${dur}] ${r.phase} · ${who} · ${oneLine(r.action)} · ` +
    `${oneLine(r.evidence_id ?? "-")} · ${r.status}`;
  const parts = [head];
  if (r.command && r.command.length > 0) parts.push(`    command: ${r.command.join(" ")}`);
  if (r.message) parts.push(`    message: ${r.message}`);
  if (r.error) parts.push(`    error: ${r.error}`);
  return parts.join("\n") + "\n";
}

function phaseLog(c: FixtureCase, phase: string, q: URLSearchParams): ApiResult {
  if (!Object.prototype.hasOwnProperty.call(PHASE_DIRS, phase)) return notFound("phase");
  const name = phase as PhaseName;
  const text = c.activity.filter((r) => r.phase === name).map(logBlock).join("");
  const size = text.length;
  const asked = q.get("offset");
  const offset = asked === null ? 0 : intParam(asked, 0, 0, size);
  const path = `logs/${PHASE_DIRS[name]}/phase.log`;
  const files: PhaseLogFile[] = size > 0 ? [{ path, name: "phase.log", size_bytes: size, kind: "phase_log" }] : [];
  const body: PhaseLogResponse = {
    phase: name,
    files,
    log: { path, size, offset, next_offset: size, text: text.slice(offset), truncated: false },
  };
  return json(200, body);
}

function validRelativePath(p: string): boolean {
  if (!p || p.includes("\0")) return false;
  if (p.startsWith("/") || p.startsWith("\\") || /^[A-Za-z]:/.test(p)) return false;
  return !p.split(/[\\/]+/).includes("..");
}

/**
 * Handle one API request. Returns null when the URL is not part of the API
 * (the caller then falls through to the normal dev server).
 * `cases` is mutated only by POST /api/cases.
 */
export function handleApi(
  cases: Record<string, FixtureCase>,
  method: string,
  url: string,
  body?: unknown,
): ApiResult | null {
  const u = new URL(url, "http://mock.local");
  const parts = u.pathname.split("/").filter(Boolean);
  if (parts[0] === "api" && parts[1] === "keys") return keysApi(method, parts.slice(2), body);
  if (parts[0] !== "api" || parts[1] !== "cases") return null;
  const q = u.searchParams;

  if (parts.length === 2) {
    if (method === "GET") return json(200, Object.values(cases).map(summary));
    if (method === "POST") return createCase(cases, body);
    return json(405, { detail: "method not allowed" });
  }

  let id: string;
  let rest: string[];
  try {
    id = decodeURIComponent(parts[2]);
    rest = parts.slice(3).map((p) => decodeURIComponent(p));
  } catch {
    return badRequest("malformed percent-encoding in the path");
  }
  const c = Object.prototype.hasOwnProperty.call(cases, id) ? cases[id] : undefined;
  if (!c) return notFound("case");

  if (method === "POST") {
    if (rest.length === 1 && rest[0] === "stop") {
      if (c.detail.status !== "running") return json(409, { detail: "no run in progress" });
      return json(200, { ok: true });
    }
    if (rest.length === 1 && rest[0] === "open") {
      const b = (body ?? {}) as { tool?: unknown; path?: unknown };
      if (typeof b.tool !== "string" || typeof b.path !== "string") return badRequest("tool and path must be text");
      if (b.tool !== "TimelineExplorer") return json(403, { detail: `'${b.tool}' is not an allowed GUI tool` });
      if (!validRelativePath(b.path)) return badRequest("invalid path");
      // the mock never launches anything: it answers like a machine without the tool
      return json(409, { detail: "TimelineExplorer is unavailable: not installed (mock server)" });
    }
    if (rest.length === 3 && rest[0] === "questions" && rest[2] === "answer") {
      const qn = c.questions.find((x) => x.id === rest[1]);
      if (!qn) return notFound("question");
      const v = (body ?? {}) as { value?: unknown };
      if (typeof v.value !== "string" || !v.value.trim()) return badRequest("value must be text");
      const shown = qn.kind === "archive" ? "(password given)" : v.value.trim();
      qn.status = "answered";
      qn.answer = shown;
      c.detail.open_questions = c.questions.filter((x) => x.status === "open").length;
      return json(200, { ok: true, id: qn.id, kind: qn.kind, answer: shown, status: qn.status });
    }
    return json(405, { detail: "method not allowed" });
  }
  if (method !== "GET") return json(405, { detail: "method not allowed" });

  switch (rest[0]) {
    case undefined: return json(200, c.detail);
    case "activity": return json(200, activityPage(c, q));
    case "evidence": return json(200, c.evidence);
    case "steps": return json(200, c.steps);
    case "agents": {
      if (rest.length === 1) return json(200, c.agents);
      if (rest[2] !== "trail") return null;
      const trail = Object.prototype.hasOwnProperty.call(c.trails, rest[1]) ? c.trails[rest[1]] : undefined;
      // like the server: a run_id picks that run's trail; the fixture has one run per agent
      const runId = q.get("run_id");
      if (runId && !c.agents.some((a) => a.name === rest[1] && a.run_id === runId)) return notFound("agent");
      return trail ? json(200, trailPage(trail, q)) : notFound("agent");
    }
    case "findings": {
      if (rest.length === 1) return json(200, c.findings.map(({ cited_events: _c, ...f }) => f));
      const f = c.findings.find((x) => x.id === rest[1]);
      return f ? json(200, f) : notFound("finding");
    }
    case "phase-logs": return rest.length === 2 ? phaseLog(c, rest[1], q) : null;
    case "timeline":
      if (rest.length === 2 && rest[1] === "facets") return json(200, facets(c));
      return rest.length === 1 ? json(200, timelinePage(c, q)) : null;
    case "coverage": return json(200, c.coverage);
    case "detections": return json(200, detectionPage(c, q));
    case "custody": return json(200, c.custody);
    case "questions": return json(200, c.questions);
    case "files": {
      const path = q.get("path");
      if (!path || !validRelativePath(path)) return badRequest("invalid path");
      const name = path.split(/[\\/]/).pop() ?? "file";
      return {
        status: 200,
        body: `mock content of ${path}\n`,
        headers: {
          "Content-Type": "application/octet-stream",
          "Content-Disposition": `attachment; filename="${name.replace(/[^\w.-]/g, "_")}"`,
          "X-Content-Type-Options": "nosniff",
        },
      };
    }
    default: return null;
  }
}

/** Providers the mock pretends models.yaml names; only presence and source are kept, never a value. */
const mockKeys: Record<string, { present: boolean; source: string | null }> = {
  anthropic: { present: false, source: null },
};

function keysApi(method: string, rest: string[], body: unknown): ApiResult {
  if (rest.length !== 1) return notFound("endpoint");
  const name = rest[0];
  if (name === "status") {
    if (method !== "GET") return json(405, { detail: "method not allowed" });
    return json(200, { providers: Object.entries(mockKeys).map(([n, s]) => ({ name: n, ...s })) });
  }
  if (!Object.prototype.hasOwnProperty.call(mockKeys, name)) return json(404, { detail: "unknown provider (not in models.yaml)" });
  if (method === "DELETE") {
    mockKeys[name] = { present: false, source: null };
    return json(200, { ok: true });
  }
  if (method !== "POST") return json(405, { detail: "method not allowed" });
  const v = (body ?? {}) as { value?: unknown };
  if (typeof v.value !== "string" || !v.value.trim()) return badRequest('body must be {"value": "<key>"}');
  mockKeys[name] = { present: true, source: "credential store (mock)" }; // the value itself is dropped
  return json(200, { ok: true });
}

function createCase(cases: Record<string, FixtureCase>, body: unknown): ApiResult {
  const b = (body ?? {}) as { case?: unknown; evidence_paths?: unknown; brief?: unknown; resume?: unknown };
  if (typeof b.case !== "string" || !CASE_ID_RE.test(b.case) || b.case.includes("..")) {
    return badRequest("invalid case id");
  }
  const paths = b.evidence_paths;
  if (!Array.isArray(paths) || paths.length === 0 || !paths.every((p) => typeof p === "string" && p.trim() !== "")) {
    return badRequest("evidence_paths must be a non-empty list of paths");
  }
  if (typeof b.brief !== "string") return badRequest("brief must be text");
  if (Object.prototype.hasOwnProperty.call(cases, b.case)) {
    if (b.resume !== true) return json(409, { detail: "case already exists" });
    if (cases[b.case].detail.status === "running") return json(409, { detail: "case is busy: a run is in progress" });
    return json(201, { id: b.case, run_id: null });
  }
  cases[b.case] = emptyCase(b.case);
  return json(201, { id: b.case, run_id: null });
}
