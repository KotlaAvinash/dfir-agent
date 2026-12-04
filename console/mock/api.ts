// Pure request handler for the mock API: same endpoints and filtering rules as the console
// server contract (design §5.2), without any HTTP plumbing so it can be unit tested.
import type {
  ActivityPage,
  ActivityRecord,
  CaseSummary,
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

function timelinePage(c: FixtureCase, q: URLSearchParams): TimelinePage {
  const page = intParam(q.get("page"), 1, 1, Number.MAX_SAFE_INTEGER);
  const pageSize = intParam(q.get("page_size"), DEFAULT_PAGE_SIZE, 1, MAX_PAGE_SIZE);
  const from = q.get("from") ? Date.parse(q.get("from")!) : NaN;
  const to = q.get("to") ? Date.parse(q.get("to")!) : NaN;
  const host = q.get("host");
  const user = q.get("user");
  const artifact = q.get("artifact");
  const text = (q.get("q") ?? "").toLowerCase();
  const matching = c.timeline.filter((r) => {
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

/** The log records absolute output paths, so a path inside the case folder is accepted too. */
function insideCaseDir(p: string, caseDir: string | null | undefined): boolean {
  if (!caseDir || p.includes("\0")) return false;
  const dir = caseDir.replace(/\\/g, "/").replace(/\/+$/, "");
  const norm = p.replace(/\\/g, "/");
  return norm.startsWith(`${dir}/`) && !norm.split("/").includes("..");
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
  if (parts[0] !== "api" || parts[1] !== "cases") return null;
  const q = u.searchParams;

  if (parts.length === 2) {
    if (method === "GET") return json(200, Object.values(cases).map(summary));
    if (method === "POST") return createCase(cases, body);
    return json(405, { detail: "method not allowed" });
  }

  const id = decodeURIComponent(parts[2]);
  const c = Object.prototype.hasOwnProperty.call(cases, id) ? cases[id] : undefined;
  if (!c) return notFound("case");
  const rest = parts.slice(3).map(decodeURIComponent);

  if (method === "POST") {
    if (rest.length === 1 && rest[0] === "stop") {
      if (c.detail.status !== "running") return json(409, { detail: "no run in progress" });
      return json(200, { ok: true });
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
      return trail ? json(200, trailPage(trail, q)) : notFound("agent");
    }
    case "findings": {
      if (rest.length === 1) return json(200, c.findings.map(({ cited_events: _c, ...f }) => f));
      const f = c.findings.find((x) => x.id === rest[1]);
      return f ? json(200, f) : notFound("finding");
    }
    case "timeline": return json(200, timelinePage(c, q));
    case "custody": return json(200, c.custody);
    case "questions": return json(200, c.questions);
    case "files": {
      const path = q.get("path");
      if (!path || !(validRelativePath(path) || insideCaseDir(path, c.detail.case_dir))) return badRequest("invalid path");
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

function createCase(cases: Record<string, FixtureCase>, body: unknown): ApiResult {
  const b = (body ?? {}) as { case?: unknown; evidence_paths?: unknown; brief?: unknown };
  if (typeof b.case !== "string" || !CASE_ID_RE.test(b.case) || b.case.includes("..")) {
    return badRequest("invalid case id");
  }
  const paths = b.evidence_paths;
  if (!Array.isArray(paths) || paths.length === 0 || !paths.every((p) => typeof p === "string" && p.trim() !== "")) {
    return badRequest("evidence_paths must be a non-empty list of paths");
  }
  if (typeof b.brief !== "string") return badRequest("brief must be text");
  if (Object.prototype.hasOwnProperty.call(cases, b.case)) return json(409, { detail: "case already exists" });
  cases[b.case] = emptyCase(b.case);
  return json(201, { id: b.case, run_id: null });
}
