import { describe, expect, it } from "vitest";
import { handleApi, streamAfter } from "../mock/api";
import { buildFixtureCases, FIXTURE_CASE_ID, LEGACY_CASE_ID } from "../mock/fixture-case";
import type {
  ActivityPage,
  CaseDetail,
  CaseSummary,
  EvidenceItem,
  FindingDetail,
  Finding,
  Agent,
  PhaseLogResponse,
  Question,
  Step,
  TimelinePage,
} from "./api/types";

const cases = buildFixtureCases();

function get<T>(path: string): { status: number; body: T } {
  const r = handleApi(cases, "GET", path);
  if (!r) throw new Error(`no route for ${path}`);
  return r as { status: number; body: T };
}

const base = `/api/cases/${FIXTURE_CASE_ID}`;

describe("fixture case", () => {
  it("has the prototype's shape", () => {
    const ev = get<EvidenceItem[]>(`${base}/evidence`).body;
    expect(ev).toHaveLength(3);
    expect(ev.some((e) => e.encrypted && e.kind === "vhdx" && e.status === "encrypted")).toBe(true);
    expect(ev.some((e) => e.log_type && e.log_status)).toBe(true);
    expect(get<Step[]>(`${base}/steps`).body.length).toBeGreaterThanOrEqual(11);
    expect(get<Agent[]>(`${base}/agents`).body).toHaveLength(5);
    const findings = get<Finding[]>(`${base}/findings`).body;
    expect(findings).toHaveLength(6);
    expect(get<Question[]>(`${base}/questions`).body.filter((q) => q.status === "open")).toHaveLength(2);
  });

  it("has about 400 contiguous activity records with md5 on outputs", () => {
    const c = cases[FIXTURE_CASE_ID];
    expect(c.activity.length).toBeGreaterThanOrEqual(380);
    expect(c.activity.length).toBeLessThanOrEqual(450);
    c.activity.forEach((r, i) => expect(r.seq).toBe(i + 1));
    const withOutputs = c.activity.find((r) => r.outputs.length > 0)!;
    expect(withOutputs.outputs[0].md5).toMatch(/^[0-9a-f]{32}$/);
    expect(withOutputs.outputs[0].sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it("is self-consistent: step timings and reporting phase match the log", () => {
    const c = cases[FIXTURE_CASE_ID];
    for (const step of c.steps.filter((x) => x.status === "failed")) {
      const fin = c.activity.find((r) => r.action_id === step.action_id && r.kind === "step_finished");
      expect(fin?.duration_s).toBe(step.elapsed_s);
      expect(step.error ?? "").not.toMatch(/timeout/i);
    }
    for (const step of c.steps) {
      const tail = step.log_tail ?? "";
      if (/timeout/i.test(tail)) expect(step.error ?? "").toMatch(/timeout/i);
      if (step.status === "failed") expect(tail).toMatch(/exit(ed)?.*code 1/i);
    }
    const reportingLogged = c.activity.some((r) => r.phase === "reporting" && r.kind === "finding_verified");
    const reporting = c.detail.phases.find((p) => p.phase === "reporting")!;
    expect(reportingLogged).toBe(true);
    expect(reporting.status).toBe("running");
    expect(reporting.progress).toBeGreaterThan(0);
  });

  it("is synthetic: no real-looking host paths outside the case", () => {
    const text = JSON.stringify(cases[FIXTURE_CASE_ID].activity);
    expect(text).not.toMatch(/F:\\\\dfir/i);
  });
});

describe("cases endpoints", () => {
  it("lists the live case and a legacy case with no activity log", () => {
    const list = get<CaseSummary[]>("/api/cases").body;
    expect(list.map((c) => c.id)).toEqual([FIXTURE_CASE_ID, LEGACY_CASE_ID]);
    const detail = get<CaseDetail>(`/api/cases/${LEGACY_CASE_ID}`).body;
    expect(detail.has_activity_log).toBe(false);
    expect(detail.phases.every((p) => p.status === "not_started")).toBe(true);
    expect(get<ActivityPage>(`/api/cases/${LEGACY_CASE_ID}/activity`).body.records).toEqual([]);
  });

  it("returns derived phase states for the live case", () => {
    const d = get<CaseDetail>(base).body;
    expect(d.phases.map((p) => p.phase)).toEqual([
      "identification",
      "preservation",
      "examination",
      "analysis",
      "reporting",
    ]);
    expect(d.phases[2].status).toBe("running");
    expect(d.open_questions).toBe(2);
    expect(d.last_seq).toBe(cases[FIXTURE_CASE_ID].activity.length);
  });

  it("404s an unknown case or finding", () => {
    expect(get("/api/cases/nope").status).toBe(404);
    expect(get(`${base}/findings/F99`).status).toBe(404);
  });

  it("returns routes that are not part of the contract as null", () => {
    expect(handleApi(cases, "GET", "/api/other")).toBeNull();
    expect(handleApi(cases, "GET", "/index.html")).toBeNull();
  });
});

describe("activity paging and filters", () => {
  it("pages by after_seq with a stable cursor and no gaps", () => {
    const seen: number[] = [];
    let after: number | null = 0;
    let guard = 0;
    while (after !== null && guard++ < 50) {
      const page: ActivityPage = get<ActivityPage>(`${base}/activity?after_seq=${after}&limit=100`).body;
      expect(page.records.length).toBeLessThanOrEqual(100);
      expect(page.total).toBe(cases[FIXTURE_CASE_ID].activity.length);
      seen.push(...page.records.map((r) => r.seq));
      after = page.next_after_seq;
    }
    expect(seen).toEqual(cases[FIXTURE_CASE_ID].activity.map((r) => r.seq));
  });

  it("caps limit at 1000 and defaults to a page", () => {
    const page = get<ActivityPage>(`${base}/activity?limit=999999`).body;
    expect(page.records.length).toBeLessThanOrEqual(1000);
    const def = get<ActivityPage>(`${base}/activity`).body;
    expect(def.records.length).toBeLessThanOrEqual(200);
  });

  it("filters by phase, actor, evidence_id, kind and status, combined", () => {
    const exam = get<ActivityPage>(`${base}/activity?phase=examination&limit=1000`).body;
    expect(exam.total).toBeGreaterThan(0);
    expect(exam.records.every((r) => r.phase === "examination")).toBe(true);

    const actor = get<ActivityPage>(`${base}/activity?actor=tool:hayabusa&limit=1000`).body;
    expect(actor.total).toBeGreaterThan(0);
    expect(actor.records.every((r) => r.actor === "tool:hayabusa")).toBe(true);

    const ev = get<ActivityPage>(`${base}/activity?evidence_id=E001&limit=1000`).body;
    expect(ev.records.every((r) => r.evidence_id === "E001")).toBe(true);

    const failed = get<ActivityPage>(`${base}/activity?status=failed&limit=1000`).body;
    expect(failed.total).toBeGreaterThan(0);
    expect(failed.records.every((r) => r.status === "failed")).toBe(true);

    const both = get<ActivityPage>(
      `${base}/activity?phase=examination&kind=step_finished&evidence_id=E001&limit=1000`,
    ).body;
    expect(both.records.every((r) => r.phase === "examination" && r.kind === "step_finished" && r.evidence_id === "E001")).toBe(true);
    expect(both.total).toBeLessThan(exam.total);
  });

  it("filter totals are independent of the page size", () => {
    const a = get<ActivityPage>(`${base}/activity?phase=analysis&limit=5`).body;
    const b = get<ActivityPage>(`${base}/activity?phase=analysis&limit=1000`).body;
    expect(a.total).toBe(b.total);
    expect(a.next_after_seq).not.toBeNull();
    expect(b.next_after_seq).toBeNull();
  });
});

describe("timeline paging and filters", () => {
  it("serves pages of at most 500 rows with total and sorted by time", () => {
    const p1 = get<TimelinePage>(`${base}/timeline?page=1&page_size=500`).body;
    expect(p1.rows.length).toBeLessThanOrEqual(500);
    expect(p1.total).toBeGreaterThan(500);
    const over = get<TimelinePage>(`${base}/timeline?page_size=100000`).body;
    expect(over.page_size).toBe(500);
    expect(over.rows.length).toBeLessThanOrEqual(500);
    const times = p1.rows.map((r) => r.ts_utc);
    expect([...times].sort()).toEqual(times);
    const p2 = get<TimelinePage>(`${base}/timeline?page=2&page_size=500`).body;
    expect(p2.page).toBe(2);
    expect(p2.rows[0].event_id).not.toBe(p1.rows[0].event_id);
    expect(p2.rows[0].ts_utc >= p1.rows[p1.rows.length - 1].ts_utc).toBe(true);
  });

  it("filters by host, user, artifact, text and time range", () => {
    const host = get<TimelinePage>(`${base}/timeline?host=WS01&page_size=500`).body;
    expect(host.total).toBeGreaterThan(0);
    expect(host.rows.every((r) => r.host === "WS01")).toBe(true);

    const user = get<TimelinePage>(`${base}/timeline?user=alice&page_size=500`).body;
    expect(user.rows.every((r) => r.user === "alice")).toBe(true);

    const art = get<TimelinePage>(`${base}/timeline?artifact=Prefetch&page_size=500`).body;
    expect(art.total).toBeGreaterThan(0);
    expect(art.rows.every((r) => r.artifact === "Prefetch")).toBe(true);

    const q = get<TimelinePage>(`${base}/timeline?q=procdump&page_size=500`).body;
    expect(q.total).toBeGreaterThan(0);
    expect(q.rows.every((r) => JSON.stringify(r).toLowerCase().includes("procdump"))).toBe(true);

    const all = get<TimelinePage>(`${base}/timeline?page_size=500`).body;
    const mid = all.rows[100].ts_utc;
    const ranged = get<TimelinePage>(`${base}/timeline?from=${encodeURIComponent(mid)}&page_size=500`).body;
    expect(ranged.rows.every((r) => r.ts_utc >= mid)).toBe(true);
    expect(ranged.total).toBeLessThan(all.total);
    const upto = get<TimelinePage>(`${base}/timeline?to=${encodeURIComponent(mid)}&page_size=500`).body;
    expect(upto.rows.every((r) => r.ts_utc <= mid)).toBe(true);
  });

  it("marks cited events with the findings that cite them", () => {
    const findings = get<Finding[]>(`${base}/findings`).body;
    const f = findings.find((x) => x.event_ids.length > 0)!;
    const all = get<TimelinePage>(`${base}/timeline?page_size=500&page=1`).body;
    // find the cited event over all pages
    let hit = all.rows.find((r) => r.event_id === f.event_ids[0]);
    for (let p = 2; !hit && p <= Math.ceil(all.total / 500); p++) {
      hit = get<TimelinePage>(`${base}/timeline?page_size=500&page=${p}`).body.rows.find(
        (r) => r.event_id === f.event_ids[0],
      );
    }
    expect(hit?.cited_by).toContain(f.id);
  });
});

describe("findings", () => {
  it("returns a finding with its cited rows", () => {
    const f = get<Finding[]>(`${base}/findings`).body[0];
    const d = get<FindingDetail>(`${base}/findings/${f.id}`).body;
    expect(d.cited_events.map((e) => e.event_id)).toEqual(f.event_ids);
    expect(d.cited_events.every((e) => e.raw_ref.length > 0)).toBe(true);
  });
});

describe("agents trail, custody, files", () => {
  it("pages an agent trail", () => {
    const agents = get<Agent[]>(`${base}/agents`).body;
    const lead = agents[0];
    const p = get<{ entries: { index: number }[]; next_after: number | null }>(
      `${base}/agents/${encodeURIComponent(lead.name)}/trail`,
    ).body;
    expect(p.entries.length).toBeGreaterThan(0);
    expect(get(`${base}/agents/nobody/trail`).status).toBe(404);
  });

  it("honours run_id on a trail like the server", () => {
    const lead = get<Agent[]>(`${base}/agents`).body.find((a) => a.run_id)!;
    const url = `${base}/agents/${encodeURIComponent(lead.name)}/trail`;
    expect(get(`${url}?run_id=${encodeURIComponent(lead.run_id!)}`).status).toBe(200);
    expect(get(`${url}?run_id=other-run`).status).toBe(404);
  });

  it("serves custody and an attachment-only file route", () => {
    const cust = get<unknown[]>(`${base}/custody`).body;
    expect(cust.length).toBeGreaterThan(3);
    const f = handleApi(cases, "GET", `${base}/files?path=report.md`)!;
    expect(f.status).toBe(200);
    expect(f.headers?.["Content-Disposition"]).toMatch(/^attachment/);
    expect(handleApi(cases, "GET", `${base}/files?path=..%2F..%2Fsecret`)!.status).toBe(400);
    expect(handleApi(cases, "GET", `${base}/files`)!.status).toBe(400);
    expect(handleApi(cases, "GET", `${base}/files?path=C%3A%2Fcases%2Fhackathon-01%2Freport.md`)!.status).toBe(400);
  });
});

describe("create and stop", () => {
  it("validates POST /api/cases like the CLI", () => {
    const bad = handleApi(cases, "POST", "/api/cases", { case: "../x", evidence_paths: [], brief: "" })!;
    expect(bad.status).toBe(400);
    const ok = handleApi(cases, "POST", "/api/cases", {
      case: "fresh-case",
      evidence_paths: ["D:/evidence/a.E01"],
      brief: "triage",
    })!;
    expect(ok.status).toBe(201);
    expect((ok.body as { id: string }).id).toBe("fresh-case");
  });

  it("stop on the live case reports ok", () => {
    expect(handleApi(cases, "POST", `${base}/stop`)!.status).toBe(200);
    expect(handleApi(cases, "POST", "/api/cases/nope/stop")!.status).toBe(404);
  });

  it("answers 409 for an existing case unless resume is set", () => {
    const body = { case: "legacy-case", evidence_paths: ["D:/evidence/a.E01"], brief: "" };
    expect(handleApi(cases, "POST", "/api/cases", body)!.status).toBe(409);
    expect(handleApi(cases, "POST", "/api/cases", { ...body, resume: true })!.status).toBe(201);
    expect(handleApi(cases, "POST", "/api/cases", { ...body, case: FIXTURE_CASE_ID, resume: true })!.status).toBe(409);
  });
});

describe("Task 11 routes", () => {
  it("serves coverage, facets, yara detections and the timeline filters", () => {
    const cov = get<{ items: { evidence_id: string; artifacts: { state: string }[] }[] }>(`${base}/coverage`).body;
    expect(cov.items[0].artifacts.map((a) => a.state)).toEqual(expect.arrayContaining(["missing", "failed", "parsed"]));
    const f = get<{ families: string[]; parsers: string[] }>(`${base}/timeline/facets`).body;
    expect(f.families).toContain("malware");
    expect(f.parsers).toContain("yara_scan");
    const d = get<{ rows: { rule_name: string; file_sha256: string | null }[]; total: number }>(`${base}/detections?parser=yara_scan`).body;
    expect(d.total).toBe(1);
    expect(d.rows[0].file_sha256).toMatch(/^[0-9a-f]{64}$/);
    const t = get<TimelinePage>(`${base}/timeline?family=malware`).body;
    expect(t.rows.map((r) => r.artifact)).toEqual(["yara"]);
    const steps = get<Step[]>(`${base}/steps`).body;
    expect(steps.find((s) => s.action === "yara_scan")?.family).toBe("malware");
  });

  it("open-in answers like a machine without the tool; bad paths are refused", () => {
    const ok = handleApi(cases, "POST", `${base}/open`, { tool: "TimelineExplorer", path: "03_parsed/E001/hayabusa.csv" })!;
    expect(ok.status).toBe(409);
    expect(handleApi(cases, "POST", `${base}/open`, { tool: "TimelineExplorer", path: "../x.csv" })!.status).toBe(400);
    expect(handleApi(cases, "POST", `${base}/open`, { tool: "cmd", path: "a.csv" })!.status).toBe(403);
  });

  it("records an answer and never echoes a key", () => {
    const local = buildFixtureCases();
    const r = handleApi(local, "POST", `${base}/questions/Q2/answer`, { value: "UTC" })!;
    expect(r.status).toBe(200);
    expect(local[FIXTURE_CASE_ID].detail.open_questions).toBe(1);
    const fake = ["fake", "value", String(Date.now())].join("-");
    const saved = handleApi(local, "POST", "/api/keys/anthropic", { value: fake })!;
    expect(saved.status).toBe(200);
    const st = handleApi(local, "GET", "/api/keys/status")!;
    expect(JSON.stringify(st.body)).not.toContain(fake);
    expect(JSON.stringify(st.body)).toContain('"present":true');
    expect(handleApi(local, "DELETE", "/api/keys/anthropic")!.status).toBe(200);
    expect(handleApi(local, "POST", "/api/keys/nope", { value: "x" })!.status).toBe(404);
  });
});

describe("stream replay", () => {
  it("replays records strictly after the Last-Event-ID", () => {
    const all = cases[FIXTURE_CASE_ID].activity;
    expect(streamAfter(all, 0)[0].seq).toBe(1);
    const rest = streamAfter(all, 390);
    expect(rest.map((r) => r.seq)).toEqual(all.filter((r) => r.seq > 390).map((r) => r.seq));
    expect(streamAfter(all, all.length)).toEqual([]);
  });
});

describe("malformed percent-encoding", () => {
  it("answers 400 instead of throwing", () => {
    expect(handleApi(cases, "GET", "/api/cases/%E0%A4%A")?.status).toBe(400);
    expect(handleApi(cases, "GET", `${base}/files/%E0%A4%A`)?.status).toBe(400);
  });
});

describe("phase-logs route", () => {
  it("serves a phase.log built from the fixture records of that phase", () => {
    const r = get<PhaseLogResponse>(`${base}/phase-logs/examination`);
    expect(r.status).toBe(200);
    expect(r.body.phase).toBe("examination");
    expect(r.body.files.map((f) => f.kind)).toContain("phase_log");
    const log = r.body.log;
    expect(log.next_offset).toBe(log.text.length);
    expect(log.text).toMatch(/^\[\S+ → \S+ \| [^\]]+\] examination · /m);
    expect(log.text).toMatch(/^ {4}command: /m);
  });
  it("answers an offset past the start with only the rest", () => {
    const all = get<PhaseLogResponse>(`${base}/phase-logs/examination`).body.log;
    const rest = get<PhaseLogResponse>(`${base}/phase-logs/examination?offset=10`).body.log;
    expect(rest.offset).toBe(10);
    expect(rest.text).toBe(all.text.slice(10));
  });
  it("404s an unknown phase", () => {
    expect(handleApi(cases, "GET", `${base}/phase-logs/nonsense`)?.status).toBe(404);
  });
});

describe("fixture records follow the shapes the Python log writes", () => {
  const acts = cases[FIXTURE_CASE_ID].activity;
  it("step starts carry blank tool and message; the finish fills the tool in", () => {
    const start = acts.find((r) => r.kind === "step_started" && r.phase === "examination")!;
    expect(start.tool).toBe("");
    expect(start.message).toBe("");
    const fin = acts.find((r) => r.kind === "step_finished" && r.action_id === start.seq)!;
    expect(fin.tool).not.toBe("");
    expect(fin.command?.length).toBeGreaterThan(0);
  });
  it("agent tool calls have an empty message and the tool as action", () => {
    const call = acts.find((r) => r.kind === "agent_tool_call")!;
    expect(call.message).toBe("");
    expect(call.action).toBe("sql");
    expect(call.details).toHaveProperty("arguments");
    expect(acts.some((r) => r.kind === "agent_tool_call" && r.status === "failed")).toBe(true);
    const step = acts.find((r) => r.kind === "agent_step")!;
    expect(step.action).toBe("turn");
    expect(step.details).toHaveProperty("usage");
  });
  it("has a run_started record and absolute backslash output paths", () => {
    expect(acts.find((r) => r.kind === "run_started")?.actor).toBe("system:dfir");
    const out = acts.flatMap((r) => r.outputs)[0];
    expect(out.path).toMatch(/^[A-Z]:\\/);
  });
});
