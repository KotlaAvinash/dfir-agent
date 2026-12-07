import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildFixtureCases, FIXTURE_CASE_ID } from "../../mock/fixture-case";
import type { ActivityRecord, CaseDetail, CaseSummary, TimelineRow } from "../api/types";

const cases = buildFixtureCases();
const fx = cases[FIXTURE_CASE_ID];

vi.mock("../api/client", async (importOriginal) => {
  const orig = await importOriginal<typeof import("../api/client")>();
  return {
    ...orig,
    listCases: vi.fn(),
    getCase: vi.fn(),
    getActivity: vi.fn(),
    getSteps: vi.fn(),
    getAgents: vi.fn(),
    getFindings: vi.fn(),
    getFinding: vi.fn(),
    getEvidence: vi.fn(),
    getQuestions: vi.fn(),
    getCustody: vi.fn(),
    getTimeline: vi.fn(),
    getTrail: vi.fn(),
    getFileText: vi.fn(),
  };
});
vi.mock("../api/sse", () => ({ subscribeActivity: vi.fn() }));

import {
  getActivity,
  getAgents,
  getCase,
  getCustody,
  getEvidence,
  getFinding,
  getFindings,
  getQuestions,
  getSteps,
  getTimeline,
  getTrail,
  listCases,
} from "../api/client";
import { subscribeActivity } from "../api/sse";
import { App } from "../App";

function summary(d: CaseDetail): CaseSummary {
  return {
    id: d.id, status: d.status, phase: d.phase, started: d.started,
    evidence_count: d.evidence_count, finding_count: d.finding_count, event_count: d.event_count,
  };
}

let detailPatch: Partial<CaseDetail> = {};

beforeEach(() => {
  localStorage.clear();
  detailPatch = {};
  vi.mocked(listCases).mockResolvedValue(Object.values(cases).map((c) => summary(c.detail)));
  vi.mocked(getCase).mockImplementation(async (id: string) => ({ ...structuredClone(cases[id].detail), ...detailPatch }));
  vi.mocked(getActivity).mockImplementation(async (id: string, p) => {
    const all = cases[id].activity.filter((r) => r.seq > (p?.after_seq ?? 0));
    const records = all.slice(0, p?.limit ?? 200);
    return { records, next_after_seq: all.length > records.length ? records[records.length - 1].seq : null, total: all.length };
  });
  vi.mocked(getSteps).mockImplementation(async (id: string) => structuredClone(cases[id].steps));
  vi.mocked(getAgents).mockImplementation(async (id: string) => structuredClone(cases[id].agents));
  vi.mocked(getFindings).mockImplementation(async (id: string) =>
    cases[id].findings.map(({ cited_events: _c, ...f }) => structuredClone(f)),
  );
  vi.mocked(getFinding).mockImplementation(async (id: string, fid: string) => structuredClone(cases[id].findings.find((f) => f.id === fid)!));
  vi.mocked(getEvidence).mockImplementation(async (id: string) => structuredClone(cases[id].evidence));
  vi.mocked(getQuestions).mockImplementation(async (id: string) => structuredClone(cases[id].questions));
  vi.mocked(getCustody).mockImplementation(async (id: string) => structuredClone(cases[id].custody));
  vi.mocked(getTrail).mockResolvedValue({ entries: [], next_after: null });
  vi.mocked(getTimeline).mockImplementation(async (id: string, p) => {
    const size = Math.min(p?.page_size ?? 100, 500);
    const page = p?.page ?? 1;
    let rows = cases[id].timeline;
    if (p?.host) rows = rows.filter((r) => r.host === p.host);
    return { rows: rows.slice((page - 1) * size, page * size), page, page_size: size, total: rows.length };
  });
  vi.mocked(subscribeActivity).mockImplementation((_id, _seq, _onRecord, onState) => {
    onState("connected");
    return vi.fn();
  });
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

async function openWorkspace(name: RegExp) {
  render(<App />);
  const bar = await screen.findByRole("navigation", { name: "Workspace" });
  await userEvent.click(within(bar).getByRole("button", { name }));
  return screen.findByRole("tabpanel");
}

function timelineRow(i: number, over: Partial<TimelineRow> = {}): TimelineRow {
  return {
    event_id: i, ts_utc: new Date(Date.UTC(2026, 11, 2, 8, 0, 0) + i * 1000).toISOString(), host: "WS01", user: "alice",
    artifact: "EVTX", event_type: null, message: `event ${i}`, raw_ref: `E001:x#${i}`, cited_by: [], ...over,
  };
}

function bigActivity(n: number): ActivityRecord[] {
  const out: ActivityRecord[] = [];
  for (let i = 1; i <= n; i++) {
    out.push({
      seq: i, action_id: i, run_id: "20261204T100000Z", ts_start: "2026-12-04T10:00:00.000Z", ts_end: null, duration_s: null,
      phase: "examination", kind: "artifact_written", actor: "tool:hayabusa", action: "write", evidence_id: "E001", tool: null,
      tool_version: null, command: null, inputs: null, status: "done", message: `wrote file ${i}`, error: null, details: null,
      outputs: [{ path: `03_parsed/E001/out-${i}.csv`, folder: null, file: `out-${i}.csv`, format: "csv", size_bytes: 10, sha256: null, rows: 1 }],
    });
  }
  return out;
}

describe("Timeline", () => {
  it("requests a capped page and passes the filters to the server", async () => {
    const user = userEvent.setup();
    await openWorkspace(/^timeline$/i);
    await screen.findByRole("table", { name: "Timeline" });
    const first = vi.mocked(getTimeline).mock.calls[0];
    expect(first[0]).toBe(FIXTURE_CASE_ID);
    expect(first[1]?.page).toBe(1);
    expect(first[1]?.page_size).toBeLessThanOrEqual(500);

    const filters = screen.getByRole("form", { name: "Timeline filters" });
    await user.type(within(filters).getByLabelText("Host"), "WS01");
    await user.type(within(filters).getByLabelText("User"), "alice");
    await user.type(within(filters).getByLabelText("Artifact"), "EVTX");
    await user.type(within(filters).getByLabelText("Text"), "net.exe");
    await user.type(within(filters).getByLabelText("From (UTC)"), "2026-12-02T10:00:00Z");
    await user.type(within(filters).getByLabelText("To (UTC)"), "2026-12-02T11:00:00Z");
    await user.click(within(filters).getByRole("button", { name: /apply/i }));
    await waitFor(() => {
      const last = vi.mocked(getTimeline).mock.calls.at(-1)![1];
      expect(last).toMatchObject({
        host: "WS01", user: "alice", artifact: "EVTX", q: "net.exe",
        from: "2026-12-02T10:00:00Z", to: "2026-12-02T11:00:00Z", page: 1,
      });
    });
  });

  it("never renders more than 500 rows, even if the server sends more", async () => {
    vi.mocked(getTimeline).mockResolvedValue({
      rows: Array.from({ length: 800 }, (_, i) => timelineRow(i + 1)), page: 1, page_size: 500, total: 100000,
    });
    await openWorkspace(/^timeline$/i);
    const table = await screen.findByRole("table", { name: "Timeline" });
    expect(within(table).getAllByRole("row").length - 1).toBeLessThanOrEqual(500);
  });

  it("moves between server pages and shows the total", async () => {
    const user = userEvent.setup();
    await openWorkspace(/^timeline$/i);
    await screen.findByRole("table", { name: "Timeline" });
    expect(screen.getByText(new RegExp(`${fx.timeline.length} events`))).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /next page/i }));
    await waitFor(() => expect(vi.mocked(getTimeline).mock.calls.at(-1)![1]?.page).toBe(2));
    await user.click(screen.getByRole("button", { name: /previous page/i }));
    await waitFor(() => expect(vi.mocked(getTimeline).mock.calls.at(-1)![1]?.page).toBe(1));
  });

  it("marks events cited by findings and opens a drawer with raw_ref and source_file", async () => {
    const user = userEvent.setup();
    vi.mocked(getTimeline).mockResolvedValue({
      rows: [
        timelineRow(1, { cited_by: ["F1", "F3"], raw_ref: "E001:Security:4688#87100", source_file: "02_extracted/E001/evtx/Security.evtx" }),
        timelineRow(2),
      ],
      page: 1, page_size: 100, total: 2,
    });
    await openWorkspace(/^timeline$/i);
    const table = await screen.findByRole("table", { name: "Timeline" });
    const row = within(table).getByText("event 1").closest("tr")!;
    expect(within(row).getByText("F1")).toBeInTheDocument();
    expect(within(row).getByText("F3")).toBeInTheDocument();
    expect(within(within(table).getByText("event 2").closest("tr")!).queryByText("F1")).toBeNull();
    await user.click(row);
    const drawer = await screen.findByRole("complementary", { name: /details/i });
    expect(drawer).toHaveTextContent("E001:Security:4688#87100");
    expect(drawer).toHaveTextContent("02_extracted/E001/evtx/Security.evtx");
    expect(drawer).toHaveTextContent(/F1/);
  });

  it("explains an empty timeline and a failed request", async () => {
    vi.mocked(getTimeline).mockResolvedValue({ rows: [], page: 1, page_size: 100, total: 0 });
    await openWorkspace(/^timeline$/i);
    expect(await screen.findByText(/no events match/i)).toBeInTheDocument();
    cleanup();
    vi.mocked(getTimeline).mockRejectedValue(new Error("database locked"));
    await openWorkspace(/^timeline$/i);
    expect(await screen.findByRole("alert")).toHaveTextContent(/database locked/);
  });

  it("renders event text as text", async () => {
    vi.mocked(getTimeline).mockResolvedValue({
      rows: [timelineRow(1, { message: "<img src=x onerror=alert(1)>" })], page: 1, page_size: 100, total: 1,
    });
    const panel = await openWorkspace(/^timeline$/i);
    await screen.findByText("<img src=x onerror=alert(1)>");
    expect(panel.querySelector("img")).toBeNull();
  });
});

describe("Activity log", () => {
  it("renders the first page of a 100k-record log in under a second, one page at a time", async () => {
    const big = bigActivity(100_000);
    vi.mocked(getActivity).mockImplementation(async (_id, p) => {
      const rest = big.slice(p?.after_seq ?? 0);
      const records = rest.slice(0, p?.limit ?? 200);
      return { records, next_after_seq: rest.length > records.length ? records[records.length - 1].seq : null, total: big.length };
    });
    render(<App />);
    const bar = await screen.findByRole("navigation", { name: "Workspace" });
    await screen.findByLabelText("Phase bar");
    const t0 = performance.now();
    await userEvent.click(within(bar).getByRole("button", { name: /activity log/i }));
    const table = await screen.findByRole("table", { name: "Activity log" });
    const ms = performance.now() - t0;
    const rows = within(table).getAllByRole("row").length - 1;
    expect(rows).toBeLessThanOrEqual(500);
    expect(rows).toBeGreaterThan(0);
    expect(ms).toBeLessThan(1000);
    const call = vi.mocked(getActivity).mock.calls.find((c) => c[1]?.limit !== undefined)!;
    expect(call[1]!.limit).toBeLessThanOrEqual(500);
    expect(screen.getByText(/100,?000 records/)).toBeInTheDocument();
  });

  it("pages with next_after_seq and goes back without refetching a different cursor", async () => {
    const user = userEvent.setup();
    const big = bigActivity(1000);
    vi.mocked(getActivity).mockImplementation(async (_id, p) => {
      const rest = big.slice(p?.after_seq ?? 0);
      const records = rest.slice(0, p?.limit ?? 200);
      return { records, next_after_seq: rest.length > records.length ? records[records.length - 1].seq : null, total: big.length };
    });
    await openWorkspace(/activity log/i);
    const table = await screen.findByRole("table", { name: "Activity log" });
    const limit = vi.mocked(getActivity).mock.calls.find((c) => c[1]?.limit)![1]!.limit!;
    expect(within(table).getByText("wrote file 1")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /next page/i }));
    await screen.findByText(`wrote file ${limit + 1}`);
    expect(vi.mocked(getActivity).mock.calls.at(-1)![1]!.after_seq).toBe(limit);
    expect(screen.queryByText("wrote file 1")).toBeNull();
    await user.click(screen.getByRole("button", { name: /previous page/i }));
    await screen.findByText("wrote file 1");
  });

  it("sends the filters to the server and starts again from the first page", async () => {
    const user = userEvent.setup();
    await openWorkspace(/activity log/i);
    await screen.findByRole("table", { name: "Activity log" });
    expect(vi.mocked(getActivity).mock.calls.some((c) => c[1]?.run_id === fx.detail.run_id)).toBe(true);
    const filters = screen.getByRole("form", { name: "Activity filters" });
    await user.selectOptions(within(filters).getByLabelText("Phase"), "examination");
    await user.type(within(filters).getByLabelText("Actor"), "tool:hayabusa");
    await user.type(within(filters).getByLabelText("Evidence"), "E001");
    await user.selectOptions(within(filters).getByLabelText("Kind"), "artifact_written");
    await user.selectOptions(within(filters).getByLabelText("Status"), "done");
    await user.selectOptions(within(filters).getByLabelText("Run"), "");
    await user.click(within(filters).getByRole("button", { name: /apply/i }));
    await waitFor(() => {
      const last = vi.mocked(getActivity).mock.calls.at(-1)![1]!;
      expect(last).toMatchObject({ phase: "examination", actor: "tool:hayabusa", evidence_id: "E001", kind: "artifact_written", status: "done" });
      expect(last.after_seq ?? 0).toBe(0);
      expect(last.run_id).toBeUndefined();
    });
  });

  it("lists every run of the case, including one that has no agents", async () => {
    const user = userEvent.setup();
    detailPatch = { runs: ["R2", "R1"], run_id: "R2" };
    await openWorkspace(/activity log/i);
    await screen.findByRole("table", { name: "Activity log" });
    const filters = screen.getByRole("form", { name: "Activity filters" });
    expect(within(filters).getByLabelText("Run")).toHaveValue("R2");
    await user.selectOptions(within(filters).getByLabelText("Run"), "R1");
    await user.click(within(filters).getByRole("button", { name: /apply/i }));
    await waitFor(() => expect(vi.mocked(getActivity).mock.calls.at(-1)![1]!.run_id).toBe("R1"));
  });

  it("shows every output path with its format and copies the path", async () => {
    const user = userEvent.setup();
    vi.mocked(getActivity).mockResolvedValue({
      records: bigActivity(2).map((r, i) => ({
        ...r,
        outputs: i === 0
          ? [
              { path: "03_parsed/E001/a.csv", folder: null, file: "a.csv", format: "csv", size_bytes: 1, sha256: null, rows: 1 },
              { path: "03_parsed/E001/b.jsonl", folder: null, file: "b.jsonl", format: "jsonl", size_bytes: 1, sha256: null, rows: 1 },
            ]
          : [],
      })),
      next_after_seq: null, total: 2,
    });
    await openWorkspace(/activity log/i);
    const table = await screen.findByRole("table", { name: "Activity log" });
    expect(within(table).getByText("03_parsed/E001/a.csv")).toBeInTheDocument();
    expect(within(table).getByText("03_parsed/E001/b.jsonl")).toBeInTheDocument();
    const row = within(table).getByText("03_parsed/E001/a.csv").closest("tr")!;
    expect(row).toHaveTextContent("csv");
    expect(row).toHaveTextContent("jsonl");
    await user.click(within(row).getByRole("button", { name: /copy path 03_parsed\/E001\/b\.jsonl/i }));
    expect(await navigator.clipboard.readText()).toBe("03_parsed/E001/b.jsonl");
    expect(screen.queryByRole("complementary", { name: /details/i })).toBeNull();
  });

  it("opens a record in the drawer and explains empty and failed states", async () => {
    const user = userEvent.setup();
    await openWorkspace(/activity log/i);
    const table = await screen.findByRole("table", { name: "Activity log" });
    await user.click(within(table).getAllByRole("row")[1]);
    expect(await screen.findByRole("complementary", { name: /details/i })).toBeInTheDocument();
    cleanup();
    vi.mocked(getActivity).mockResolvedValue({ records: [], next_after_seq: null, total: 0 });
    await openWorkspace(/activity log/i);
    expect(await screen.findByText(/no activity records match/i)).toBeInTheDocument();
    cleanup();
    vi.mocked(getActivity).mockRejectedValue(new Error("log unreadable"));
    await openWorkspace(/activity log/i);
    expect(await screen.findByRole("alert")).toHaveTextContent(/log unreadable/);
  });

  it("says so when the case has no activity log", async () => {
    detailPatch = { has_activity_log: false, run_id: null };
    vi.mocked(getActivity).mockResolvedValue({ records: [], next_after_seq: null, total: 0 });
    const panel = await openWorkspace(/activity log/i);
    expect(await within(panel).findByText(/no activity log/i)).toBeInTheDocument();
    expect(within(panel).queryByRole("table")).toBeNull();
  });
});

describe("Findings", () => {
  it("sorts by severity, confidence, MITRE and status, and shows the contested flag", async () => {
    const user = userEvent.setup();
    vi.mocked(getFindings).mockResolvedValue(
      structuredClone(fx.findings).map(({ cited_events: _c, ...f }, i) => ({ ...f, contested: i === 0 })),
    );
    await openWorkspace(/^findings$/i);
    const table = await screen.findByRole("table", { name: "Findings" });
    const ids = () => within(table).getAllByRole("row").slice(1).map((r) => within(r).getAllByRole("cell")[0].textContent);
    expect(ids()).toHaveLength(fx.findings.length);
    expect(within(within(table).getByText("F1").closest("tr")!).getByText(/contested/i)).toBeInTheDocument();

    await user.click(within(table).getByRole("button", { name: /sort by severity/i }));
    // most severe first: F4 is the only high-severity verified/high one, F5 high too
    const sev = within(table).getAllByRole("row").slice(1).map((r) => within(r).getAllByRole("cell")[1].textContent);
    expect(sev[0]).toMatch(/high/);
    expect(sev.at(-1)).toMatch(/low/);
    await user.click(within(table).getByRole("button", { name: /sort by severity/i }));
    const sev2 = within(table).getAllByRole("row").slice(1).map((r) => within(r).getAllByRole("cell")[1].textContent);
    expect(sev2[0]).toMatch(/low/);

    await user.click(within(table).getByRole("button", { name: /sort by mitre/i }));
    const firstMitre = within(within(table).getAllByRole("row")[1]).getAllByRole("cell")[3].textContent;
    expect(firstMitre).toMatch(/T1003\.001/);
    await user.click(within(table).getByRole("button", { name: /sort by status/i }));
    expect(within(within(table).getAllByRole("row")[1]).getAllByRole("cell")[4].textContent).toMatch(/draft/);
    await user.click(within(table).getByRole("button", { name: /sort by confidence/i }));
    expect(within(table).getAllByRole("row")).toHaveLength(1 + fx.findings.length);
  });

  it("opens the narrative and the cited rows in the drawer, flagging a missing one", async () => {
    const user = userEvent.setup();
    await openWorkspace(/^findings$/i);
    const table = await screen.findByRole("table", { name: "Findings" });
    await user.click(within(table).getByText("F6").closest("tr")!);
    const drawer = await screen.findByRole("complementary", { name: /details/i });
    expect(await within(drawer).findByText(/An encoded PowerShell script block ran/)).toBeInTheDocument();
    expect(await within(drawer).findByText(/Cited event rows/i)).toBeInTheDocument();
    expect(within(drawer).getByText("Event 99999 does not exist in the case database.")).toBeInTheDocument();
    expect(within(drawer).getByText(/Verifier: Cited event 99999 does not exist/)).toBeInTheDocument();
  });

  it("shows cited event rows with raw_ref for a verified finding", async () => {
    const user = userEvent.setup();
    await openWorkspace(/^findings$/i);
    const table = await screen.findByRole("table", { name: "Findings" });
    await user.click(within(table).getByText("F1").closest("tr")!);
    const drawer = await screen.findByRole("complementary", { name: /details/i });
    expect(await within(drawer).findByText("E001:Security:4688#87100")).toBeInTheDocument();
  });

  it("explains no findings and a failed load", async () => {
    vi.mocked(getFindings).mockResolvedValue([]);
    await openWorkspace(/^findings$/i);
    expect(await screen.findByText(/no findings have been recorded/i)).toBeInTheDocument();
    cleanup();
    vi.mocked(getFindings).mockRejectedValue(new Error("db down"));
    await openWorkspace(/^findings$/i);
    expect(await screen.findByRole("alert")).toHaveTextContent(/db down/);
  });
});

describe("Agents", () => {
  it("defaults to the latest run, can show all runs, and can select a run that has no agents", async () => {
    const user = userEvent.setup();
    detailPatch = { runs: ["R-empty", "R-new", "R-old"], run_id: "R-empty" };
    const base = structuredClone(fx.agents);
    vi.mocked(getAgents).mockResolvedValue([
      ...base.map((a) => ({ ...a, run_id: "R-new" })),
      { ...base[0], name: "old-agent", run_id: "R-old" },
    ]);
    await openWorkspace(/^agents$/i);
    expect(await screen.findByText(/no agents ran in this run/i)).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Run"), "");
    const table = await screen.findByRole("table", { name: "Agents" });
    expect(within(table).getAllByRole("row")).toHaveLength(2 + base.length);
    await user.selectOptions(screen.getByLabelText("Run"), "R-old");
    expect(within(table).getAllByRole("row")).toHaveLength(2);
    expect(within(table).getByText("old-agent")).toBeInTheDocument();
  });

  it("lists the same agent once per run and opens the trail of the picked run", async () => {
    const user = userEvent.setup();
    detailPatch = { runs: ["R-new", "R-old"], run_id: "R-new" };
    const lead = structuredClone(fx.agents[0]);
    vi.mocked(getAgents).mockResolvedValue([
      { ...lead, run_id: "R-new", current_action: "new run action" },
      { ...lead, run_id: "R-old", current_action: "old run action" },
    ]);
    await openWorkspace(/^agents$/i);
    const table = await screen.findByRole("table", { name: "Agents" });
    expect(within(table).getAllByRole("row")).toHaveLength(2);
    expect(within(table).getByText("new run action")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Run"), "R-old");
    expect(within(table).getAllByRole("row")).toHaveLength(2);
    expect(within(table).getByText("old run action")).toBeInTheDocument();
    expect(within(table).queryByText("new run action")).toBeNull();
    await user.click(within(table).getByText(lead.name).closest("tr")!);
    await waitFor(() => expect(getTrail).toHaveBeenCalled());
    expect(vi.mocked(getTrail).mock.calls.at(-1)).toEqual([FIXTURE_CASE_ID, lead.name, undefined, "R-old"]);
    await user.selectOptions(screen.getByLabelText("Run"), "");
    expect(within(table).getAllByRole("row")).toHaveLength(3);
  });

  it("switching the open drawer to the same agent in another run shows only that run's trail", async () => {
    const user = userEvent.setup();
    detailPatch = { runs: ["R-new", "R-old"], run_id: "R-new" };
    const lead = structuredClone(fx.agents[0]);
    vi.mocked(getAgents).mockResolvedValue([
      { ...lead, run_id: "R-new", current_action: "new run action" },
      { ...lead, run_id: "R-old", current_action: "old run action" },
    ]);
    vi.mocked(getTrail).mockImplementation(async (_id, _agent, _after, runId) => ({
      entries: [{ index: 1, ts: "2026-12-04T10:00:00Z", step: 1, kind: "thought", text: `${runId} reasoning`, tool: null, args: null, is_error: false }],
      next_after: null,
    }));
    await openWorkspace(/^agents$/i);
    await user.selectOptions(screen.getByLabelText("Run"), "");
    const table = await screen.findByRole("table", { name: "Agents" });
    await user.click(within(table).getByText("new run action").closest("tr")!);
    const drawer = await screen.findByRole("complementary", { name: /details/i });
    expect(await within(drawer).findByText("R-new reasoning")).toBeInTheDocument();
    expect(within(drawer).getByRole("heading", { level: 2 })).toHaveTextContent(`${lead.name} (${lead.role}) · run R-new`);
    await user.click(within(table).getByText("old run action").closest("tr")!);
    expect(await within(drawer).findByText("R-old reasoning")).toBeInTheDocument();
    expect(within(drawer).queryByText("R-new reasoning")).toBeNull();
    expect(within(drawer).getByRole("heading", { level: 2 })).toHaveTextContent("· run R-old");
  });

  it("shows every agent when the server tags none with a run", async () => {
    vi.mocked(getAgents).mockResolvedValue(structuredClone(fx.agents).map((a) => ({ ...a, run_id: null })));
    await openWorkspace(/^agents$/i);
    const table = await screen.findByRole("table", { name: "Agents" });
    expect(within(table).getAllByRole("row")).toHaveLength(1 + fx.agents.length);
  });

  it("opens an agent's trail in the drawer", async () => {
    const user = userEvent.setup();
    await openWorkspace(/^agents$/i);
    const table = await screen.findByRole("table", { name: "Agents" });
    await user.click(within(table).getByText(fx.agents[0].name).closest("tr")!);
    expect(await screen.findByRole("complementary", { name: /details/i })).toBeInTheDocument();
    expect(getTrail).toHaveBeenCalled();
  });

  it("explains that no agents have run", async () => {
    vi.mocked(getAgents).mockResolvedValue([]);
    await openWorkspace(/^agents$/i);
    expect(await screen.findByText(/no agents have run/i)).toBeInTheDocument();
  });
});

describe("Custody", () => {
  it("defaults to the latest run and filters by run", async () => {
    const user = userEvent.setup();
    detailPatch = { runs: ["R-new", "R-old"], run_id: "R-new" };
    vi.mocked(getCustody).mockResolvedValue([
      ...structuredClone(fx.custody).map((c) => ({ ...c, run_id: "R-new" })),
      { ts: "2026-12-01T00:00:00.000Z", event: "hash", evidence_id: "E009", detail: "old run hash", sha256: "ab", md5: "cd", activity_seq: 3, run_id: "R-old" },
    ]);
    await openWorkspace(/^custody$/i);
    const table = await screen.findByRole("table", { name: "Custody" });
    expect(within(table).getAllByRole("row")).toHaveLength(1 + fx.custody.length);
    expect(within(table).queryByText("old run hash")).toBeNull();
    await user.selectOptions(screen.getByLabelText("Run"), "R-old");
    expect(within(table).getAllByRole("row")).toHaveLength(2);
    await user.selectOptions(screen.getByLabelText("Run"), "");
    expect(within(table).getAllByRole("row")).toHaveLength(1 + fx.custody.length + 1);
  });

  it("shows every record when the server tags none with a run", async () => {
    vi.mocked(getCustody).mockResolvedValue(structuredClone(fx.custody).map((c) => ({ ...c, run_id: undefined })));
    await openWorkspace(/^custody$/i);
    const table = await screen.findByRole("table", { name: "Custody" });
    expect(within(table).getAllByRole("row")).toHaveLength(1 + fx.custody.length);
  });

  it("explains an empty custody log", async () => {
    vi.mocked(getCustody).mockResolvedValue([]);
    await openWorkspace(/^custody$/i);
    expect(await screen.findByText(/no custody records/i)).toBeInTheDocument();
  });
});

describe("Questions", () => {
  it("lists every question with status and the copyable dfir answer command", async () => {
    const user = userEvent.setup();
    await openWorkspace(/questions/i);
    const qpanel = await screen.findByLabelText("Open questions");
    expect(within(qpanel).getAllByRole("listitem")).toHaveLength(2);
    const cmd = "dfir answer --case-dir C:\\cases\\hackathon-01 Q2 <value>";
    await user.click(within(qpanel).getByRole("button", { name: /copy command for Q2/i }));
    expect(await navigator.clipboard.readText()).toBe(cmd);
    expect(screen.getByText(/Q3 = WS01/)).toBeInTheDocument();
  });
});

describe("Evidence", () => {
  it("shows the same table as Identification", async () => {
    await openWorkspace(/^evidence$/i);
    const table = await screen.findByRole("table", { name: "Evidence" });
    expect(within(table).getAllByRole("row")).toHaveLength(1 + fx.evidence.length);
  });

  it("explains an empty list", async () => {
    vi.mocked(getEvidence).mockResolvedValue([]);
    await openWorkspace(/^evidence$/i);
    expect(await screen.findByText(/no evidence has been registered/i)).toBeInTheDocument();
  });
});
