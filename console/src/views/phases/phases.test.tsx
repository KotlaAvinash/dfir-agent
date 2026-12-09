import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildFixtureCases, FIXTURE_CASE_ID, LEGACY_CASE_ID } from "../../../mock/fixture-case";
import type { ActivityRecord, CaseDetail, CaseSummary, ConnectionState, PhaseName, TrailEntry } from "../../api/types";

const cases = buildFixtureCases();
const fx = cases[FIXTURE_CASE_ID];

vi.mock("../../api/client", async (importOriginal) => {
  const orig = await importOriginal<typeof import("../../api/client")>();
  return {
    ...orig,
    listCases: vi.fn(),
    getCase: vi.fn(),
    getActivity: vi.fn(),
    getSteps: vi.fn(),
    getAgents: vi.fn(),
    getFindings: vi.fn(),
    getEvidence: vi.fn(),
    getQuestions: vi.fn(),
    getCustody: vi.fn(),
    getTrail: vi.fn(),
    getFileText: vi.fn(),
    getPhaseLog: vi.fn(),
    getCoverage: vi.fn(async (id: string) => structuredClone(cases[id].coverage)),
    getDetections: vi.fn(async (id: string) => ({ rows: structuredClone(cases[id].detections), page: 1, page_size: 200, total: cases[id].detections.length })),
  };
});
vi.mock("../../api/sse", () => ({ subscribeActivity: vi.fn() }));

import {
  getActivity,
  getAgents,
  getCase,
  getCustody,
  getEvidence,
  getFileText,
  fileUrl,
  getFindings,
  getPhaseLog,
  getQuestions,
  getSteps,
  getTrail,
  listCases,
} from "../../api/client";
import { subscribeActivity } from "../../api/sse";
import { App } from "../../App";
import { commandLine, shellWord, StatusPill, toCaseRelative } from "./common";

let push: (r: ActivityRecord) => void = () => {};
let setConn: (s: ConnectionState) => void = () => {};
void setConn;

function summary(d: CaseDetail): CaseSummary {
  return {
    id: d.id, status: d.status, phase: d.phase, started: d.started,
    evidence_count: d.evidence_count, finding_count: d.finding_count, event_count: d.event_count,
  };
}

function record(seq: number, over: Partial<ActivityRecord> = {}): ActivityRecord {
  return {
    seq, action_id: seq, run_id: "r1", ts_start: "2026-12-04T11:00:00.000Z", ts_end: null, duration_s: null,
    phase: "analysis", kind: "agent_step", actor: "agent:lead", action: "step", evidence_id: null, tool: null,
    tool_version: null, command: null, inputs: null, outputs: [], status: "done", message: `thought ${seq}`,
    error: null, details: null, ...over,
  };
}

const detailOf = (id: string, patch: Partial<CaseDetail> = {}): CaseDetail => ({
  ...structuredClone(cases[id].detail), ...patch,
});

let caseDetailPatch: Partial<CaseDetail> = {};

beforeEach(() => {
  localStorage.clear();
  caseDetailPatch = {};
  vi.mocked(listCases).mockResolvedValue(Object.values(cases).map((c) => summary(c.detail)));
  vi.mocked(getCase).mockImplementation(async (id: string) => detailOf(id, caseDetailPatch));
  vi.mocked(getActivity).mockImplementation(async (id: string, p) => {
    let all = cases[id].activity.filter((r) => r.seq > (p?.after_seq ?? 0));
    if (p?.phase) all = all.filter((r) => r.phase === p.phase);
    const records = all.slice(0, p?.limit ?? 200);
    return { records, next_after_seq: null, total: all.length };
  });
  vi.mocked(getSteps).mockImplementation(async (id: string) => structuredClone(cases[id].steps));
  vi.mocked(getAgents).mockImplementation(async (id: string) => structuredClone(cases[id].agents));
  vi.mocked(getFindings).mockImplementation(async (id: string) =>
    cases[id].findings.map(({ cited_events: _c, ...f }) => structuredClone(f)),
  );
  vi.mocked(getEvidence).mockImplementation(async (id: string) => structuredClone(cases[id].evidence));
  vi.mocked(getQuestions).mockImplementation(async (id: string) => structuredClone(cases[id].questions));
  vi.mocked(getCustody).mockImplementation(async (id: string) => structuredClone(cases[id].custody));
  vi.mocked(getTrail).mockImplementation(async (id: string, agent: string, after?: number) => {
    const all = cases[id].trails[agent] ?? [];
    const rest = all.filter((e) => e.index > (after ?? 0));
    const entries = rest.slice(0, 20);
    return { entries, next_after: rest.length > entries.length ? entries[entries.length - 1].index : null };
  });
  vi.mocked(getPhaseLog).mockImplementation(async (_id: string, phase: string) => ({
    phase: phase as PhaseName,
    files: [],
    log: { path: `logs/${phase}/phase.log`, size: 0, offset: 0, next_offset: 0, text: "", truncated: false },
  }));
  vi.mocked(getFileText).mockResolvedValue("# Incident report\n\nThe intruder persisted via a Run key.\n");
  vi.mocked(subscribeActivity).mockImplementation((_id, _seq, onRecord, onState) => {
    push = onRecord;
    setConn = onState;
    onState("connected");
    return vi.fn();
  });
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

async function openPhase(name: RegExp, fresh = true) {
  if (fresh) render(<App />);
  await screen.findByLabelText("Phase bar");
  await userEvent.click(within(screen.getByLabelText("Phase bar")).getByRole("button", { name }));
  return screen.findByRole("tabpanel");
}

const panel = () => screen.getByRole("tabpanel");

describe("Identification", () => {
  it("lists the evidence with type, confidence, host, size, playbook, status and notes", async () => {
    await openPhase(/identification/i);
    const table = await screen.findByRole("table", { name: /evidence/i });
    const rows = within(table).getAllByRole("row");
    expect(rows).toHaveLength(1 + fx.evidence.length);
    const e2 = rows.find((r) => within(r).queryByText("E002"))!;
    expect(e2).toHaveTextContent("CrowdStrike FDR export");
    expect(e2).toHaveTextContent(/crowdstrike_fdr/);
    expect(e2).toHaveTextContent(/62%/);
    expect(e2).toHaveTextContent("WS01");
    expect(e2).toHaveTextContent("log_source");
    expect(e2).toHaveTextContent(/assuming UTC/);
    expect(e2).toHaveTextContent(/86\.8 MiB/);
  });

  it("shows why an item is encrypted or unsupported", async () => {
    vi.mocked(getEvidence).mockResolvedValue([
      ...structuredClone(fx.evidence),
      { ...structuredClone(fx.evidence[0]), evidence_id: "E009", label: "odd.bin", status: "unsupported", notes: [], kind: "unknown" },
    ]);
    await openPhase(/identification/i);
    const table = await screen.findByRole("table", { name: /evidence/i });
    const e3 = within(table).getByText("E003").closest("tr")!;
    expect(e3).toHaveTextContent(/encrypted/i);
    expect(e3).toHaveTextContent(/BitLocker, keys required/);
    const e9 = within(table).getByText("E009").closest("tr")!;
    expect(e9).toHaveTextContent(/unsupported/i);
    expect(e9).toHaveTextContent(/no reason recorded/i);
  });

  it("opens an evidence row in the drawer", async () => {
    await openPhase(/identification/i);
    const table = await screen.findByRole("table", { name: /evidence/i });
    await userEvent.click(within(table).getByText("E001").closest("tr")!);
    const drawer = await screen.findByRole("complementary", { name: /details/i });
    expect(drawer).toHaveTextContent("D:/evidence/WS01-disk.E01");
  });

  it("shows each open question with its exact copyable dfir answer command", async () => {
    const user = userEvent.setup();
    await openPhase(/identification/i);
    const qpanel = await screen.findByLabelText("Open questions");
    expect(within(qpanel).getAllByRole("listitem")).toHaveLength(2);
    expect(qpanel).toHaveTextContent(/Which timezone are they in/);
    expect(qpanel).toHaveTextContent(/crowdstrike_fdr/);
    const cmd = "dfir answer --case-dir C:\\cases\\hackathon-01 Q2 <value>";
    expect(within(qpanel).getByText(cmd)).toBeInTheDocument();
    expect(qpanel).not.toHaveTextContent("Q3");
    await user.click(within(qpanel).getByRole("button", { name: /copy command for Q2/i }));
    expect(await navigator.clipboard.readText()).toBe(cmd);
  });

  it("marks the case folder as a placeholder when the server does not report it", async () => {
    caseDetailPatch = { case_dir: null };
    await openPhase(/identification/i);
    const qpanel = await screen.findByLabelText("Open questions");
    expect(within(qpanel).getByText("dfir answer --case-dir <case folder> Q2 <value>")).toBeInTheDocument();
    expect(panel()).toHaveTextContent(/replace <case folder>/i);
  });

  it("renders question text and samples as text", async () => {
    vi.mocked(getQuestions).mockResolvedValue([
      { ...structuredClone(fx.questions[0]), text: "<img src=x onerror=alert(1)> which host?", samples: ["<script>boom()</script>"] },
    ]);
    await openPhase(/identification/i);
    const qpanel = await screen.findByLabelText("Open questions");
    expect(qpanel).toHaveTextContent("<img src=x onerror=alert(1)> which host?");
    expect(qpanel.querySelector("img, script")).toBeNull();
  });

  it("explains an empty evidence list and no open questions", async () => {
    vi.mocked(getEvidence).mockResolvedValue([]);
    vi.mocked(getQuestions).mockResolvedValue([]);
    await openPhase(/identification/i);
    expect(await screen.findByText(/no evidence has been registered/i)).toBeInTheDocument();
    expect(screen.getByText(/no open questions/i)).toBeInTheDocument();
  });

  it("shows an error when the evidence cannot be loaded", async () => {
    vi.mocked(getEvidence).mockRejectedValue(new Error("evidence manifest unreadable"));
    await openPhase(/identification/i);
    expect(await screen.findByRole("alert")).toHaveTextContent(/evidence manifest unreadable/);
  });
});

describe("Preservation", () => {
  it("shows hashes, acquisition match, unchanged state and the custody feed", async () => {
    await openPhase(/preservation/i);
    const table = await screen.findByRole("table", { name: /preserved evidence/i });
    const e1 = within(table).getByText("E001").closest("tr")!;
    expect(e1).toHaveTextContent(fx.evidence[0].sha256!);
    expect(e1).toHaveTextContent(fx.evidence[0].md5!);
    expect(e1).toHaveTextContent(/no acquisition log/i);
    expect(e1).toHaveTextContent(/hashed · no change recorded/i);
    expect(e1).not.toHaveTextContent(/read-only/i);
    const e3 = within(table).getByText("E003").closest("tr")!;
    expect(e3).toHaveTextContent(/not hashed/i);
    const feed = screen.getByLabelText("Custody feed");
    expect(within(feed).getAllByRole("listitem")).toHaveLength(fx.custody.length);
    expect(feed).toHaveTextContent(/hash/);
  });

  it("distinguishes a matching and a mismatching acquisition hash, and a changed item", async () => {
    const ev = structuredClone(fx.evidence);
    ev[0].acquisition_match = { log: "acq.txt", verified: true, detail: "MD5 verified" };
    ev[1].acquisition_match = "mismatch";
    vi.mocked(getEvidence).mockResolvedValue(ev);
    vi.mocked(getCustody).mockResolvedValue([
      ...structuredClone(fx.custody),
      { ts: "2026-12-04T11:00:00Z", event: "evidence_changed", evidence_id: "E002", detail: "size changed", sha256: null, md5: null, activity_seq: null },
    ]);
    await openPhase(/preservation/i);
    const table = await screen.findByRole("table", { name: /preserved evidence/i });
    expect(within(within(table).getByText("E001").closest("tr")!).getByText("match")).toBeInTheDocument();
    const e2 = within(table).getByText("E002").closest("tr")!;
    expect(e2).toHaveTextContent(/mismatch/i);
    expect(e2).toHaveTextContent(/changed since/i);
  });

  it("explains an empty case", async () => {
    vi.mocked(getEvidence).mockResolvedValue([]);
    vi.mocked(getCustody).mockResolvedValue([]);
    await openPhase(/preservation/i);
    expect(await screen.findByText(/nothing has been preserved yet/i)).toBeInTheDocument();
    expect(screen.getByText(/no custody records yet/i)).toBeInTheDocument();
  });
});

describe("Examination", () => {
  it("shows step counters, worker slots and the tool-run cards", async () => {
    await openPhase(/examination/i);
    const table = await screen.findByLabelText("Tool runs");
    expect(within(table).getAllByRole("listitem")).toHaveLength(fx.steps.length);
    const failed = fx.steps.filter((s) => s.status === "failed").length;
    // A7: the server's counts, the same numbers as the phase card
    const counts = fx.detail.phases.find((p) => p.phase === "examination")!.counts!;
    const summaryBox = screen.getByLabelText("Step summary");
    expect(within(summaryBox).getByLabelText("Steps finished")).toHaveTextContent(`${counts.finished}/${counts.total}`);
    expect(within(summaryBox).getByLabelText("Steps done")).toHaveTextContent(String(counts.done));
    expect(within(summaryBox).getByLabelText("Failed steps")).toHaveTextContent(String(failed));
    expect(within(summaryBox).getByLabelText("Running steps")).toHaveTextContent(String(counts.running));
    const rows = fx.steps.reduce((n, s) => n + (s.status === "done" ? (s.rows ?? 0) : 0), 0);
    expect(within(summaryBox).getByLabelText("Rows loaded")).toHaveTextContent(rows.toLocaleString());
    expect(within(panel()).getByLabelText("Worker slots")).toBeInTheDocument();
  });

  it("shows the error on a failed step card", async () => {
    await openPhase(/examination/i);
    const table = await screen.findByLabelText("Tool runs");
    const bad = fx.steps.find((s) => s.status === "failed")!;
    const row = within(table).getAllByRole("listitem").find((r) => r.textContent?.includes(bad.error!))!;
    expect(row).toBeDefined();
    expect(row).toHaveTextContent(/failed/i);
  });

  it("opens a tool run in the drawer with command, version, log tail and output files", async () => {
    const user = userEvent.setup();
    await openPhase(/examination/i);
    const table = await screen.findByLabelText("Tool runs");
    const step = fx.steps.find((s) => s.status === "done" && s.outputs.length > 0)!;
    const row = within(table).getAllByRole("listitem").find((r) => r.textContent?.includes(step.step_id) || r.textContent?.includes(step.action))!;
    await userEvent.click(row);
    const drawer = await screen.findByRole("complementary", { name: /details/i });
    expect(drawer).toHaveTextContent(step.tool_version!);
    expect(within(drawer).getByText(commandLine(step.command))).toBeInTheDocument();
    await user.click(within(drawer).getByRole("button", { name: /copy command/i }));
    expect(await navigator.clipboard.readText()).toBe(commandLine(step.command));
    if (step.log_tail) expect(drawer).toHaveTextContent(step.log_tail.split("\n")[0]);
    const o = step.outputs[0];
    const outRow = within(drawer).getByText(o.path).closest("tr")!;
    expect(outRow).toHaveTextContent(o.format);
    expect(outRow).toHaveTextContent(o.sha256!);
    expect(outRow).toHaveTextContent(o.md5!);
    const link = within(outRow).getByRole("link", { name: /download/i });
    expect(link.getAttribute("href")).toBe(`/api/cases/${FIXTURE_CASE_ID}/files?path=${encodeURIComponent(o.path.replace("C:\\cases\\hackathon-01\\", "").replace(/\\/g, "/"))}`);
  });

  it("shows the error and log tail of a failed tool run in the drawer", async () => {
    await openPhase(/examination/i);
    const table = await screen.findByLabelText("Tool runs");
    const bad = fx.steps.find((s) => s.status === "failed")!;
    await userEvent.click(within(table).getAllByRole("listitem").find((r) => r.textContent?.includes(bad.error!))!);
    const drawer = await screen.findByRole("complementary", { name: /details/i });
    expect(drawer).toHaveTextContent(bad.error!);
    expect(drawer).toHaveTextContent(/log tail/i);
    expect(drawer).toHaveTextContent(/no output files/i);
  });

  it("explains a case with no steps", async () => {
    vi.mocked(getSteps).mockResolvedValue([]);
    await openPhase(/examination/i);
    expect(await screen.findByText(/no tool runs recorded yet/i)).toBeInTheDocument();
  });

  it("says so when the case has no activity log", async () => {
    localStorage.setItem("dfir.case", LEGACY_CASE_ID);
    await openPhase(/examination/i);
    expect(await screen.findByText(/no activity log/i, { selector: "p" })).toBeInTheDocument();
    expect(getSteps).not.toHaveBeenCalled();
  });

  it("shows an error when the steps cannot be loaded", async () => {
    vi.mocked(getSteps).mockRejectedValue(new Error("steps unavailable"));
    await openPhase(/examination/i);
    expect(await screen.findByRole("alert")).toHaveTextContent(/steps unavailable/);
  });

  it("keeps an open tool-run drawer when new step records stream in", async () => {
    await openPhase(/examination/i);
    const table = await screen.findByLabelText("Tool runs");
    await userEvent.click(within(table).getAllByRole("listitem")[0]);
    await screen.findByRole("complementary", { name: /details/i });
    act(() => push(record(fx.detail.last_seq + 1, { phase: "examination", kind: "step_started", actor: "tool:x", action: "x", status: "started" })));
    await waitFor(() => expect(getSteps).toHaveBeenCalledTimes(2));
    expect(screen.getByRole("complementary", { name: /details/i })).toBeInTheDocument();
  });
});

describe("Analysis", () => {
  it("shows an agent card for every agent in the data, whatever its role", async () => {
    const agents = structuredClone(fx.agents);
    agents.push({ name: "triage-7", role: "Persistence hunter", model: "Sonnet 5.5", status: "running", run_id: fx.detail.run_id, current_action: "checking Run keys", steps_used: 4, step_budget: 20, log_path: null });
    vi.mocked(getAgents).mockResolvedValue(agents);
    await openPhase(/analysis/i);
    const list = await screen.findByLabelText("Agents");
    expect(within(list).getAllByRole("listitem")).toHaveLength(agents.length);
    const card = within(list).getByText("triage-7").closest("li")!;
    expect(card).toHaveTextContent("Persistence hunter");
    expect(card).toHaveTextContent("Sonnet 5.5");
    expect(card).toHaveTextContent(/running/i);
    expect(card).toHaveTextContent("4/20");
    expect(card).toHaveTextContent(/checking Run keys/);
  });

  it("works with a single lead agent", async () => {
    vi.mocked(getAgents).mockResolvedValue([structuredClone(fx.agents[0])]);
    await openPhase(/analysis/i);
    const list = await screen.findByLabelText("Agents");
    expect(within(list).getAllByRole("listitem")).toHaveLength(1);
  });

  it("takes the current action from the latest live record of the agent", async () => {
    await openPhase(/analysis/i);
    const list = await screen.findByLabelText("Agents");
    await waitFor(() => expect(subscribeActivity).toHaveBeenCalled());
    const runId = fx.agents.find((a) => a.name === "windows")!.run_id!;
    act(() => push(record(fx.detail.last_seq + 1, { actor: "agent:windows", run_id: runId, message: "fresh live thought" })));
    await waitFor(() => expect(within(list).getByText("windows").closest("li")).toHaveTextContent("fresh live thought"));
  });

  it("shows only the latest run's agents, and live records from another run do not touch them", async () => {
    caseDetailPatch = { run_id: "R-new", runs: ["R-new", "R-old"] };
    const lead = structuredClone(fx.agents.find((a) => a.name === "lead")!);
    vi.mocked(getAgents).mockResolvedValue([
      { ...lead, run_id: "R-new", current_action: "new run action" },
      { ...lead, run_id: "R-old", status: "done", current_action: "old run action" },
    ]);
    await openPhase(/analysis/i);
    const list = await screen.findByLabelText("Agents");
    const cards = within(list).getAllByRole("listitem");
    expect(cards).toHaveLength(1);
    expect(cards[0]).toHaveTextContent("new run action");
    expect(list).not.toHaveTextContent("old run action");
    await waitFor(() => expect(subscribeActivity).toHaveBeenCalled());
    act(() => push(record(fx.detail.last_seq + 1, { actor: "agent:lead", run_id: "R-old", message: "stale old run record" })));
    act(() => push(record(fx.detail.last_seq + 2, { actor: "agent:lead", run_id: "R-new", message: "live in new run" })));
    await waitFor(() => expect(within(list).getAllByRole("listitem")[0]).toHaveTextContent("live in new run"));
    await userEvent.click(within(cards[0]).getByRole("button", { name: /lead/i }));
    await waitFor(() => expect(getTrail).toHaveBeenCalledWith(FIXTURE_CASE_ID, "lead", undefined, "R-new"));
    const drawer = await screen.findByRole("complementary", { name: /details/i });
    expect(within(drawer).getByRole("heading", { level: 2 })).toHaveTextContent("lead (Lead investigator) · run R-new");
  });

  it("shows every agent when no agent is tagged with a run", async () => {
    vi.mocked(getAgents).mockResolvedValue(structuredClone(fx.agents).map((a) => ({ ...a, run_id: null })));
    await openPhase(/analysis/i);
    const list = await screen.findByLabelText("Agents");
    expect(within(list).getAllByRole("listitem")).toHaveLength(fx.agents.length);
  });

  it("opens the reasoning trail and tool calls in the drawer, paged", async () => {
    const long: TrailEntry[] = Array.from({ length: 45 }, (_, i) => ({
      index: i + 1, ts: "2026-12-04T10:00:00Z", step: Math.floor(i / 3) + 1,
      kind: i % 3 === 0 ? "thought" : i % 3 === 1 ? "tool_call" : "tool_result",
      text: `trail entry ${i + 1}`, tool: i % 3 === 1 ? "sql" : null, args: i % 3 === 1 ? { query: "SELECT 1" } : null, is_error: false,
    }));
    vi.mocked(getTrail).mockImplementation(async (_id, _a, after) => {
      const rest = long.filter((e) => e.index > (after ?? 0));
      const entries = rest.slice(0, 20);
      return { entries, next_after: rest.length > entries.length ? entries[entries.length - 1].index : null };
    });
    await openPhase(/analysis/i);
    const list = await screen.findByLabelText("Agents");
    await userEvent.click(within(list).getByRole("button", { name: /lead/i }));
    const drawer = await screen.findByRole("complementary", { name: /details/i });
    expect(await within(drawer).findByText("trail entry 1")).toBeInTheDocument();
    expect(within(drawer).queryByText("trail entry 21")).toBeNull();
    expect(drawer).toHaveTextContent(/SELECT 1/);
    await userEvent.click(within(drawer).getByRole("button", { name: /load more/i }));
    expect(await within(drawer).findByText("trail entry 21")).toBeInTheDocument();
    expect(getTrail).toHaveBeenLastCalledWith(FIXTURE_CASE_ID, "lead", 20, fx.agents.find((a) => a.name === "lead")!.run_id);
  });

  it("explains an agent with no trail yet", async () => {
    vi.mocked(getTrail).mockResolvedValue({ entries: [], next_after: null });
    await openPhase(/analysis/i);
    const list = await screen.findByLabelText("Agents");
    await userEvent.click(within(list).getByRole("button", { name: /lead/i }));
    expect(await screen.findByText(/no reasoning trail recorded/i)).toBeInTheDocument();
  });

  it("shows hypotheses when the case has them, and nothing about them when it has none", async () => {
    caseDetailPatch = { hypotheses: [{ id: "H1", text: "Credentials were dumped from lsass", status: "open", agent: "lead" }] };
    await openPhase(/analysis/i);
    expect(await screen.findByLabelText("Hypotheses")).toHaveTextContent(/dumped from lsass/);
    cleanup();
    caseDetailPatch = {};
    await openPhase(/analysis/i);
    await screen.findByLabelText("Agents");
    expect(screen.queryByLabelText("Hypotheses")).toBeNull();
  });

  it("uses the same hold policy as the overview feed", async () => {
    await openPhase(/analysis/i);
    const feed = await screen.findByLabelText("Analysis feed");
    const before = within(feed).getAllByRole("listitem").length;
    fireEvent.pointerEnter(feed);
    act(() => push(record(fx.detail.last_seq + 1, { message: "held thought" })));
    await screen.findByRole("button", { name: /1 new record/i });
    expect(within(feed).getAllByRole("listitem")).toHaveLength(before);
    await userEvent.click(screen.getByRole("button", { name: /1 new record/i }));
    expect(within(screen.getByLabelText("Analysis feed")).getByText("held thought")).toBeInTheDocument();
  });

  it("explains a case with no agents and no feed", async () => {
    vi.mocked(getAgents).mockResolvedValue([]);
    vi.mocked(getActivity).mockResolvedValue({ records: [], next_after_seq: null, total: 0 });
    await openPhase(/analysis/i);
    expect(await screen.findByText(/no agents have started yet/i)).toBeInTheDocument();
    expect(screen.getByText(/no agent activity yet/i)).toBeInTheDocument();
  });

  it("shows an error when the agents cannot be loaded", async () => {
    vi.mocked(getAgents).mockRejectedValue(new Error("agents unavailable"));
    await openPhase(/analysis/i);
    expect(await screen.findByRole("alert")).toHaveTextContent(/agents unavailable/);
  });
});

describe("Reporting", () => {
  it("shows verified, rejected and draft counts with reasons, MITRE coverage and output files", async () => {
    await openPhase(/reporting/i);
    const counts = await screen.findByLabelText("Finding counts");
    const n = (s: string) => fx.findings.filter((f) => f.status === s).length;
    expect(within(counts).getByLabelText("Verified findings")).toHaveTextContent(String(n("verified")));
    expect(within(counts).getByLabelText("Rejected findings")).toHaveTextContent(String(n("rejected")));
    expect(within(counts).getByLabelText("Draft findings")).toHaveTextContent(String(n("draft")));
    const rejected = fx.findings.find((f) => f.status === "rejected")!;
    const reasons = screen.getByLabelText("Rejected findings and reasons");
    expect(reasons).toHaveTextContent(rejected.title);
    expect(reasons).toHaveTextContent(rejected.reason!);

    const mitre = screen.getByLabelText("MITRE coverage");
    for (const t of new Set(fx.findings.flatMap((f) => f.mitre))) expect(mitre).toHaveTextContent(t);

    const files = await screen.findByLabelText("Report files");
    const link = within(files).getAllByRole("link", { name: /download/i });
    expect(link.length).toBeGreaterThanOrEqual(2);
    expect(link[0].getAttribute("href")).toMatch(new RegExp(`^/api/cases/${FIXTURE_CASE_ID}/files\\?path=07_reports`));
    expect(files).toHaveTextContent(/report\.md/);
  });

  it("previews the report as Markdown, with raw HTML dropped and links as plain text", async () => {
    vi.mocked(getFileText).mockResolvedValue(
      [
        "# Incident report",
        "",
        "## Timeline",
        "",
        "<script>window.pwned = 1</script>",
        "<img src=x onerror=\"window.pwned = 2\">",
        "",
        "See [the advisory](javascript:alert(1)) and [site](https://evil.example/x).",
        "",
        "![tracker](https://evil.example/t.png)",
      ].join("\n"),
    );
    await openPhase(/reporting/i);
    const preview = await screen.findByLabelText("Report preview");
    expect(await within(preview).findByRole("heading", { level: 1, name: "Incident report" })).toBeInTheDocument();
    expect(within(preview).getByRole("heading", { level: 2, name: "Timeline" })).toBeInTheDocument();
    expect(preview.querySelector("script, img, a, iframe")).toBeNull();
    expect(preview.innerHTML).not.toMatch(/onerror/i);
    expect(preview).toHaveTextContent("the advisory");
    expect(preview).toHaveTextContent("site");
    expect((window as unknown as { pwned?: number }).pwned).toBeUndefined();
    expect(getFileText).toHaveBeenCalledWith(FIXTURE_CASE_ID, "07_reports/final/report.md");
  });

  it("explains an empty case: no findings, no report", async () => {
    vi.mocked(getFindings).mockResolvedValue([]);
    vi.mocked(getActivity).mockResolvedValue({ records: [], next_after_seq: null, total: 0 });
    await openPhase(/reporting/i);
    expect(await screen.findByText(/no findings were recorded/i)).toBeInTheDocument();
    expect(screen.getByText(/report has not been written yet/i)).toBeInTheDocument();
    expect(getFileText).not.toHaveBeenCalled();
  });

  it("shows an error when the report cannot be read", async () => {
    vi.mocked(getFileText).mockRejectedValue(new Error("report.md is missing"));
    await openPhase(/reporting/i);
    expect(await screen.findByText(/could not load the report/i)).toHaveTextContent(/report\.md is missing/);
  });

  it("shows an error when the findings cannot be loaded", async () => {
    vi.mocked(getFindings).mockRejectedValue(new Error("findings unavailable"));
    await openPhase(/reporting/i);
    expect(await screen.findAllByRole("alert")).not.toHaveLength(0);
    expect(screen.getAllByRole("alert")[0]).toHaveTextContent(/findings unavailable/);
  });

  it("opens a finding in the drawer", async () => {
    await openPhase(/reporting/i);
    const reasons = await screen.findByLabelText("Rejected findings and reasons");
    await userEvent.click(within(reasons).getAllByRole("button")[0]);
    const drawer = await screen.findByRole("complementary", { name: /details/i });
    expect(drawer).toHaveTextContent(/rejected/i);
  });
});

describe("shell-safe copied commands (PowerShell)", () => {
  it("leaves plain words alone and single-quotes everything else", () => {
    expect(shellWord("C:/cases/x/E001.log")).toBe("C:/cases/x/E001.log");
    expect(shellWord("--flag=1")).toBe("--flag=1");
    expect(shellWord("C:\\cases\\x")).toBe("C:\\cases\\x");
    expect(shellWord("C:/cases/E001/$MFT")).toBe("'C:/cases/E001/$MFT'");
    expect(shellWord("my file.txt")).toBe("'my file.txt'");
    expect(shellWord("a&b")).toBe("'a&b'");
    expect(shellWord("a;b")).toBe("'a;b'");
    expect(shellWord("it's")).toBe("'it''s'");
    expect(shellWord("a`b")).toBe("'a`b'");
    expect(shellWord("100%")).toBe("'100%'");
    expect(shellWord("")).toBe("''");
    expect(commandLine(["tool", "-x", "D:/a b/$MFT"])).toBe("& tool -x 'D:/a b/$MFT'");
    // a quoted program path is a string to PowerShell unless the call operator runs it
    expect(commandLine(["C:/Program Files/Tools/t.exe", "-x"])).toBe("& 'C:/Program Files/Tools/t.exe' -x");
  });

  it("doubles every character PowerShell treats as a single quote", () => {
    for (const q of ["‘", "’", "‚", "‛"]) {
      expect(shellWord(`Bob${q}s; calc`)).toBe(`'Bob${q}${q}s; calc'`);
      expect(shellWord(`x${q}`)).toBe(`'x${q}${q}'`);
    }
  });

  it("quotes the case folder and question id in the dfir answer command", async () => {
    caseDetailPatch = { case_dir: "C:/cases/o'brien & co" };
    await openPhase(/identification/i);
    const qpanel = await screen.findByLabelText("Open questions");
    expect(within(qpanel).getByText("dfir answer --case-dir 'C:/cases/o''brien & co' Q2 <value>")).toBeInTheDocument();
  });

  it("shows the command of a tool run with $MFT quoted", async () => {
    vi.mocked(getSteps).mockResolvedValue([
      { ...structuredClone(fx.steps[0]), command: ["tool", "C:/cases/hackathon-01/E001/$MFT"], status: "done" },
    ]);
    await openPhase(/examination/i);
    const table = await screen.findByLabelText("Tool runs");
    await userEvent.click(within(table).getAllByRole("listitem")[0]);
    const drawer = await screen.findByRole("complementary", { name: /details/i });
    expect(within(drawer).getByText("& tool 'C:/cases/hackathon-01/E001/$MFT'")).toBeInTheDocument();
  });
});

describe("case-relative file paths", () => {
  const dir = "C:/cases/hackathon-01";
  it("returns the path inside the case folder", () => {
    expect(toCaseRelative("C:/cases/hackathon-01/07_reports/final/report.md", dir)).toBe("07_reports/final/report.md");
    expect(toCaseRelative("C:\\cases\\hackathon-01\\03_parsed\\a.csv", dir)).toBe("03_parsed/a.csv");
    expect(toCaseRelative("C:/cases/hackathon-01/x.csv", "C:\\cases\\hackathon-01\\")).toBe("x.csv");
  });
  it("is case-insensitive for Windows-style folders only", () => {
    expect(toCaseRelative("c:/CASES/Hackathon-01/a.md", dir)).toBe("a.md");
    expect(toCaseRelative("/Cases/x/a.md", "/cases/x")).toBeNull();
  });
  it("rejects paths outside the folder, traversal, the folder itself and unknown folders", () => {
    expect(toCaseRelative("D:/evidence/a.E01", dir)).toBeNull();
    expect(toCaseRelative("C:/cases/hackathon-010/a.md", dir)).toBeNull();
    expect(toCaseRelative("C:/cases/hackathon-01/../secret.txt", dir)).toBeNull();
    expect(toCaseRelative("C:/cases/hackathon-01/a/../../b", dir)).toBeNull();
    expect(toCaseRelative("C:/cases/hackathon-01", dir)).toBeNull();
    expect(toCaseRelative("C:/cases/hackathon-01/a.md", null)).toBeNull();
  });

  it("shows a path outside the case folder without a download link", async () => {
    vi.mocked(getSteps).mockResolvedValue([
      {
        ...structuredClone(fx.steps[0]),
        status: "done",
        outputs: [{ path: "D:/elsewhere/out.csv", folder: null, file: null, format: "csv", size_bytes: 10, sha256: "a".repeat(64), md5: "b".repeat(32), rows: 1 }],
      },
    ]);
    await openPhase(/examination/i);
    const table = await screen.findByLabelText("Tool runs");
    await userEvent.click(within(table).getAllByRole("listitem")[0]);
    const drawer = await screen.findByRole("complementary", { name: /details/i });
    const row = within(drawer).getByText("D:/elsewhere/out.csv").closest("tr")!;
    expect(row).toHaveTextContent(/outside case folder/i);
    expect(within(row).queryByRole("link")).toBeNull();
  });
});

describe("Reporting paging", () => {
  it("pages through reporting records until the report is found beyond the first page", async () => {
    const reportRec = fx.activity.find((r) => r.phase === "reporting" && r.outputs.some((o) => o.path.endsWith("report.md")))!;
    const filler = fx.activity.find((r) => r.phase === "reporting" && r.kind === "finding_verified")!;
    vi.mocked(getActivity).mockImplementation(async (_id, p) => {
      if (p?.phase !== "reporting") return { records: [], next_after_seq: null, total: 0 };
      if (!p.after_seq) return { records: [filler], next_after_seq: filler.seq, total: 2 };
      return { records: [reportRec], next_after_seq: null, total: 2 };
    });
    await openPhase(/reporting/i);
    const preview = await screen.findByLabelText("Report preview");
    expect(await within(preview).findByRole("heading", { name: "Incident report" })).toBeInTheDocument();
    expect(getFileText).toHaveBeenCalledWith(FIXTURE_CASE_ID, "07_reports/final/report.md");
  });
});

describe("refreshes keep working once the live store is at its cap", () => {
  /** 5010 records of one kind fills the 5000-record store; a few more then keep its length at 5000. */
  async function fillCap(kind: ActivityRecord["kind"]) {
    const base = fx.detail.last_seq;
    act(() => {
      for (let i = 1; i <= 5010; i++) push(record(base + i, { kind, actor: "tool:x", status: "done", phase: "examination" }));
    });
    await new Promise((r) => setTimeout(r, 150));
    return base + 5010;
  }
  const more = (from: number, kind: ActivityRecord["kind"], extra: Partial<ActivityRecord> = {}) =>
    act(() => {
      for (let i = 1; i <= 3; i++) push(record(from + i, { kind, actor: "tool:x", status: "done", phase: "examination", ...extra }));
    });

  it("Examination reloads the steps on a new step event", async () => {
    await openPhase(/examination/i);
    await screen.findByLabelText("Tool runs");
    const top = await fillCap("step_finished");
    await waitFor(() => expect(getSteps).toHaveBeenCalled());
    const before = vi.mocked(getSteps).mock.calls.length;
    more(top, "step_finished");
    await waitFor(() => expect(vi.mocked(getSteps).mock.calls.length).toBeGreaterThan(before));
  });

  it("Reporting reloads the findings on a new verdict", async () => {
    await openPhase(/reporting/i);
    const top = await fillCap("finding_verified");
    await new Promise((r) => setTimeout(r, 100));
    const before = vi.mocked(getFindings).mock.calls.length;
    more(top, "finding_verified", { actor: "system:verifier", details: { finding_id: 1, decision: "verified" } });
    await waitFor(() => expect(vi.mocked(getFindings).mock.calls.length).toBeGreaterThan(before));
  });

  it("Analysis reloads the agents when another agent starts", async () => {
    await openPhase(/analysis/i);
    await screen.findByLabelText("Agents");
    const top = await fillCap("agent_started");
    await new Promise((r) => setTimeout(r, 100));
    const before = vi.mocked(getAgents).mock.calls.length;
    more(top, "agent_started", { actor: "agent:new", status: "started" });
    await waitFor(() => expect(vi.mocked(getAgents).mock.calls.length).toBeGreaterThan(before));
  });

  it("Custody reloads on new custody-relevant records", async () => {
    render(<App />);
    const bar = await screen.findByRole("navigation", { name: "Workspace" });
    await userEvent.click(within(bar).getByRole("button", { name: /^custody$/i }));
    await screen.findByRole("table", { name: "Custody" });
    const top = await fillCap("step_finished");
    await new Promise((r) => setTimeout(r, 100));
    const before = vi.mocked(getCustody).mock.calls.length;
    more(top, "step_finished");
    await waitFor(() => expect(vi.mocked(getCustody).mock.calls.length).toBeGreaterThan(before));
  });

  it("the overview reloads running steps when a step starts", async () => {
    render(<App />);
    await screen.findByLabelText("Worker slots");
    const before = vi.mocked(getSteps).mock.calls.length;
    more(fx.detail.last_seq, "step_started", { status: "started" });
    await waitFor(() => expect(vi.mocked(getSteps).mock.calls.length).toBeGreaterThan(before));
  });
});

describe("empty strings from the real log", () => {
  it("Analysis shows the tool call of an agent whose latest record has an empty message", async () => {
    await openPhase(/analysis/i);
    const list = await screen.findByLabelText("Agents");
    const agent = fx.agents[0];
    act(() =>
      push(
        record(fx.detail.last_seq + 1, {
          kind: "agent_tool_call", actor: `agent:${agent.name}`, run_id: agent.run_id!, action: "query_events", message: "", status: "done",
          details: { arguments: { host: "WS01" } },
        }),
      ),
    );
    await waitFor(() => expect(list).toHaveTextContent("query_events(host=WS01)"));
  });

  it("the activity log shows the error of a stage_failed record with an empty message", async () => {
    render(<App />);
    const bar = await screen.findByRole("navigation", { name: "Workspace" });
    vi.mocked(getActivity).mockImplementation(async () => ({
      records: [record(900, { kind: "stage_failed", phase: "examination", actor: "system:dfir", action: "parse", message: "", error: "hayabusa exited 2", status: "failed" })],
      next_after_seq: null,
      total: 1,
    }));
    await userEvent.click(within(bar).getByRole("button", { name: /activity log/i }));
    const table = await screen.findByRole("table", { name: "Activity log" });
    expect(within(table).getByText("hayabusa exited 2")).toBeInTheDocument();
  });
});

describe("log links and evidence status values", () => {
  it("listed and unpacked are neutral, missing warns", () => {
    const cls = (s: string) => {
      const { container, unmount } = render(<StatusPill status={s} />);
      const c = container.querySelector(".pill")!.className;
      unmount();
      return c;
    };
    expect(cls("listed")).toBe("pill q");
    expect(cls("unpacked")).toBe("pill q");
    expect(cls("attached")).toBe("pill q");
    expect(cls("merged")).toBe("pill q");
    expect(cls("missing")).toBe("pill warn");
  });

  it("says why a missing item is missing, like encrypted and unsupported", async () => {
    vi.mocked(getEvidence).mockResolvedValue([
      { ...structuredClone(fx.evidence[0]), evidence_id: "E010", label: "gone.E01", status: "missing", notes: [] },
    ]);
    await openPhase(/identification/i);
    const table = await screen.findByRole("table", { name: /evidence/i });
    expect(within(table).getByText("E010").closest("tr")).toHaveTextContent(/no reason recorded/i);
  });

  it("tool log link in step drawer", async () => {
    await openPhase(/examination/i);
    const table = await screen.findByLabelText("Tool runs");
    const step = fx.steps.find((s) => s.log_path)!;
    const row = within(table).getAllByRole("listitem").find((r) => r.textContent?.includes(step.error ?? step.action))!;
    // the card has its own tool-log link (same helper); the drawer has one too
    expect(within(row).getByRole("link", { name: /tool log/i })).toHaveAttribute("href", fileUrl(FIXTURE_CASE_ID, step.log_path!));
    await userEvent.click(row);
    const drawer = await screen.findByRole("complementary", { name: /details/i });
    const a = within(drawer).getByRole("link", { name: /tool log/i });
    expect(a).toHaveAttribute("href", fileUrl(FIXTURE_CASE_ID, step.log_path!));
    expect(a).toHaveAttribute("download");
  });

  it("agent log link", async () => {
    const agents = structuredClone(fx.agents);
    agents[0].log_path = "logs/4-analysis/agents/lead.log";
    vi.mocked(getAgents).mockResolvedValue(agents);
    await openPhase(/analysis/i);
    const list = await screen.findByLabelText("Agents");
    const card = within(list).getByText(agents[0].name).closest("li")!;
    const href = fileUrl(FIXTURE_CASE_ID, "logs/4-analysis/agents/lead.log");
    expect(within(card).getByRole("link", { name: /agent log/i })).toHaveAttribute("href", href);
    await userEvent.click(within(card).getByRole("button", { name: agents[0].name }));
    const drawer = await screen.findByRole("complementary", { name: /details/i });
    expect(within(drawer).getByRole("link", { name: /agent log/i })).toHaveAttribute("href", href);
  });

  it("mounts the phase log panel on every phase screen", async () => {
    await openPhase(/identification/i);
    expect(await screen.findByRole("heading", { name: "Phase log" })).toBeInTheDocument();
    await openPhase(/examination/i, false);
    expect(await screen.findByRole("heading", { name: "Phase log" })).toBeInTheDocument();
    expect(vi.mocked(getPhaseLog).mock.calls.map((c) => c[1])).toEqual(
      expect.arrayContaining(["identification", "examination"]),
    );
  });
});
