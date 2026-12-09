// Task 11: tool cards by family, coverage, timeline filters, YARA hits, open-in, New case / Stop /
// Resume, and the extra acceptance items A1-A4, A6-A8. Synthetic data only; the fake API key in the
// key-panel test is built at runtime (never a literal).
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildFixtureCases, FIXTURE_CASE_ID } from "../../mock/fixture-case";
import type { CaseDetail, CaseSummary, Coverage, Detection, PhaseName, Question, Step } from "../api/types";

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
    getEvidence: vi.fn(),
    getQuestions: vi.fn(),
    getCustody: vi.fn(),
    getTrail: vi.fn(),
    getFileText: vi.fn(),
    getPhaseLog: vi.fn(),
    getTimeline: vi.fn(),
    getTimelineFacets: vi.fn(),
    getCoverage: vi.fn(),
    getDetections: vi.fn(),
    openIn: vi.fn(),
    answerQuestion: vi.fn(),
    createCase: vi.fn(),
    stopCase: vi.fn(),
    getKeyStatus: vi.fn(),
    saveKey: vi.fn(),
    deleteKey: vi.fn(),
  };
});
vi.mock("../api/sse", () => ({ subscribeActivity: vi.fn() }));

import {
  answerQuestion,
  ApiError,
  createCase,
  deleteKey,
  fileUrl,
  getActivity,
  getAgents,
  getCase,
  getCoverage,
  getCustody,
  getDetections,
  getEvidence,
  getFindings,
  getKeyStatus,
  getPhaseLog,
  getQuestions,
  getSteps,
  getTimeline,
  getTimelineFacets,
  getTrail,
  listCases,
  openIn,
  saveKey,
  stopCase,
} from "../api/client";
import { subscribeActivity } from "../api/sse";
import { App } from "../App";

function summary(d: CaseDetail): CaseSummary {
  return {
    id: d.id, status: d.status, phase: d.phase, started: d.started,
    evidence_count: d.evidence_count, finding_count: d.finding_count, event_count: d.event_count,
  };
}

function step(over: Partial<Step>): Step {
  return {
    step_id: "E001-x", action_id: 1, tool: "x", tool_version: null, action: "x", evidence_id: "E001",
    status: "done", rows: 0, elapsed_s: 1, timeout_s: 600, command: [], outputs: [], log_path: null,
    log_tail: null, error: null, worker_slot: null, family: null, tool_name: null, raw_files: [], log: null,
    notes: [], ...over,
  };
}

const PE_LOG = "logs/3-examination/tools/E001-ez_pecmd-20261207T100000Z.log";
const PE_CSV = "03_parsed/HOST1/ez/PECmd/pecmd.csv";
const PE_JSON = "03_parsed/HOST1/ez/PECmd/notes.json";

const STEPS: Step[] = [
  step({ step_id: "E001-dissect_misc", action_id: 1, tool: "dissect.target", action: "dissect_misc", rows: 0 }),
  step({ step_id: "E001-yara_scan", action_id: 2, tool: "yara-python", tool_version: "4.5.4", action: "yara_scan",
    family: "malware", tool_name: "yara", rows: 2, elapsed_s: 12 }),
  step({ step_id: "E001-ez_pecmd", action_id: 3, tool: "PECmd", tool_version: "1.5.1.0", action: "ez_pecmd",
    family: "execution", tool_name: "PECmd", rows: 7, elapsed_s: 75, raw_files: [PE_CSV, PE_JSON], log: PE_LOG, log_path: PE_LOG }),
  step({ step_id: "E001-ez_evtxecmd", action_id: 4, tool: "EvtxECmd", action: "ez_evtxecmd", family: "eventlogs",
    tool_name: "EvtxECmd", status: "failed", rows: 0, error: "EvtxECmd exited 1" }),
  step({ step_id: "E001-tool_capa", action_id: 5, tool: "capa", tool_version: "10.0.0", action: "tool_capa",
    family: "malware", tool_name: "capa", rows: 3 }),
];

const COVERAGE: Coverage = {
  items: [
    {
      evidence_id: "E001", label: "HOST1", artifacts: [
        { key: "prefetch", family: "execution", tool: "PECmd", engine: "ez", found: 2, parsed_rows: 7, step_id: "ez_pecmd", step_status: "done", state: "parsed" },
        { key: "amcache", family: "execution", tool: "AmcacheParser", engine: "ez", found: 0, parsed_rows: 0, step_id: "ez_amcacheparser", step_status: null, state: "missing" },
        { key: "shimcache", family: "execution", tool: "AppCompatCacheParser", engine: "ez", found: 1, parsed_rows: 0, step_id: "ez_appcompatcacheparser", step_status: "failed", state: "failed" },
        { key: "yara", family: "malware", tool: "yara", engine: "yara", found: 5, parsed_rows: 2, step_id: "yara_scan", step_status: "done", state: "parsed" },
      ],
    },
  ],
};

const SHA = "ab".repeat(32);
const DETECTIONS: Detection[] = [
  { id: 1, rule_id: "y1", rule_name: "Synthetic_Rule", severity: "high", mitre: ["T1059"], parser: "yara_scan",
    evidence_id: "E001", event_id: 4, ts: "2026-12-02T10:02:00Z", object_path: "C:/Users/u/Desktop/a b.exe",
    message: "YARA Synthetic_Rule matched C:/Users/u/Desktop/a b.exe", raw_ref: `E001:yara:core:Synthetic_Rule:x#sha256=${SHA}`,
    file_sha256: SHA },
];

let patch: Partial<CaseDetail> = {};
const detailOf = (id: string): CaseDetail => ({ ...structuredClone(cases[id].detail), ...structuredClone(patch) });

beforeEach(() => {
  localStorage.clear();
  patch = {};
  vi.mocked(listCases).mockResolvedValue(Object.values(cases).map((c) => summary(c.detail)));
  vi.mocked(getCase).mockImplementation(async (id: string) => detailOf(id));
  vi.mocked(getActivity).mockResolvedValue({ records: [], next_after_seq: null, total: 0 });
  vi.mocked(getSteps).mockImplementation(async () => structuredClone(STEPS));
  vi.mocked(getAgents).mockResolvedValue([]);
  vi.mocked(getFindings).mockResolvedValue([]);
  vi.mocked(getEvidence).mockImplementation(async (id: string) => structuredClone(cases[id].evidence));
  vi.mocked(getQuestions).mockImplementation(async (id: string) => structuredClone(cases[id].questions));
  vi.mocked(getCustody).mockResolvedValue([]);
  vi.mocked(getTrail).mockResolvedValue({ entries: [], next_after: null });
  vi.mocked(getPhaseLog).mockImplementation(async (_id: string, phase: string) => ({
    phase: phase as PhaseName, files: [],
    log: { path: "", size: 0, offset: 0, next_offset: 0, text: "", truncated: false },
  }));
  vi.mocked(getTimeline).mockResolvedValue({ rows: [], page: 1, page_size: 100, total: 0 });
  vi.mocked(getTimelineFacets).mockResolvedValue({ families: ["eventlogs", "malware"], parsers: ["ez_evtxecmd", "yara_scan"], artifacts: ["evtx", "yara"] });
  vi.mocked(getCoverage).mockResolvedValue(structuredClone(COVERAGE));
  vi.mocked(getDetections).mockResolvedValue({ rows: structuredClone(DETECTIONS), page: 1, page_size: 100, total: 1 });
  vi.mocked(openIn).mockResolvedValue({ ok: true });
  vi.mocked(answerQuestion).mockResolvedValue({ ok: true, id: "Q2", kind: "timezone", answer: "Europe/Berlin", status: "answered" });
  vi.mocked(createCase).mockResolvedValue({ id: "c-new", run_id: "r2" });
  vi.mocked(stopCase).mockResolvedValue({ ok: true });
  vi.mocked(getKeyStatus).mockResolvedValue({ providers: [{ name: "anthropic", present: false, source: null }] });
  vi.mocked(saveKey).mockResolvedValue({ ok: true });
  vi.mocked(deleteKey).mockResolvedValue({ ok: true });
  vi.mocked(subscribeActivity).mockImplementation((_id, _seq, _onRecord, onState) => {
    onState("connected");
    return vi.fn();
  });
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

async function openPhase(name: RegExp) {
  render(<App />);
  await screen.findByLabelText("Phase bar");
  await userEvent.click(within(screen.getByLabelText("Phase bar")).getByRole("button", { name }));
  return screen.findByRole("tabpanel");
}

async function openWorkspace(name: RegExp) {
  render(<App />);
  const nav = await screen.findByRole("navigation", { name: "Workspace" });
  await userEvent.click(within(nav).getByRole("button", { name }));
  return screen.findByRole("tabpanel");
}

const header = () => screen.getByRole("banner");

// ---- Examination ------------------------------------------------------------------------------

describe("Examination tool cards", () => {
  it("groups the steps by family in the fixed order, other last", async () => {
    await openPhase(/examination/i);
    await screen.findByRole("region", { name: "Family eventlogs" });
    const groups = screen.getAllByRole("region", { name: /^Family / }).map((g) => g.getAttribute("aria-label"));
    expect(groups).toEqual(["Family eventlogs", "Family execution", "Family malware", "Family other"]);
    const malware = screen.getByRole("region", { name: "Family malware" });
    const names = within(malware).getAllByRole("listitem").map((li) => li.getAttribute("aria-label"));
    expect(names).toEqual(["Tool run yara E001", "Tool run capa E001"]);
  });

  it("shows tool name, version, rows, duration and status on each card (yara_scan included)", async () => {
    await openPhase(/examination/i);
    const yara = await screen.findByRole("listitem", { name: "Tool run yara E001" });
    expect(yara).toHaveTextContent("yara");
    expect(yara).toHaveTextContent("4.5.4");
    expect(yara).toHaveTextContent(/2 rows/);
    expect(yara).toHaveTextContent("12s");
    expect(within(yara).getByText("done")).toHaveClass("pill");
    const pe = screen.getByRole("listitem", { name: "Tool run PECmd E001" });
    expect(pe).toHaveTextContent("1.5.1.0");
    expect(pe).toHaveTextContent(/7 rows/);
    expect(pe).toHaveTextContent("1m 15s");
    const evtx = screen.getByRole("listitem", { name: "Tool run EvtxECmd E001" });
    expect(within(evtx).getByText("failed")).toHaveClass("pill");
    expect(evtx).toHaveTextContent("EvtxECmd exited 1");
  });

  it("links each card to its raw files and log with the safe download helper", async () => {
    await openPhase(/examination/i);
    const pe = await screen.findByRole("listitem", { name: "Tool run PECmd E001" });
    expect(within(pe).getByRole("link", { name: "Download pecmd.csv" })).toHaveAttribute("href", fileUrl(FIXTURE_CASE_ID, PE_CSV));
    expect(within(pe).getByRole("link", { name: "Download notes.json" })).toHaveAttribute("href", fileUrl(FIXTURE_CASE_ID, PE_JSON));
    const log = within(pe).getByRole("link", { name: "Download tool log" });
    expect(log).toHaveAttribute("href", fileUrl(FIXTURE_CASE_ID, PE_LOG));
    expect(log).toHaveAttribute("download");
  });

  it("opens a CSV in Timeline Explorer, only CSVs get the button", async () => {
    await openPhase(/examination/i);
    const pe = await screen.findByRole("listitem", { name: "Tool run PECmd E001" });
    expect(within(pe).queryByRole("button", { name: "Open notes.json in Timeline Explorer" })).toBeNull();
    await userEvent.click(within(pe).getByRole("button", { name: "Open pecmd.csv in Timeline Explorer" }));
    expect(openIn).toHaveBeenCalledWith(FIXTURE_CASE_ID, "TimelineExplorer", PE_CSV);
    // the card's own click (the details drawer) is not triggered by the button
    expect(screen.queryByRole("complementary", { name: /details/i })).toBeNull();
  });

  it("shows the server's error detail when opening fails (409)", async () => {
    vi.mocked(openIn).mockRejectedValue(new ApiError(409, "TimelineExplorer is unavailable: not installed"));
    await openPhase(/examination/i);
    const pe = await screen.findByRole("listitem", { name: "Tool run PECmd E001" });
    await userEvent.click(within(pe).getByRole("button", { name: "Open pecmd.csv in Timeline Explorer" }));
    expect(await within(pe).findByRole("alert")).toHaveTextContent("TimelineExplorer is unavailable: not installed");
  });

  it("A7: the step summary uses the server's counts and the phase card's wording", async () => {
    patch = {
      phases: detailOf(FIXTURE_CASE_ID).phases.map((p) =>
        p.phase === "examination"
          ? { ...p, info: "5/9 steps finished (4 done), 2 running", counts: { total: 9, finished: 5, done: 4, running: 2 } }
          : p,
      ),
    };
    await openPhase(/examination/i);
    const box = await screen.findByLabelText("Step summary");
    expect(within(box).getByLabelText("Steps finished")).toHaveTextContent("5/9");
    expect(within(box).getByLabelText("Steps done")).toHaveTextContent("4");
    expect(within(box).getByLabelText("Running steps")).toHaveTextContent("2");
    const card = within(screen.getByLabelText("Phase bar")).getByRole("button", { name: /examination/i });
    expect(card).toHaveTextContent("5/9 steps finished (4 done), 2 running");
  });

  it("A7: without server counts, counts the steps with the same definition", async () => {
    patch = { phases: detailOf(FIXTURE_CASE_ID).phases.map((p) => (p.phase === "examination" ? { ...p, counts: undefined } : p)) };
    await openPhase(/examination/i);
    const box = await screen.findByLabelText("Step summary");
    // finished = every final status (done, partial, failed, skipped, interrupted); done = done or partial
    expect(within(box).getByLabelText("Steps finished")).toHaveTextContent("5/5");
    expect(within(box).getByLabelText("Steps done")).toHaveTextContent("4");
  });
});

describe("Coverage", () => {
  it("shows a table per evidence item with family, tool, engine, found, parsed rows and state", async () => {
    await openPhase(/examination/i);
    const table = await screen.findByRole("table", { name: "Coverage E001 (HOST1)" });
    const head = within(table).getAllByRole("columnheader").map((h) => h.textContent);
    expect(head).toEqual(["Artifact", "Family", "Tool", "Engine", "Found", "Parsed rows", "State"]);
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(4);
    const pf = rows.find((r) => r.textContent?.includes("prefetch"))!;
    expect(pf).toHaveTextContent("PECmd");
    expect(pf).toHaveTextContent("ez");
    expect(pf).toHaveTextContent("parsed");
    expect(pf).not.toHaveClass("hl");
    const missing = rows.find((r) => r.textContent?.includes("amcache"))!;
    expect(missing).toHaveClass("hl");
    expect(missing).toHaveTextContent("missing");
    const failed = rows.find((r) => r.textContent?.includes("shimcache"))!;
    expect(failed).toHaveClass("hl");
    expect(failed).toHaveTextContent("failed");
  });

  it("shows the coverage error as text", async () => {
    vi.mocked(getCoverage).mockRejectedValue(new ApiError(500, "coverage unavailable"));
    await openPhase(/examination/i);
    expect(await screen.findByText(/coverage unavailable/)).toBeInTheDocument();
  });
});

// ---- Timeline ---------------------------------------------------------------------------------

describe("Timeline filters", () => {
  it("offers Family and Source tool selects from the facets, and hides events without a timestamp by default (A6)", async () => {
    vi.mocked(getTimeline).mockResolvedValue({
      rows: [{ event_id: 4, ts_utc: "2026-12-02T10:02:00Z", host: "HOST1", user: null, artifact: "yara", event_type: "yara_match",
        message: "YARA Synthetic_Rule matched a b.exe", raw_ref: "r", source_file: null, cited_by: [] }],
      page: 1, page_size: 100, total: 1,
    });
    await openWorkspace(/^timeline$/i);
    const fam = await screen.findByRole("combobox", { name: "Family" });
    await waitFor(() => expect(within(fam).getAllByRole("option").map((o) => o.textContent)).toEqual(["All families", "eventlogs", "malware"]));
    const src = screen.getByRole("combobox", { name: "Source tool" });
    expect(within(src).getAllByRole("option").map((o) => o.textContent)).toEqual(["All tools", "ez_evtxecmd", "yara_scan"]);
    const toggle = screen.getByRole("checkbox", { name: "Hide events without a timestamp" });
    expect(toggle).toBeChecked();
    expect(vi.mocked(getTimeline).mock.calls[0][1]).toMatchObject({ has_ts: true });
    // YARA events are in the timeline, artifact yara
    const table = await screen.findByRole("table", { name: "Timeline" });
    expect(table).toHaveTextContent("yara");

    await userEvent.selectOptions(fam, "malware");
    await userEvent.selectOptions(src, "yara_scan");
    await userEvent.click(screen.getByRole("button", { name: "Apply filters" }));
    await waitFor(() => expect(vi.mocked(getTimeline).mock.lastCall?.[1]).toMatchObject({ family: "malware", parser: "yara_scan", has_ts: true }));

    await userEvent.click(toggle);
    await waitFor(() => expect(vi.mocked(getTimeline).mock.lastCall?.[1]).toMatchObject({ has_ts: false, family: "malware" }));
  });

  it("still works when the facets cannot be loaded", async () => {
    vi.mocked(getTimelineFacets).mockRejectedValue(new ApiError(503, "busy"));
    await openWorkspace(/^timeline$/i);
    const fam = await screen.findByRole("combobox", { name: "Family" });
    expect(within(fam).getAllByRole("option")).toHaveLength(1);
    await waitFor(() => expect(getTimeline).toHaveBeenCalled());
  });
});

// ---- YARA hits --------------------------------------------------------------------------------

describe("YARA hits", () => {
  it("lists yara_scan detections with severity, rule, path and file sha256 in Analysis", async () => {
    await openPhase(/analysis/i);
    const table = await screen.findByRole("table", { name: "YARA hits" });
    expect(getDetections).toHaveBeenCalledWith(FIXTURE_CASE_ID, expect.objectContaining({ parser: "yara_scan" }));
    const row = within(table).getAllByRole("row")[1];
    expect(row).toHaveTextContent("high");
    expect(row).toHaveTextContent("Synthetic_Rule");
    expect(row).toHaveTextContent("C:/Users/u/Desktop/a b.exe");
    expect(row).toHaveTextContent(SHA);
  });

  it("explains no hits and a busy database", async () => {
    vi.mocked(getDetections).mockResolvedValue({ rows: [], page: 1, page_size: 100, total: 0 });
    await openPhase(/analysis/i);
    expect(await screen.findByText(/no yara hits/i)).toBeInTheDocument();
    cleanup();
    vi.mocked(getDetections).mockRejectedValue(new ApiError(503, "the case database is in use by the running case"));
    await openPhase(/analysis/i);
    expect(await screen.findByText(/in use by the running case/)).toBeInTheDocument();
  });
});

// ---- New case / Stop / Resume -------------------------------------------------------------------

describe("New case, Stop and Resume", () => {
  async function fillNewCase(id: string) {
    await userEvent.click(within(header()).getByRole("button", { name: "New case" }));
    const form = await screen.findByRole("form", { name: "New case" });
    await userEvent.type(within(form).getByLabelText("Case id"), id);
    await userEvent.type(within(form).getByLabelText(/Evidence paths/), "D:/ev dir/a.E01{enter}D:/ev dir/b.csv");
    await userEvent.type(within(form).getByLabelText("Brief"), "look at it");
    return form;
  }

  it("creates a case from the form and switches to it", async () => {
    render(<App />);
    await screen.findByLabelText("Phase bar");
    const form = await fillNewCase("c-new");
    await userEvent.click(within(form).getByRole("button", { name: "Start case" }));
    expect(createCase).toHaveBeenCalledWith({ case: "c-new", evidence_paths: ["D:/ev dir/a.E01", "D:/ev dir/b.csv"], brief: "look at it" });
    await waitFor(() => expect(vi.mocked(listCases).mock.calls.length).toBeGreaterThan(1));
  });

  it("offers Resume on 409 and posts resume: true", async () => {
    vi.mocked(createCase).mockRejectedValueOnce(new ApiError(409, "case already exists"));
    render(<App />);
    await screen.findByLabelText("Phase bar");
    const form = await fillNewCase("c-new");
    await userEvent.click(within(form).getByRole("button", { name: "Start case" }));
    expect(await within(form).findByRole("alert")).toHaveTextContent("case already exists");
    await userEvent.click(within(form).getByRole("button", { name: "Resume c-new" }));
    expect(createCase).toHaveBeenLastCalledWith(
      { case: "c-new", evidence_paths: ["D:/ev dir/a.E01", "D:/ev dir/b.csv"], brief: "look at it" },
      { resume: true },
    );
  });

  it("links the New case form to the model API key panel", async () => {
    render(<App />);
    await screen.findByLabelText("Phase bar");
    await userEvent.click(within(header()).getByRole("button", { name: "New case" }));
    const form = await screen.findByRole("form", { name: "New case" });
    await userEvent.click(within(form).getByRole("button", { name: "Model API key" }));
    expect(await screen.findByRole("region", { name: "Model API key" })).toBeInTheDocument();
  });

  it("shows the New case form when there are no cases", async () => {
    vi.mocked(listCases).mockResolvedValue([]);
    render(<App />);
    expect(await screen.findByRole("form", { name: "New case" })).toBeInTheDocument();
  });

  it("asks before stopping a live run", async () => {
    render(<App />);
    await screen.findByLabelText("Phase bar");
    await userEvent.click(within(header()).getByRole("button", { name: "Stop run" }));
    const confirm = screen.getByRole("group", { name: "Confirm stop" });
    expect(stopCase).not.toHaveBeenCalled();
    await userEvent.click(within(confirm).getByRole("button", { name: "Cancel" }));
    expect(stopCase).not.toHaveBeenCalled();
    expect(screen.queryByRole("group", { name: "Confirm stop" })).toBeNull();
    await userEvent.click(within(header()).getByRole("button", { name: "Stop run" }));
    await userEvent.click(within(screen.getByRole("group", { name: "Confirm stop" })).getByRole("button", { name: "Yes, stop the run" }));
    expect(stopCase).toHaveBeenCalledWith(FIXTURE_CASE_ID);
  });

  it("shows the stop error from the server", async () => {
    vi.mocked(stopCase).mockRejectedValue(new ApiError(409, "no run in progress"));
    render(<App />);
    await screen.findByLabelText("Phase bar");
    await userEvent.click(within(header()).getByRole("button", { name: "Stop run" }));
    await userEvent.click(within(screen.getByRole("group", { name: "Confirm stop" })).getByRole("button", { name: "Yes, stop the run" }));
    expect(await within(header()).findByRole("alert")).toHaveTextContent("no run in progress");
  });

  it("offers Resume when the last run failed or was interrupted, with the run's evidence paths", async () => {
    patch = { status: "failed", evidence_paths: ["D:/evidence/WS01-disk.E01"] };
    render(<App />);
    await screen.findByLabelText("Phase bar");
    expect(within(header()).queryByRole("button", { name: "Stop run" })).toBeNull();
    await userEvent.click(within(header()).getByRole("button", { name: "Resume run" }));
    expect(createCase).toHaveBeenCalledWith(
      { case: FIXTURE_CASE_ID, evidence_paths: ["D:/evidence/WS01-disk.E01"], brief: fx.detail.brief },
      { resume: true },
    );
  });

  it("does not offer Resume for a running or a finished case", async () => {
    patch = { status: "done", evidence_paths: ["D:/x"] };
    render(<App />);
    await screen.findByLabelText("Phase bar");
    expect(within(header()).queryByRole("button", { name: "Resume run" })).toBeNull();
    expect(within(header()).queryByRole("button", { name: "Stop run" })).toBeNull();
  });
});

// ---- A1 questions -------------------------------------------------------------------------------

describe("A1: answering questions in the console", () => {
  it("posts an answer per open question and keeps the dfir answer command", async () => {
    await openWorkspace(/questions/i);
    const box = await screen.findByLabelText("Answer Q2");
    await userEvent.type(box, "Europe/Berlin");
    await userEvent.click(screen.getByRole("button", { name: "Submit answer to Q2" }));
    expect(answerQuestion).toHaveBeenCalledWith(FIXTURE_CASE_ID, "Q2", "Europe/Berlin");
    expect(screen.getByText(/dfir answer --case-dir .* Q2 <value>/)).toBeInTheDocument();
  });

  it("offers the guesses as a select for a log type confirmation", async () => {
    await openWorkspace(/questions/i);
    const sel = await screen.findByRole("combobox", { name: "Answer Q1" });
    expect(within(sel).getAllByRole("option").map((o) => (o as HTMLOptionElement).value)).toEqual(["yes", "crowdstrike_fdr", "generic_csv"]);
    await userEvent.selectOptions(sel, "generic_csv");
    await userEvent.click(screen.getByRole("button", { name: "Submit answer to Q1" }));
    expect(answerQuestion).toHaveBeenCalledWith(FIXTURE_CASE_ID, "Q1", "generic_csv");
  });

  it("shows the server's error detail", async () => {
    vi.mocked(answerQuestion).mockRejectedValue(new ApiError(400, "Q2: not a timezone: Mars/Base"));
    await openWorkspace(/questions/i);
    await userEvent.type(await screen.findByLabelText("Answer Q2"), "Mars/Base");
    await userEvent.click(screen.getByRole("button", { name: "Submit answer to Q2" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Q2: not a timezone: Mars/Base");
  });

  it("uses a password box for an archive password and a number box for a year", async () => {
    const extra: Question[] = [
      { id: "Q7", kind: "archive", evidence_id: "E009", label: "a.zip", text: "a.zip could not be unpacked: password", samples: [], guesses: [], status: "open", answer: null, answered_utc: null, applied: false },
      { id: "Q8", kind: "year", evidence_id: "E002", label: "syslog", text: "Which year?", samples: [], guesses: [], status: "open", answer: null, answered_utc: null, applied: false },
    ];
    vi.mocked(getQuestions).mockResolvedValue([...structuredClone(fx.questions), ...extra]);
    await openWorkspace(/questions/i);
    const pw = await screen.findByLabelText("Answer Q7");
    expect(pw).toHaveAttribute("type", "password");
    expect(pw).toHaveAttribute("autocomplete", "new-password");
    expect(screen.getByLabelText("Answer Q8")).toHaveAttribute("type", "number");
  });
});

// ---- A2 analysis banner -------------------------------------------------------------------------

describe("A2: analysis skipped / failed banner", () => {
  it("shows the skipped banner with the fix line on the overview and Analysis, linked to the key panel", async () => {
    patch = { analysis: { state: "skipped", reason: "no model credentials", fix: "set ANTHROPIC_API_KEY (or configure config/models.yaml) and resume the case" } };
    render(<App />);
    const banner = await screen.findByRole("alert", { name: "AI analysis" });
    expect(banner).toHaveTextContent("AI analysis skipped: no model credentials");
    expect(banner).toHaveTextContent("ANTHROPIC_API_KEY");
    await userEvent.click(within(banner).getByRole("button", { name: "Model API key" }));
    expect(await screen.findByRole("region", { name: "Model API key" })).toBeInTheDocument();
    await userEvent.click(within(screen.getByLabelText("Phase bar")).getByRole("button", { name: /analysis/i }));
    await waitFor(() => expect(within(screen.getByRole("tabpanel")).getByRole("alert", { name: "AI analysis" })).toBeInTheDocument());
  });

  it("shows the failure reason", async () => {
    patch = { analysis: { state: "failed", reason: "model returned 401", fix: null } };
    render(<App />);
    expect(await screen.findByRole("alert", { name: "AI analysis" })).toHaveTextContent("AI analysis failed: model returned 401");
  });

  it("shows no banner when the analysis ran or has not started", async () => {
    patch = { analysis: { state: "ran", reason: null, fix: null } };
    render(<App />);
    await screen.findByLabelText("Phase bar");
    expect(screen.queryByRole("alert", { name: "AI analysis" })).toBeNull();
  });
});

// ---- A3 / A4 evidence -------------------------------------------------------------------------

describe("A3/A4: evidence processing and counts", () => {
  it("shows the processing status; pending is not shown once the item was processed", async () => {
    const ev = structuredClone(fx.evidence);
    ev[0].processing = "parsed_with_limitations";
    ev[1].processing = "parsed";
    ev[2].processing = "not_started";
    vi.mocked(getEvidence).mockResolvedValue(ev);
    await openWorkspace(/^evidence$/i);
    const table = await screen.findByRole("table", { name: "Evidence" });
    const row = (id: string) => within(table).getByText(id).closest("tr")!;
    expect(row("E001")).toHaveTextContent("parsed with limitations");
    expect(row("E001")).not.toHaveTextContent("pending");
    expect(row("E002")).toHaveTextContent("parsed");
    expect(row("E002")).not.toHaveTextContent("pending");
    expect(row("E003")).toHaveTextContent("not started");
    expect(row("E003")).toHaveTextContent("encrypted");
  });

  it("uses the server's counts and labels for Identification and Preservation", async () => {
    patch = {
      phases: detailOf(FIXTURE_CASE_ID).phases.map((p) =>
        p.phase === "identification" ? { ...p, info: "2 items (+1 attached)" } : p.phase === "preservation" ? { ...p, info: "1/2 hashed (+1 attached)" } : p,
      ),
    };
    const panel = await openPhase(/identification/i);
    expect(within(panel).getByText("2 items (+1 attached)")).toBeInTheDocument();
    await userEvent.click(within(screen.getByLabelText("Phase bar")).getByRole("button", { name: /preservation/i }));
    expect(await within(screen.getByRole("tabpanel")).findByText("1/2 hashed (+1 attached)")).toBeInTheDocument();
  });

  it("Preservation does not say pending for an unhashed item", async () => {
    const ev = structuredClone(fx.evidence);
    ev[0].sha256 = null;
    vi.mocked(getEvidence).mockResolvedValue(ev);
    const panel = await openPhase(/preservation/i);
    const table = await within(panel).findByRole("table", { name: "Preserved evidence" });
    expect(within(table).getByText("E001").closest("tr")).not.toHaveTextContent("pending");
  });
});

// ---- A8 key panel -------------------------------------------------------------------------------

describe("A8: model API key panel", () => {
  const fakeKey = () => ["fake", "value", "for", "tests", String(Math.floor(Math.random() * 1e6))].join("-");

  async function openKeys() {
    render(<App />);
    await screen.findByLabelText("Phase bar");
    await userEvent.click(within(header()).getByRole("button", { name: "Model API key" }));
    return screen.findByRole("region", { name: "Model API key" });
  }

  it("shows present/absent and the source only", async () => {
    vi.mocked(getKeyStatus).mockResolvedValue({ providers: [
      { name: "anthropic", present: true, source: "keyring" },
      { name: "openai", present: false, source: null },
    ] });
    const panel = await openKeys();
    const a = await within(panel).findByRole("row", { name: /anthropic/ });
    expect(a).toHaveTextContent("present");
    expect(a).toHaveTextContent("keyring");
    expect(within(panel).getByRole("row", { name: /openai/ })).toHaveTextContent("absent");
  });

  it("saves a key from a password box with autofill off, clears it and never renders it", async () => {
    const key = fakeKey();
    const panel = await openKeys();
    const input = await within(panel).findByLabelText("API key for anthropic");
    expect(input).toHaveAttribute("type", "password");
    expect(input).toHaveAttribute("autocomplete", "new-password");
    expect(input.closest("form")).toHaveAttribute("autocomplete", "off");
    await userEvent.type(input, key);
    await userEvent.click(within(panel).getByRole("button", { name: "Save anthropic key" }));
    expect(saveKey).toHaveBeenCalledWith("anthropic", key);
    await waitFor(() => expect(input).toHaveValue(""));
    expect(document.body.textContent).not.toContain(key);
    await waitFor(() => expect(vi.mocked(getKeyStatus).mock.calls.length).toBeGreaterThan(1));
  });

  it("removes a key and shows the server's error without the key", async () => {
    vi.mocked(getKeyStatus).mockResolvedValue({ providers: [{ name: "anthropic", present: true, source: "keyring" }] });
    const panel = await openKeys();
    await userEvent.click(await within(panel).findByRole("button", { name: "Remove anthropic key" }));
    expect(deleteKey).toHaveBeenCalledWith("anthropic");
    const key = fakeKey();
    vi.mocked(saveKey).mockRejectedValue(new ApiError(503, "the credential store is not available"));
    await userEvent.type(within(panel).getByLabelText("API key for anthropic"), key);
    await userEvent.click(within(panel).getByRole("button", { name: "Save anthropic key" }));
    expect(await within(panel).findByRole("alert")).toHaveTextContent("the credential store is not available");
    expect(document.body.textContent).not.toContain(key);
  });
});
