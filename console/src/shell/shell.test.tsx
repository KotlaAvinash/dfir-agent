import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ActivityRecord, CaseDetail, CaseSummary, ConnectionState } from "../api/types";
import { buildFixtureCases, FIXTURE_CASE_ID, LEGACY_CASE_ID } from "../../mock/fixture-case";

const cases = buildFixtureCases();

vi.mock("../api/client", () => ({
  listCases: vi.fn(),
  getCase: vi.fn(),
  getActivity: vi.fn(),
  getSteps: vi.fn(),
  getAgents: vi.fn(),
  getFindings: vi.fn(),
  getTimeline: vi.fn(),
  getPhaseLog: vi.fn(),
  getCoverage: vi.fn(async () => ({ items: [] })),
  getTimelineFacets: vi.fn(async () => ({ families: [], parsers: [], artifacts: [] })),
  getDetections: vi.fn(async () => ({ rows: [], page: 1, page_size: 200, total: 0 })),
  fileUrl: (id: string, path: string) => `/api/cases/${encodeURIComponent(id)}/files?path=${encodeURIComponent(path)}`,
}));
vi.mock("../api/sse", () => ({ subscribeActivity: vi.fn() }));

import { getActivity, getAgents, getCase, getFindings, getPhaseLog, getSteps, getTimeline, listCases } from "../api/client";
import { subscribeActivity } from "../api/sse";
import { App } from "../App";

let push: (r: ActivityRecord) => void = () => {};
let setConn: (s: ConnectionState) => void = () => {};
let unsubscribe = vi.fn();

function summary(d: CaseDetail): CaseSummary {
  return {
    id: d.id, status: d.status, phase: d.phase, started: d.started,
    evidence_count: d.evidence_count, finding_count: d.finding_count, event_count: d.event_count,
  };
}

function record(over: Partial<ActivityRecord>): ActivityRecord {
  const seq = over.seq ?? 100000;
  return {
    seq, action_id: seq, run_id: "r1", ts_start: "2026-12-04T11:00:00.000Z", ts_end: null, duration_s: null,
    phase: "examination", kind: "step_started", actor: "tool:x", action: "x", evidence_id: null, tool: null,
    tool_version: null, command: null, inputs: null, outputs: [], status: "started", message: null,
    error: null, details: null, ...over,
  };
}

function detailOf(id: string, patch: Partial<CaseDetail> = {}): CaseDetail {
  return { ...structuredClone(cases[id].detail), ...patch };
}

beforeEach(() => {
  localStorage.clear();
  unsubscribe = vi.fn();
  vi.mocked(listCases).mockResolvedValue(Object.values(cases).map((c) => summary(c.detail)));
  vi.mocked(getCase).mockImplementation(async (id: string) => detailOf(id));
  vi.mocked(getActivity).mockResolvedValue({ records: [], next_after_seq: null, total: 0 });
  vi.mocked(getSteps).mockResolvedValue([]);
  vi.mocked(getAgents).mockResolvedValue([]);
  vi.mocked(getFindings).mockResolvedValue([]);
  vi.mocked(getTimeline).mockResolvedValue({ rows: [], page: 1, page_size: 100, total: 0 });
  vi.mocked(getPhaseLog).mockImplementation(async (_id, phase) => ({
    phase,
    files: [],
    log: { path: "logs/phase.log", size: 0, offset: 0, next_offset: 0, text: "", truncated: false },
  }));
  vi.mocked(subscribeActivity).mockImplementation((_id, _seq, onRecord, onState) => {
    push = onRecord;
    setConn = onState;
    onState("connected");
    return unsubscribe;
  });
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

async function ready() {
  await screen.findByRole("tablist");
  await screen.findByLabelText("Phase bar");
}

const card = (name: RegExp) => within(screen.getByLabelText("Phase bar")).getByRole("button", { name });
const tabNames = () => screen.getAllByRole("tab").map((t) => t.textContent?.replace("×", "").trim());

describe("phase bar and tabs", () => {
  it("opens a phase tab once; a second click focuses it", async () => {
    const user = userEvent.setup();
    render(<App />);
    await ready();
    expect(screen.getAllByRole("tab")).toHaveLength(1);

    await user.click(card(/examination/i));
    expect(screen.getAllByRole("tab")).toHaveLength(2);
    const tab = screen.getByRole("tab", { name: /examination/i });
    expect(tab).toHaveAttribute("aria-selected", "true");

    await user.click(screen.getByRole("tab", { name: /live overview/i }));
    expect(tab).toHaveAttribute("aria-selected", "false");

    await user.click(card(/examination/i));
    expect(screen.getAllByRole("tab")).toHaveLength(2);
    expect(screen.getByRole("tab", { name: /examination/i })).toHaveAttribute("aria-selected", "true");
  });

  it("renders five phase cards with progress, info line and a pulsing dot while running", async () => {
    render(<App />);
    await ready();
    const bar = screen.getByLabelText("Phase bar");
    const cards = within(bar).getAllByRole("button");
    expect(cards).toHaveLength(5);
    const exam = within(bar).getByRole("button", { name: /examination/i });
    expect(exam).toHaveClass("active");
    expect(within(exam).getByRole("progressbar")).toHaveAttribute("aria-valuenow");
    expect(exam.textContent).toMatch(/steps/);
    expect(within(bar).getByRole("button", { name: /identification/i })).toHaveClass("done");
  });

  it("styles failed and interrupted phases", async () => {
    const d = detailOf(FIXTURE_CASE_ID);
    d.phases = d.phases.map((p) =>
      p.phase === "analysis" ? { ...p, status: "failed" } : p.phase === "reporting" ? { ...p, status: "interrupted" } : p,
    );
    vi.mocked(getCase).mockResolvedValue(d);
    render(<App />);
    await ready();
    expect(card(/analysis/i)).toHaveClass("failed");
    expect(card(/reporting/i)).toHaveClass("interrupted");
  });

  it("opens workspace tabs once and shows a Questions badge only when questions are open", async () => {
    const user = userEvent.setup();
    render(<App />);
    await ready();
    const ws = screen.getByRole("navigation", { name: "Workspace" });
    for (const n of ["Evidence", "Timeline", "Findings", "Agents", "Custody", "Activity log"]) {
      expect(within(ws).getByRole("button", { name: n })).toBeInTheDocument();
    }
    const q = within(ws).getByRole("button", { name: /questions/i });
    expect(q).toHaveTextContent("2");
    await user.click(within(ws).getByRole("button", { name: "Timeline" }));
    await user.click(within(ws).getByRole("button", { name: "Timeline" }));
    expect(tabNames()).toEqual(["Live overview", "Timeline"]);
  });

  it("hides the Questions button when none are open", async () => {
    vi.mocked(getCase).mockResolvedValue(detailOf(FIXTURE_CASE_ID, { open_questions: 0 }));
    render(<App />);
    await ready();
    expect(screen.queryByRole("button", { name: /questions/i })).not.toBeInTheDocument();
  });

  it("keeps Live overview permanent and closes other tabs with their x and Ctrl+W", async () => {
    const user = userEvent.setup();
    render(<App />);
    await ready();
    expect(screen.queryByRole("button", { name: /close live overview/i })).not.toBeInTheDocument();

    await user.click(card(/examination/i));
    await user.click(card(/analysis/i));
    expect(tabNames()).toEqual(["Live overview", "Examination", "Analysis"]);

    await user.keyboard("{Control>}w{/Control}");
    expect(screen.queryByRole("tab", { name: /analysis/i })).not.toBeInTheDocument();
    expect(screen.getByRole("tab", { name: /examination/i })).toHaveAttribute("aria-selected", "true");

    await user.click(screen.getByRole("tab", { name: /live overview/i }));
    await user.keyboard("{Control>}w{/Control}");
    expect(screen.getByRole("tab", { name: /live overview/i })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: /examination/i })).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /close examination/i }));
    expect(screen.getAllByRole("tab")).toHaveLength(1);
  });

  it("remembers open tabs per case across remounts", async () => {
    const user = userEvent.setup();
    const first = render(<App />);
    await ready();
    await user.click(card(/examination/i));
    await user.click(within(screen.getByRole("navigation", { name: "Workspace" })).getByRole("button", { name: "Findings" }));
    expect(JSON.parse(localStorage.getItem(`dfir.tabs.${FIXTURE_CASE_ID}`) ?? "null")).toBeTruthy();
    first.unmount();

    render(<App />);
    await ready();
    expect(screen.getAllByRole("tab")).toHaveLength(3);
    expect(screen.getByRole("tab", { name: /findings/i })).toHaveAttribute("aria-selected", "true");
  });

  it("keeps tabs separate per case", async () => {
    const user = userEvent.setup();
    render(<App />);
    await ready();
    await user.click(card(/examination/i));
    await user.selectOptions(screen.getByLabelText("Case"), LEGACY_CASE_ID);
    await waitFor(() => expect(screen.getByLabelText("Case")).toHaveValue(LEGACY_CASE_ID));
    await screen.findByRole("tablist");
    expect(screen.getAllByRole("tab")).toHaveLength(1);
    expect(unsubscribe).toHaveBeenCalled();
  });

  it("ignores corrupt or unknown stored tabs", async () => {
    localStorage.setItem(`dfir.tabs.${FIXTURE_CASE_ID}`, JSON.stringify({ open: ["phase:bogus", "ws:custody", 7], active: "nope" }));
    render(<App />);
    await ready();
    expect(tabNames()).toEqual(["Live overview", "Custody"]);
    expect(screen.getByRole("tab", { name: /live overview/i })).toHaveAttribute("aria-selected", "true");
    cleanup();
    localStorage.setItem(`dfir.tabs.${FIXTURE_CASE_ID}`, "{not json");
    render(<App />);
    await ready();
    expect(screen.getAllByRole("tab")).toHaveLength(1);
  });
});

describe("header", () => {
  it("shows case switcher, run status, elapsed time and counters", async () => {
    render(<App />);
    await ready();
    const header = screen.getByRole("banner");
    expect(within(header).getByLabelText("Case")).toHaveValue(FIXTURE_CASE_ID);
    expect(within(header).getByLabelText("Case").querySelectorAll("option")).toHaveLength(2);
    expect(within(header).getByText("Running")).toBeInTheDocument();
    const d = cases[FIXTURE_CASE_ID].detail;
    expect(within(header).getByLabelText("Elapsed time")).toHaveTextContent(/\d+:\d\d:\d\d/);
    expect(within(header).getByLabelText("Agents active")).toHaveTextContent(String(d.agents_active));
    expect(within(header).getByLabelText("Tools running")).toHaveTextContent(String(d.tools_running));
    expect(within(header).getByLabelText("Events")).toHaveTextContent(d.event_count.toLocaleString());
    expect(within(header).getByLabelText("Findings")).toHaveTextContent(String(d.finding_count));
  });

  it("updates counters, status and phases as live records arrive", async () => {
    render(<App />);
    await ready();
    const d = cases[FIXTURE_CASE_ID].detail;
    const header = screen.getByRole("banner");
    expect(subscribeActivity).toHaveBeenCalledWith(FIXTURE_CASE_ID, d.last_seq, expect.any(Function), expect.any(Function));

    act(() => {
      push(record({ seq: d.last_seq + 1, kind: "step_started", status: "started" }));
      push(record({ seq: d.last_seq + 2, kind: "finding_recorded", phase: "analysis", status: "done" }));
      push(record({ seq: d.last_seq + 3, kind: "agent_started", phase: "analysis", status: "started" }));
    });
    await waitFor(() => expect(within(header).getByLabelText("Findings")).toHaveTextContent(String(d.finding_count + 1)));
    expect(within(header).getByLabelText("Tools running")).toHaveTextContent(String(d.tools_running + 1));
    expect(within(header).getByLabelText("Agents active")).toHaveTextContent(String(d.agents_active + 1));

    act(() => {
      push(
        record({
          seq: d.last_seq + 4, kind: "step_finished", action_id: d.last_seq + 1, status: "done",
          outputs: [{ path: "03_parsed/x.csv", folder: null, file: "x.csv", format: "csv", size_bytes: 1, sha256: null, rows: 250 }],
        }),
      );
      push(record({ seq: d.last_seq + 5, kind: "phase_finished", phase: "examination", status: "done" }));
    });
    await waitFor(() => expect(within(header).getByLabelText("Tools running")).toHaveTextContent(String(d.tools_running)));
    expect(within(header).getByLabelText("Events")).toHaveTextContent((d.event_count + 250).toLocaleString());
    expect(card(/examination/i)).toHaveClass("done");

    act(() => push(record({ seq: d.last_seq + 6, kind: "run_finished", phase: "reporting", status: "done" })));
    await waitFor(() => expect(within(header).getByText("Done")).toBeInTheDocument());
    expect(within(header).getByLabelText("Agents active")).toHaveTextContent("0");
    expect(within(header).getByLabelText("Tools running")).toHaveTextContent("0");
  });

  it("does not double count a record already included in a refetched case", async () => {
    render(<App />);
    await ready();
    const d = cases[FIXTURE_CASE_ID].detail;
    const header = screen.getByRole("banner");
    // the server snapshot now already includes the new finding
    vi.mocked(getCase).mockImplementation(async (id) =>
      detailOf(id, { finding_count: d.finding_count + 1, last_seq: d.last_seq + 1 }),
    );
    act(() => push(record({ seq: d.last_seq + 1, kind: "finding_recorded", phase: "analysis", status: "done" })));
    await waitFor(() => expect(getCase).toHaveBeenCalledTimes(2), { timeout: 4000 });
    await waitFor(() => expect(within(header).getByLabelText("Findings")).toHaveTextContent(String(d.finding_count + 1)));
  });

  it("shows when the live connection is reconnecting", async () => {
    render(<App />);
    await ready();
    act(() => setConn("reconnecting"));
    expect(screen.getByRole("status", { name: /connection/i })).toHaveTextContent(/reconnecting/i);
  });
});

describe("drawer", () => {
  async function withSampleRecord() {
    const d = cases[FIXTURE_CASE_ID].detail;
    act(() =>
      push(record({ seq: d.last_seq + 1, kind: "agent_step", actor: "agent:lead", message: "Sample record message", tool: "hayabusa", status: "done" })),
    );
    return screen.findByRole("button", { name: /sample record message/i });
  }

  it("opens on a click and closes with Esc", async () => {
    const user = userEvent.setup();
    render(<App />);
    await ready();
    expect(screen.queryByRole("complementary", { name: /details/i })).not.toBeInTheDocument();
    await user.click(await withSampleRecord());
    const drawer = screen.getByRole("complementary", { name: /details/i });
    expect(drawer).toHaveTextContent("hayabusa");
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("complementary", { name: /details/i })).not.toBeInTheDocument();
  });

  it("closes with its close button", async () => {
    const user = userEvent.setup();
    render(<App />);
    await ready();
    await user.click(await withSampleRecord());
    await user.click(screen.getByRole("button", { name: /close details/i }));
    expect(screen.queryByRole("complementary", { name: /details/i })).not.toBeInTheDocument();
  });

  it("stays open with its content across live updates", async () => {
    const user = userEvent.setup();
    render(<App />);
    await ready();
    await user.click(await withSampleRecord());
    const d = cases[FIXTURE_CASE_ID].detail;
    act(() => {
      for (let i = 2; i < 30; i++) push(record({ seq: d.last_seq + i, kind: "finding_recorded", phase: "analysis", status: "done" }));
    });
    await waitFor(() => expect(within(screen.getByRole("banner")).getByLabelText("Findings")).toHaveTextContent(String(d.finding_count + 28)));
    expect(screen.getByRole("complementary", { name: /details/i })).toHaveTextContent("Sample record message");
  });

  it("renders untrusted record text as text", async () => {
    const user = userEvent.setup();
    render(<App />);
    await ready();
    const d = cases[FIXTURE_CASE_ID].detail;
    act(() => push(record({ seq: d.last_seq + 1, kind: "agent_step", actor: "agent:lead", message: "<img src=x onerror=alert(1)>", status: "done" })));
    await user.click(await screen.findByRole("button", { name: /<img src=x/ }));
    expect(screen.getByRole("complementary", { name: /details/i })).toHaveTextContent("<img src=x onerror=alert(1)>");
    expect(document.querySelector("img")).toBeNull();
  });
});

describe("empty and legacy states", () => {
  beforeEach(() => {
    localStorage.setItem("dfir.case", LEGACY_CASE_ID);
  });

  it("explains a case that predates the console and keeps every control usable", async () => {
    const user = userEvent.setup();
    render(<App />);
    await ready();
    expect(screen.getByRole("alert")).toHaveTextContent(/predates the console/i);
    const header = screen.getByRole("banner");
    expect(within(header).getByText("Idle")).toBeInTheDocument();
    expect(within(header).getByLabelText("Elapsed time")).toHaveTextContent("—");
    expect(within(header).getByLabelText("Findings")).toHaveTextContent("0");
    const bar = screen.getByLabelText("Phase bar");
    expect(within(bar).getAllByRole("button")).toHaveLength(5);
    expect(bar.textContent).toMatch(/not started/i);
    expect(screen.queryByRole("button", { name: /questions/i })).not.toBeInTheDocument();
    await user.click(within(bar).getByRole("button", { name: /examination/i }));
    expect(screen.getByRole("tab", { name: /examination/i })).toBeInTheDocument();
    expect(screen.getByRole("tabpanel")).toHaveTextContent(/no activity log/i);
  });

  it("does not subscribe to a stream for a case with no activity log", async () => {
    render(<App />);
    await ready();
    expect(subscribeActivity).not.toHaveBeenCalled();
  });
});

describe("loading and error states", () => {
  it("shows a message when there are no cases", async () => {
    vi.mocked(listCases).mockResolvedValue([]);
    render(<App />);
    expect(await screen.findByText(/no cases/i)).toBeInTheDocument();
  });

  it("shows the error and a retry when the case list fails", async () => {
    const user = userEvent.setup();
    vi.mocked(listCases).mockRejectedValueOnce(new Error("boom"));
    render(<App />);
    expect(await screen.findByRole("alert")).toHaveTextContent(/boom/);
    await user.click(screen.getByRole("button", { name: /retry/i }));
    await ready();
  });

  it("shows the error when a case fails to load, and the switcher still works", async () => {
    vi.mocked(getCase).mockImplementation(async (id: string) => {
      if (id === FIXTURE_CASE_ID) throw new Error("case unreadable");
      return detailOf(id);
    });
    const user = userEvent.setup();
    render(<App />);
    expect(await screen.findByRole("alert")).toHaveTextContent(/case unreadable/);
    await user.selectOptions(screen.getByLabelText("Case"), LEGACY_CASE_ID);
    await ready();
  });
});
