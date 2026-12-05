import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildFixtureCases, FIXTURE_CASE_ID, LEGACY_CASE_ID } from "../../mock/fixture-case";
import type { ActivityRecord, CaseDetail, CaseSummary, ConnectionState } from "../api/types";

const cases = buildFixtureCases();
const fx = cases[FIXTURE_CASE_ID];

vi.mock("../api/client", () => ({
  listCases: vi.fn(),
  getCase: vi.fn(),
  getActivity: vi.fn(),
  getSteps: vi.fn(),
  getAgents: vi.fn(),
  getFindings: vi.fn(),
}));
vi.mock("../api/sse", () => ({ subscribeActivity: vi.fn() }));

import { getActivity, getAgents, getCase, getFindings, getSteps, listCases } from "../api/client";
import { subscribeActivity } from "../api/sse";
import { App } from "../App";

let push: (r: ActivityRecord) => void = () => {};
let setConn: (s: ConnectionState) => void = () => {};

const LAST = fx.detail.last_seq;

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

beforeEach(() => {
  localStorage.clear();
  vi.mocked(listCases).mockResolvedValue(Object.values(cases).map((c) => summary(c.detail)));
  vi.mocked(getCase).mockImplementation(async (id: string) => detailOf(id));
  vi.mocked(getActivity).mockImplementation(async (id: string, p) => {
    const all = cases[id].activity.filter((r) => r.seq > (p?.after_seq ?? 0));
    const records = all.slice(0, p?.limit ?? 200);
    return { records, next_after_seq: null, total: all.length };
  });
  vi.mocked(getSteps).mockImplementation(async (id: string) => structuredClone(cases[id].steps));
  vi.mocked(getAgents).mockImplementation(async (id: string) => structuredClone(cases[id].agents));
  vi.mocked(getFindings).mockImplementation(async (id: string) =>
    cases[id].findings.map(({ cited_events: _c, ...f }) => structuredClone(f)),
  );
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

async function ready() {
  await screen.findByRole("tablist");
  await screen.findByLabelText("Live agent feed");
}

const feed = () => screen.getByLabelText("Live agent feed");
const feedRows = () => within(feed()).getAllByRole("listitem");

describe("live overview content", () => {
  it("shows phase, counters, worker slots, agent feed, findings and the connection", async () => {
    render(<App />);
    await ready();
    const main = screen.getByRole("tabpanel");

    expect(within(main).getByLabelText("Current phase")).toHaveTextContent(/examination/i);
    expect(within(main).getByLabelText("Agents active")).toHaveTextContent(String(fx.detail.agents_active));
    expect(within(main).getByRole("status", { name: /live updates/i })).toHaveTextContent(/live/i);

    const slots = within(within(main).getByLabelText("Worker slots")).getAllByRole("listitem");
    expect(slots).toHaveLength(8);
    const busy = fx.steps.filter((s) => s.status === "running");
    expect(busy.length).toBeGreaterThan(0);
    for (const s of busy) expect(slots[s.worker_slot as number]).toHaveTextContent(s.tool);
    expect(slots[0]).toHaveTextContent(/free/i);

    expect(feedRows().length).toBeGreaterThan(5);
    const findings = within(main).getByLabelText("Latest findings");
    expect(within(findings).getAllByRole("listitem")).toHaveLength(5);
    expect(findings).toHaveTextContent(/T\d{4}/);
    expect(findings).toHaveTextContent(/verified|draft|rejected/i);
    expect(findings).toHaveTextContent(/critical|high|medium|low/i);
  });

  it("shows a clear state for a case with no activity log", async () => {
    localStorage.setItem("dfir.case", LEGACY_CASE_ID);
    render(<App />);
    await screen.findByRole("tablist");
    expect(await screen.findByText(/no activity log/i, { selector: "p" })).toBeInTheDocument();
    expect(subscribeActivity).not.toHaveBeenCalled();
    expect(getActivity).not.toHaveBeenCalled();
  });

  it("explains an empty agent feed and empty findings", async () => {
    vi.mocked(getActivity).mockResolvedValue({ records: [], next_after_seq: null, total: 0 });
    vi.mocked(getFindings).mockResolvedValue([]);
    vi.mocked(getSteps).mockResolvedValue([]);
    render(<App />);
    await screen.findByRole("tablist");
    expect(await screen.findByText(/no agent activity yet/i)).toBeInTheDocument();
    expect(screen.getByText(/no findings yet/i)).toBeInTheDocument();
  });

  it("shows when the connection drops", async () => {
    render(<App />);
    await ready();
    act(() => setConn("reconnecting"));
    expect(within(screen.getByRole("tabpanel")).getByRole("status", { name: /live updates/i })).toHaveTextContent(
      /reconnecting/i,
    );
  });
});

describe("incremental live updates", () => {
  it("keeps existing rows mounted (same DOM nodes) while 50 records stream in", async () => {
    render(<App />);
    await ready();
    const before = feedRows().map((r) => r);
    const first = before[0];
    const sample = before[Math.min(3, before.length - 1)];

    act(() => {
      for (let i = 1; i <= 50; i++) push(record(LAST + i, { actor: "agent:windows" }));
    });
    await waitFor(() => expect(within(feed()).getByText(`thought ${LAST + 50}`)).toBeInTheDocument());

    expect(first.isConnected).toBe(true);
    expect(sample.isConnected).toBe(true);
    expect(feedRows()).toContain(first);
    expect(feedRows()).toContain(sample);
    expect(feedRows().length).toBeGreaterThanOrEqual(before.length + 50);
  });

  it("keeps an open drawer and its content while records stream in", async () => {
    const user = userEvent.setup();
    render(<App />);
    await ready();
    act(() => push(record(LAST + 1, { message: "Pinned thought" })));
    await user.click(await within(feed()).findByRole("button", { name: /pinned thought/i }));
    expect(screen.getByRole("complementary", { name: /details/i })).toHaveTextContent("Pinned thought");

    act(() => {
      for (let i = 2; i <= 51; i++) push(record(LAST + i));
    });
    await screen.findByRole("button", { name: /new records?/i });
    expect(screen.getByRole("complementary", { name: /details/i })).toHaveTextContent("Pinned thought");
  });

  it("ignores a seq it already has", async () => {
    render(<App />);
    await ready();
    act(() => {
      push(record(LAST + 1, { message: "Only once" }));
      push(record(LAST + 1, { message: "Only once" }));
    });
    await within(feed()).findByText("Only once");
    act(() => push(record(LAST + 1, { message: "Only once" })));
    expect(within(feed()).getAllByText("Only once")).toHaveLength(1);
  });

  it("does not lose feed rows when the case is refetched and now covers them", async () => {
    render(<App />);
    await ready();
    vi.mocked(getCase).mockImplementation(async (id: string) => detailOf(id, { last_seq: LAST + 3 }));
    act(() => {
      push(record(LAST + 1, { message: "Covered one" }));
      push(record(LAST + 2, { message: "Covered two" }));
      push(record(LAST + 3, { message: "Covered three" }));
    });
    await within(feed()).findByText("Covered three");
    await waitFor(() => expect(getCase).toHaveBeenCalledTimes(2), { timeout: 4000 });
    await new Promise((r) => setTimeout(r, 100));
    expect(within(feed()).getByText("Covered one")).toBeInTheDocument();
    expect(within(feed()).getByText("Covered two")).toBeInTheDocument();
    expect(within(feed()).getByText("Covered three")).toBeInTheDocument();
  });

  it("subscribes once per case, resuming after the case's last seq", async () => {
    render(<App />);
    await ready();
    expect(subscribeActivity).toHaveBeenCalledTimes(1);
    expect(subscribeActivity).toHaveBeenCalledWith(FIXTURE_CASE_ID, LAST, expect.any(Function), expect.any(Function));
  });

  it("reflects start and finish pairs in the worker slots", async () => {
    render(<App />);
    await ready();
    const slots = () => within(screen.getByLabelText("Worker slots")).getAllByRole("listitem");
    expect(slots()[0]).toHaveTextContent(/free/i);
    act(() =>
      push(
        record(LAST + 1, {
          kind: "step_started", actor: "tool:plaso", tool: "plaso", action: "plaso", phase: "examination",
          status: "started", message: "plaso on E001",
        }),
      ),
    );
    await waitFor(() => expect(slots()[0]).toHaveTextContent("plaso"));
    const running = Number(
      within(screen.getByRole("tabpanel")).getByLabelText("Tools running").querySelector(".big")?.textContent,
    );
    expect(running).toBe(fx.detail.tools_running + 1);

    act(() =>
      push(
        record(LAST + 2, {
          kind: "step_finished", action_id: LAST + 1, actor: "tool:plaso", tool: "plaso", action: "plaso",
          phase: "examination", status: "done",
        }),
      ),
    );
    await waitFor(() => expect(slots()[0]).toHaveTextContent(/free/i));
  });
});

describe("finding status stays current", () => {
  const findingsPanel = () => screen.getByLabelText("Latest findings");

  it("turns a draft into verified or rejected when the verifier record arrives", async () => {
    vi.mocked(getActivity).mockResolvedValue({ records: [], next_after_seq: null, total: 0 });
    vi.mocked(getFindings).mockImplementation(async () =>
      fx.findings.map(({ cited_events: _c, ...f }) => ({ ...f, status: "draft" as const, reason: null })),
    );
    render(<App />);
    await screen.findByRole("tablist");
    await screen.findByLabelText("Latest findings");
    const [a, b] = [...fx.findings].sort((x, y) => ((x.recorded_ts ?? "") < (y.recorded_ts ?? "") ? 1 : -1));
    const rowOf = (title: string) => within(findingsPanel()).getByText(title).closest("li") as HTMLElement;
    await waitFor(() => expect(rowOf(a.title)).toHaveTextContent("draft"));
    act(() => {
      push(record(LAST + 1, { kind: "finding_verified", actor: "system:verifier", details: { finding_id: Number(a.id.slice(1)), decision: "verified", verify_note: "ok: 2 events", missing_ids: [] }, message: "ok" }));
      push(
        record(LAST + 2, {
          kind: "finding_verified", actor: "system:verifier", status: "failed", error: null,
          details: { finding_id: Number(b.id.slice(1)), decision: "rejected", verify_note: "rejected: missing event ids [9]", missing_ids: [9] },
          message: "rejected",
        }),
      );
    });
    await waitFor(() => expect(rowOf(a.title)).toHaveTextContent("verified"));
    expect(rowOf(b.title)).toHaveTextContent("rejected");
    expect(rowOf(a.title)).toHaveTextContent("verified");
  });
});

describe("feed hold policy", () => {
  const holdBar = () => screen.queryByRole("button", { name: /new records?/i });

  it("holds new records while the pointer is over the feed, then inserts them keeping row identity", async () => {
    const user = userEvent.setup();
    render(<App />);
    await ready();
    const rows = feedRows();
    const first = rows[0];
    await user.hover(feed());
    act(() => {
      for (let i = 1; i <= 5; i++) push(record(LAST + i, { message: `held ${i}` }));
    });
    await waitFor(() => expect(holdBar()).toHaveTextContent(/5 new records/i));
    expect(holdBar()!.textContent).toBe("5 new records — show");
    expect(within(feed()).queryByText("held 5")).not.toBeInTheDocument();
    expect(feedRows()).toHaveLength(rows.length);
    expect(feedRows()[0]).toBe(first);

    act(() => push(record(LAST + 6, { message: "held 6" })));
    await waitFor(() => expect(holdBar()).toHaveTextContent(/6 new records/i));

    await user.unhover(feed());
    await within(feed()).findByText("held 6");
    expect(holdBar()).toBeNull();
    expect(feedRows()).toContain(first);
    expect(feedRows()).toHaveLength(rows.length + 6);
  });

  it("holds when the user has scrolled away from the top until the bar is clicked", async () => {
    const user = userEvent.setup();
    render(<App />);
    await ready();
    const list = feed();
    Object.defineProperty(list, "scrollTop", { value: 120, writable: true, configurable: true });
    fireEvent.scroll(list);
    act(() => push(record(LAST + 1, { message: "while away" })));
    await waitFor(() => expect(holdBar()).toHaveTextContent(/1 new record/i));
    expect(within(feed()).queryByText("while away")).not.toBeInTheDocument();
    await user.click(holdBar()!);
    await within(feed()).findByText("while away");
    expect(holdBar()).toBeNull();
  });
});

describe("real-shape records (the log writes empty strings, not null)", () => {
  it("shows a tool call with an empty message as its tool name and arguments, and it opens the drawer", async () => {
    const user = userEvent.setup();
    render(<App />);
    await ready();
    act(() =>
      push(
        record(LAST + 1, {
          kind: "agent_tool_call", action: "query_events", message: "", tool: "", tool_version: "", status: "done",
          details: { arguments: { host: "WS01" }, result_chars: 12, result: "x" },
        }),
      ),
    );
    const btn = await within(feed()).findByRole("button", { name: "query_events(host=WS01)" });
    await user.click(btn);
    expect(screen.getByRole("complementary", { name: /details/i })).toHaveTextContent("query_events");
  });

  it("keeps the tool name from the server when the step start record has tool \"\"", async () => {
    render(<App />);
    await ready();
    const slots = () => within(screen.getByLabelText("Worker slots")).getAllByRole("listitem");
    const busy = fx.steps.filter((s) => s.status === "running")[0];
    act(() =>
      push(
        record(LAST + 1, {
          kind: "step_started", action_id: busy.action_id, actor: "tool:x", tool: "", tool_version: "", action: busy.step_id,
          phase: "examination", status: "started", message: "", details: { worker_slot: busy.worker_slot },
        }),
      ),
    );
    await new Promise((r) => setTimeout(r, 120));
    expect(slots()[busy.worker_slot as number]).toHaveTextContent(busy.tool);
  });
});

describe("a held feed never changes", () => {
  it("keeps the same rows while records arrive past the 300-row window", async () => {
    const user = userEvent.setup();
    render(<App />);
    await ready();
    act(() => {
      for (let i = 1; i <= 310; i++) push(record(LAST + i, { message: `base ${i}` }));
    });
    await within(feed()).findByText("base 310");
    await user.hover(feed());
    const before = feedRows().map((r) => r.textContent);
    expect(before).toHaveLength(300);
    act(() => {
      for (let i = 311; i <= 360; i++) push(record(LAST + i, { message: `late ${i}` }));
    });
    await screen.findByRole("button", { name: /50 new records/i });
    expect(feedRows().map((r) => r.textContent)).toEqual(before);
    await user.unhover(feed());
    await within(feed()).findByText("late 360");
    expect(feedRows()).toHaveLength(300);
  });
});

describe("a case whose activity log appears later", () => {
  it("starts streaming once the log shows up and polls until then", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      let calls = 0;
      vi.mocked(getCase).mockImplementation(async (id: string) => {
        calls += 1;
        return calls < 3
          ? detailOf(id, { has_activity_log: false, status: "running", last_seq: 0 })
          : detailOf(id, { has_activity_log: true, status: "running", last_seq: 7 });
      });
      render(<App />);
      await screen.findByRole("tablist");
      await screen.findByText(/no activity log/i, { selector: "p" });
      expect(subscribeActivity).not.toHaveBeenCalled();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(3100);
      });
      expect(subscribeActivity).not.toHaveBeenCalled();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(3100);
      });
      await waitFor(() => expect(subscribeActivity).toHaveBeenCalledWith(FIXTURE_CASE_ID, 7, expect.any(Function), expect.any(Function)));
      const after = vi.mocked(getCase).mock.calls.length;
      await act(async () => {
        await vi.advanceTimersByTimeAsync(10000);
      });
      expect(vi.mocked(getCase).mock.calls.length).toBe(after);
    } finally {
      vi.useRealTimers();
    }
  });
});
