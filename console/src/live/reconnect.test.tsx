import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildFixtureCases, FIXTURE_CASE_ID } from "../../mock/fixture-case";
import type { ActivityRecord } from "../api/types";

const cases = buildFixtureCases();
const LAST = cases[FIXTURE_CASE_ID].detail.last_seq;

vi.mock("../api/client", () => ({
  getCase: vi.fn(),
  getActivity: vi.fn(),
  getSteps: vi.fn(),
  getAgents: vi.fn(),
  getFindings: vi.fn(),
}));

import { getActivity, getAgents, getCase, getFindings, getSteps } from "../api/client";
import { CaseProvider } from "../shell/CaseContext";
import { useLiveActivity } from "./useLiveActivity";

class FakeEventSource {
  static instances: FakeEventSource[] = [];
  readyState = 0;
  onopen: (() => void) | null = null;
  onmessage: ((e: { data: string }) => void) | null = null;
  onerror: (() => void) | null = null;
  constructor(public url: string) {
    FakeEventSource.instances.push(this);
  }
  close() {
    this.readyState = 2;
  }
  open() {
    this.readyState = 1;
    this.onopen?.();
  }
  send(seq: number) {
    const rec: Partial<ActivityRecord> = {
      seq, action_id: seq, kind: "agent_step", actor: "agent:lead", phase: "analysis", status: "done",
      message: `m${seq}`, ts_start: "2026-12-04T11:00:00.000Z", outputs: [],
    };
    this.onmessage?.({ data: JSON.stringify(rec) });
  }
  fail() {
    this.readyState = 2;
    this.onerror?.();
  }
}

function Probe() {
  const live = useLiveActivity();
  const mine = live.records.filter((r) => r.seq > LAST);
  return (
    <div>
      <span data-testid="seqs">{mine.map((r) => r.seq).join(",")}</span>
      <span data-testid="conn">{live.connection}</span>
    </div>
  );
}

beforeEach(() => {
  FakeEventSource.instances = [];
  vi.stubGlobal("EventSource", FakeEventSource);
  vi.mocked(getCase).mockImplementation(async () => structuredClone(cases[FIXTURE_CASE_ID].detail));
  vi.mocked(getActivity).mockResolvedValue({ records: [], next_after_seq: null, total: 0 });
  vi.mocked(getSteps).mockResolvedValue([]);
  vi.mocked(getAgents).mockResolvedValue([]);
  vi.mocked(getFindings).mockResolvedValue([]);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

describe("reconnect", () => {
  it("resumes after the last seq, with no duplicate and no missing record", async () => {
    render(
      <CaseProvider caseId={FIXTURE_CASE_ID}>
        <Probe />
      </CaseProvider>,
    );
    await waitFor(() => expect(FakeEventSource.instances).toHaveLength(1));
    const first = FakeEventSource.instances[0];
    expect(first.url).toContain(`after_seq=${LAST}`);
    act(() => {
      first.open();
      first.send(LAST + 1);
      first.send(LAST + 2);
    });
    await waitFor(() => expect(screen.getByTestId("seqs")).toHaveTextContent(`${LAST + 1},${LAST + 2}`));

    // the browser gives up; a replacement source resumes after the highest seq seen
    act(() => first.fail());
    await waitFor(() => expect(FakeEventSource.instances).toHaveLength(2), { timeout: 3000 });
    const second = FakeEventSource.instances[1];
    expect(second.url).toContain(`after_seq=${LAST + 2}`);

    // the server replays an overlap, then continues
    act(() => {
      second.open();
      second.send(LAST + 2);
      second.send(LAST + 3);
      second.send(LAST + 4);
    });
    await waitFor(() =>
      expect(screen.getByTestId("seqs")).toHaveTextContent(`${LAST + 1},${LAST + 2},${LAST + 3},${LAST + 4}`),
    );
    expect(FakeEventSource.instances).toHaveLength(2);
  });
});
