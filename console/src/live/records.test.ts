import { describe, expect, it } from "vitest";
import type { ActivityRecord, Step } from "../api/types";
import { agentFeed, deriveRunning, highestSeq, mergeRecords, nonEmpty, recordFindingKey, recordText, slotView, verdictOf } from "./records";

function rec(seq: number, over: Partial<ActivityRecord> = {}): ActivityRecord {
  return {
    seq, action_id: seq, run_id: "r", ts_start: "2026-12-04T11:00:00.000Z", ts_end: null, duration_s: null,
    phase: "examination", kind: "step_started", actor: "tool:x", action: "x", evidence_id: null, tool: "x",
    tool_version: null, command: null, inputs: null, outputs: [], status: "started", message: null,
    error: null, details: null, ...over,
  };
}

function step(over: Partial<Step>): Step {
  return {
    step_id: "s", action_id: 1, tool: "t", tool_version: null, action: "a", evidence_id: null, status: "running",
    rows: null, elapsed_s: null, timeout_s: null, command: [], outputs: [], log_path: null, log_tail: null,
    error: null, worker_slot: null, ...over,
  };
}

describe("mergeRecords", () => {
  it("appends in order and ignores a seq that is already stored", () => {
    const a = mergeRecords([], [rec(1), rec(2)]);
    const b = mergeRecords(a, [rec(2), rec(3)]);
    expect(b.map((r) => r.seq)).toEqual([1, 2, 3]);
    // the original record objects are kept, so memoised rows do not re-render
    expect(b[0]).toBe(a[0]);
  });

  it("returns the same array when nothing new arrives", () => {
    const a = mergeRecords([], [rec(1)]);
    expect(mergeRecords(a, [rec(1)])).toBe(a);
    expect(mergeRecords(a, [])).toBe(a);
  });

  it("keeps ascending order for late or unsorted input and drops duplicates inside one batch", () => {
    const a = mergeRecords([], [rec(5), rec(3), rec(5), rec(4)]);
    expect(a.map((r) => r.seq)).toEqual([3, 4, 5]);
    expect(mergeRecords(a, [rec(1)]).map((r) => r.seq)).toEqual([1, 3, 4, 5]);
  });

  it("trims the oldest records past the cap", () => {
    const a = mergeRecords([], [rec(1), rec(2), rec(3), rec(4)], 3);
    expect(a.map((r) => r.seq)).toEqual([2, 3, 4]);
  });
});

describe("deriveRunning and slotView", () => {
  it("pairs start and finish records by action_id", () => {
    const recs = [
      rec(1, { tool: "hayabusa", action: "scan" }),
      rec(2, { tool: "mft", action: "parse" }),
      rec(3, { kind: "step_finished", action_id: 1, status: "done", tool: "hayabusa" }),
    ];
    const running = deriveRunning([], recs);
    expect(running.map((r) => r.tool)).toEqual(["mft"]);
  });

  it("starts from steps the server reports as running and lets a finish record end them", () => {
    const steps = [
      step({ action_id: 10, tool: "recmd", worker_slot: 5 }),
      step({ action_id: 11, tool: "services", worker_slot: 2 }),
      step({ action_id: 12, tool: "old", status: "done", worker_slot: 0 }),
    ];
    const running = deriveRunning(steps, [rec(20, { kind: "step_finished", action_id: 11, status: "done" })]);
    expect(running).toHaveLength(1);
    expect(running[0]).toMatchObject({ tool: "recmd", slot: 5 });
  });

  it("uses details.worker_slot, otherwise the lowest free slot, and never shares a slot", () => {
    const running = deriveRunning([], [
      rec(1, { tool: "a", details: { worker_slot: 1 } }),
      rec(2, { tool: "b" }),
      rec(3, { tool: "c", details: { worker_slot: 1 } }),
    ]);
    const slots = running.map((r) => r.slot).sort();
    expect(new Set(slots).size).toBe(3);
    expect(running.find((r) => r.tool === "a")?.slot).toBe(1);
    expect(running.find((r) => r.tool === "b")?.slot).toBe(0);
  });

  it("slotView lists every slot and marks the idle ones", () => {
    const running = deriveRunning([], [rec(1, { tool: "a", details: { worker_slot: 2 } })]);
    const view = slotView(running, 4);
    expect(view).toHaveLength(4);
    expect(view[2]?.tool).toBe("a");
    expect(view[0]).toBeNull();
  });

  it("slotView grows to hold the highest occupied slot", () => {
    const running = deriveRunning([], [rec(1, { details: { worker_slot: 9 } })]);
    expect(slotView(running, 4)).toHaveLength(10);
  });
});

describe("agentFeed", () => {
  it("keeps agent and verifier records, newest first, limited", () => {
    const recs = [
      rec(1, { actor: "tool:x" }),
      rec(2, { actor: "agent:lead", kind: "agent_step" }),
      rec(3, { actor: "system:verifier", kind: "finding_verified" }),
      rec(4, { actor: "agent:windows", kind: "agent_tool_call" }),
    ];
    expect(agentFeed(recs, 10).map((r) => r.seq)).toEqual([4, 3, 2]);
    expect(agentFeed(recs, 2).map((r) => r.seq)).toEqual([4, 3]);
  });
});

describe("verifier records (real log shape)", () => {
  const real = (details: Record<string, unknown>, status: ActivityRecord["status"]) =>
    rec(1, { kind: "finding_verified", actor: "system:verifier", status, details });

  it("reads finding_id and decision, with the note as the reason", () => {
    const rejected = real({ finding_id: 7, decision: "rejected", verify_note: "rejected: missing event ids [3]", missing_ids: [3] }, "failed");
    expect(recordFindingKey(rejected)).toBe("7");
    expect(verdictOf(rejected)).toEqual({ status: "rejected", reason: "rejected: missing event ids [3]" });
    const ok = real({ finding_id: 7, decision: "verified", verify_note: "ok: 2 events", missing_ids: [] }, "done");
    expect(verdictOf(ok)).toEqual({ status: "verified", reason: null });
  });

  it("lets decision win over status and falls back to status, id and error", () => {
    expect(verdictOf(real({ finding_id: 1, decision: "verified" }, "failed")).status).toBe("verified");
    const old = rec(2, { kind: "finding_verified", status: "failed", error: "why", details: { id: "F3" } });
    expect(recordFindingKey(old)).toBe("3");
    expect(verdictOf(old)).toEqual({ status: "rejected", reason: "why" });
  });
});

describe("real-shape records (blank strings, not null)", () => {
  it("nonEmpty treats a blank string as missing", () => {
    expect(nonEmpty("")).toBeNull();
    expect(nonEmpty(null)).toBeNull();
    expect(nonEmpty("x")).toBe("x");
  });

  it("a step start with tool \"\" keeps the tool name the server reported", () => {
    const steps = [step({ action_id: 1, tool: "hayabusa", worker_slot: 2 })];
    const recs = [rec(1, { tool: "", action: "s0001", message: "", details: { worker_slot: 2 } })];
    expect(deriveRunning(steps, recs)[0].tool).toBe("hayabusa");
    // with no server step the action id is shown rather than a blank
    expect(deriveRunning([], recs)[0].tool).toBe("s0001");
  });

  it("recordText falls back from a blank message to the tool call and its arguments", () => {
    const call = rec(1, {
      kind: "agent_tool_call", actor: "agent:lead", action: "query_events", message: "",
      details: { arguments: { host: "WS01", limit: 5 }, result_chars: 10 },
    });
    expect(recordText(call)).toBe("query_events(host=WS01, limit=5)");
    expect(recordText(rec(2, { kind: "agent_tool_call", action: "list_hosts", message: "", details: null }))).toBe("list_hosts");
    expect(recordText(rec(3, { kind: "agent_step", action: "turn", message: "", details: { text: "looking at logons" } }))).toBe("looking at logons");
    expect(recordText(rec(4, { kind: "stage_failed", action: "parse", message: "", error: "boom" }))).toBe("boom");
    expect(recordText(rec(5, { message: "hello" }))).toBe("hello");
  });

  it("truncates long summaries with a real ellipsis (U+2026)", () => {
    const long = "x".repeat(300);
    const step = recordText(rec(1, { kind: "agent_step", message: "", details: { text: long } }));
    expect(step).toBe(`${"x".repeat(199)}…`);
    const call = recordText(rec(2, { kind: "agent_tool_call", action: "q", message: "", details: { arguments: { a: long } } }));
    expect(call.endsWith("…)")).toBe(true);
    expect(call).not.toContain("�");
    expect(call.length).toBe("q(".length + 80 + ")".length);
  });

  it("an interrupted record closes the step with its action_id (a crashed step after resume)", () => {
    const recs = [
      rec(1, { run_id: "r1", tool: "mft", action: "s1" }),
      rec(2, { run_id: "r1", tool: "evtx", action: "s2" }),
      rec(10, { run_id: "r2", kind: "interrupted", action_id: 1, status: "interrupted", phase: "examination" }),
    ];
    expect(deriveRunning([], recs).map((r) => r.tool)).toEqual(["evtx"]);
  });

  it("slots come from the latest run only", () => {
    const recs = [
      rec(1, { run_id: "r1", tool: "old" }),
      rec(10, { run_id: "r2", action_id: 10, tool: "new" }),
    ];
    expect(deriveRunning([], recs).map((r) => r.tool)).toEqual(["new"]);
  });
});

describe("feed and seq helpers", () => {
  it("agentFeed with maxSeq takes the newest rows at or below the freeze point", () => {
    const recs = [1, 2, 3, 4, 5, 6].map((n) => rec(n, { actor: "agent:lead", kind: "agent_step" }));
    expect(agentFeed(recs, 2, 4).map((r) => r.seq)).toEqual([4, 3]);
  });

  it("highestSeq finds the newest record of the given kinds", () => {
    const recs = [rec(1), rec(2, { kind: "finding_recorded" }), rec(3, { kind: "agent_step" })];
    expect(highestSeq(recs, ["step_started"])).toBe(1);
    expect(highestSeq(recs, ["finding_recorded", "step_started"])).toBe(2);
    expect(highestSeq(recs, ["run_finished"])).toBe(0);
  });
});
