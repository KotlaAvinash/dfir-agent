import { describe, expect, it } from "vitest";
import type { ActivityRecord, Step } from "../api/types";
import { agentFeed, deriveRunning, mergeRecords, recordFindingKey, slotView, verdictOf } from "./records";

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
