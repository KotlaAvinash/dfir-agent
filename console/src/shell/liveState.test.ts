import { describe, expect, it } from "vitest";
import { buildFixtureCases, FIXTURE_CASE_ID } from "../../mock/fixture-case";
import type { ActivityRecord } from "../api/types";
import { applyRecords } from "./liveState";

const base = buildFixtureCases()[FIXTURE_CASE_ID].detail;

function rec(over: Partial<ActivityRecord>): ActivityRecord {
  const seq = over.seq ?? base.last_seq + 1;
  return {
    seq, action_id: seq, run_id: "r", ts_start: "2026-12-04T11:00:00.000Z", ts_end: null, duration_s: null,
    phase: "examination", kind: "step_started", actor: "a", action: "a", evidence_id: null, tool: null,
    tool_version: null, command: null, inputs: null, outputs: [], status: "started", message: null,
    error: null, details: null, ...over,
  };
}

describe("applyRecords", () => {
  it("returns the server numbers when there are no live records", () => {
    const v = applyRecords(base, []);
    expect(v.findings).toBe(base.finding_count);
    expect(v.phases).toBe(base.phases);
  });

  it("ignores records the snapshot already covers", () => {
    const v = applyRecords(base, [rec({ seq: base.last_seq, kind: "finding_recorded" })]);
    expect(v.findings).toBe(base.finding_count);
  });

  it("marks running phases interrupted and stops the run on an interrupted record", () => {
    const v = applyRecords(base, [rec({ kind: "interrupted", status: "interrupted", phase: "system" })]);
    expect(v.status).toBe("stopped");
    expect(v.phases.filter((p) => p.status === "running")).toHaveLength(0);
    expect(v.phases.find((p) => p.phase === "examination")?.status).toBe("interrupted");
    expect(base.phases.find((p) => p.phase === "examination")?.status).toBe("running");
  });

  it("marks a failed phase and never lets tools running go negative", () => {
    const v = applyRecords({ ...base, tools_running: 0 }, [
      rec({ kind: "step_finished", status: "done" }),
      rec({ seq: base.last_seq + 2, kind: "phase_finished", phase: "analysis", status: "failed" }),
    ]);
    expect(v.toolsRunning).toBe(0);
    expect(v.phases.find((p) => p.phase === "analysis")?.status).toBe("failed");
  });
});
