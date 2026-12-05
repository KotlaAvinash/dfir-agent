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

  it("run_started lifts a finished or stopped run back to running", () => {
    for (const status of ["done", "stopped", "failed"] as const) {
      const v = applyRecords({ ...base, status }, [rec({ kind: "run_started", phase: "system", status: "done", actor: "system:dfir" })]);
      expect(v.status).toBe("running");
    }
  });

  it("run_finished with status interrupted means stopped, not done", () => {
    const fin = (status: ActivityRecord["status"]) =>
      applyRecords(base, [rec({ kind: "run_finished", phase: "system", status })]).status;
    expect(fin("interrupted")).toBe("stopped");
    expect(fin("failed")).toBe("failed");
    expect(fin("done")).toBe("done");
  });

  it("counts an agent once: the start record adds, its finish record (same kind) removes", () => {
    const start = rec({ seq: base.last_seq + 1, kind: "agent_started", status: "started", actor: "agent:lead" });
    const finish = rec({ seq: base.last_seq + 2, action_id: start.seq, kind: "agent_started", status: "done", actor: "agent:lead" });
    expect(applyRecords(base, [start]).agentsActive).toBe(base.agents_active + 1);
    expect(applyRecords(base, [start, finish]).agentsActive).toBe(base.agents_active);
    expect(applyRecords({ ...base, agents_active: 0 }, [finish]).agentsActive).toBe(0);
  });

  it("an unusable-record fallback (kind interrupted, status failed) does not stop the run", () => {
    const v = applyRecords(base, [rec({ kind: "interrupted", status: "failed", phase: "system", error: "activity record unusable: x" })]);
    expect(v.status).toBe(base.status);
    expect(v.phases.find((p) => p.phase === "examination")?.status).toBe("running");
  });

  it("a recovery record that closes an old step (action_id differs from seq) does not stop the run", () => {
    const v = applyRecords(base, [rec({ kind: "interrupted", status: "interrupted", action_id: 3, phase: "examination" })]);
    expect(v.status).toBe(base.status);
  });
});
