import { describe, expect, it } from "vitest";
import { liveSnapshot } from "../mock/live";
import { buildFixtureCases, FIXTURE_CASE_ID } from "../mock/fixture-case";
import { applyRecords } from "./shell/liveState";

const full = buildFixtureCases()[FIXTURE_CASE_ID];

describe("mock live mode", () => {
  const snap = liveSnapshot(full, 0.6);
  const rest = full.activity.filter((r) => r.seq > snap.detail.last_seq);

  it("serves the first part of the log and leaves the rest to stream", () => {
    expect(snap.activity.length).toBe(Math.floor(full.activity.length * 0.6));
    expect(snap.detail.last_seq).toBe(snap.activity[snap.activity.length - 1].seq);
    expect(rest.length).toBeGreaterThan(50);
    expect(snap.detail.status).toBe("running");
  });

  it("is internally consistent: counters match the served records", () => {
    expect(snap.detail.finding_count).toBe(snap.findings.length);
    expect(snap.detail.tools_running).toBe(snap.steps.filter((s) => s.status === "running").length);
    expect(snap.steps.filter((s) => s.status === "queued").length).toBeGreaterThan(0);
    const recorded = snap.activity.filter((r) => r.kind === "finding_recorded").length;
    expect(recorded).toBe(snap.findings.length);
  });

  it("replaying the remainder on the snapshot reaches the full case", () => {
    const v = applyRecords(snap.detail, rest);
    expect(v.findings).toBe(full.findings.length);
    expect(v.toolsRunning).toBe(full.detail.tools_running);
    expect(v.agentsActive).toBe(full.detail.agents_active);
  });
});
