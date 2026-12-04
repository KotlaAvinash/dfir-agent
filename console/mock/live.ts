// Mock "live mode": the case as it was part-way through its run. The REST endpoints serve this
// earlier state; the dev server streams the remaining activity over SSE, so `npm run dev`
// visibly updates. Pure functions so the split can be unit tested.
import type { ActivityRecord, Agent, CaseDetail, FindingDetail, PhaseName, PhaseState, Step } from "../src/api/types";
import { findingKey, recordFindingKey } from "../src/live/records";
import type { FixtureCase } from "./fixture-case";

/** Share of the activity log the REST endpoints already contain in live mode. */
export const LIVE_FRACTION = 0.6;

const PHASE_ORDER: PhaseName[] = ["identification", "preservation", "examination", "analysis", "reporting"];

function phaseOf(prefix: ActivityRecord[], phase: PhaseName, full: PhaseState): PhaseState {
  const started = prefix.some((r) => r.kind === "phase_started" && r.phase === phase);
  const finished = prefix.find((r) => r.kind === "phase_finished" && r.phase === phase);
  if (!started) return { phase, status: "not_started", progress: 0, info: "" };
  if (finished) return { ...full, status: finished.status === "failed" ? "failed" : "done", progress: 100 };
  return { ...full, status: "running" };
}

/**
 * The case as of `fraction` of its activity log. The live remainder is `full.activity` after
 * `last_seq` of the result.
 */
export function liveSnapshot(full: FixtureCase, fraction = LIVE_FRACTION): FixtureCase {
  const activity = full.activity;
  const cut = Math.max(0, Math.min(activity.length, Math.floor(activity.length * fraction)));
  const prefix = activity.slice(0, cut);
  const lastSeq = prefix.length ? prefix[prefix.length - 1].seq : 0;
  const finishedIds = new Map(prefix.filter((r) => r.kind === "step_finished").map((r) => [r.action_id, r]));

  const steps: Step[] = full.steps.map((s) => {
    if (s.action_id === 0 || s.action_id > lastSeq) {
      return { ...s, status: "queued", rows: null, elapsed_s: null, worker_slot: null, log_path: null, log_tail: null, outputs: [], error: null };
    }
    if (finishedIds.has(s.action_id)) return s;
    return { ...s, status: "running", rows: 0, elapsed_s: null, outputs: [], error: null };
  });

  const recorded = new Set(
    prefix.filter((r) => r.kind === "finding_recorded").map((r) => recordFindingKey(r)),
  );
  const verified = new Set(
    prefix.filter((r) => r.kind === "finding_verified").map((r) => recordFindingKey(r)),
  );
  const findings: FindingDetail[] = full.findings
    .filter((f) => recorded.has(findingKey(f.id)))
    .map((f) => (verified.has(findingKey(f.id)) ? f : { ...f, status: "draft", reason: null }));

  const startedAgents = new Set(prefix.filter((r) => r.kind === "agent_started").map((r) => r.actor.replace("agent:", "")));
  const agents: Agent[] = full.agents.map((a) =>
    startedAgents.has(a.name) ? a : { ...a, status: "queued", current_action: null, steps_used: 0 },
  );

  const phases = PHASE_ORDER.map((p) => phaseOf(prefix, p, full.detail.phases.find((x) => x.phase === p) as PhaseState));
  const toolsRunning = steps.filter((s) => s.status === "running").length;
  const detail: CaseDetail = {
    ...full.detail,
    phases,
    phase: [...phases].reverse().find((p) => p.status !== "not_started")?.phase ?? null,
    last_seq: lastSeq,
    finding_count: findings.length,
    agents_active: agents.filter((a) => a.status === "running").length,
    tools_running: toolsRunning,
    event_count: [...finishedIds.values()].reduce((n, r) => n + r.outputs.reduce((m, o) => m + (o.rows ?? 0), 0), 0),
    elapsed_s: prefix.length
      ? Math.max(0, Math.round((Date.parse(prefix[prefix.length - 1].ts_start) - Date.parse(activity[0].ts_start)) / 1000))
      : null,
  };

  return { ...full, detail, steps, agents, findings, activity: prefix };
}
