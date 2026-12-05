import type { ActivityRecord, CaseDetail, PhaseState, PhaseStatus, RunStatus } from "../api/types";

export interface LiveView {
  status: RunStatus;
  phases: PhaseState[];
  agentsActive: number;
  toolsRunning: number;
  events: number;
  findings: number;
}

function endStatus(r: ActivityRecord): PhaseStatus {
  if (r.status === "failed") return "failed";
  if (r.status === "interrupted") return "interrupted";
  return "done";
}

/**
 * The case as the server last reported it (`base`) plus the live records that arrived after
 * the snapshot (`seq > base.last_seq`). Pure, so a refetch simply replaces `base` and the
 * records it already covers drop out, never counting twice.
 */
export function applyRecords(base: CaseDetail, records: readonly ActivityRecord[]): LiveView {
  const view: LiveView = {
    status: base.status,
    phases: base.phases,
    agentsActive: base.agents_active,
    toolsRunning: base.tools_running,
    events: base.event_count,
    findings: base.finding_count,
  };
  let phases: PhaseState[] | null = null;
  const setPhase = (name: PhaseState["phase"], patch: Partial<PhaseState>) => {
    phases ??= base.phases.map((p) => ({ ...p }));
    const p = phases.find((x) => x.phase === name);
    if (p) Object.assign(p, patch);
  };

  for (const r of records) {
    if (r.seq <= base.last_seq) continue;
    switch (r.kind) {
      case "phase_started":
        if (r.phase !== "system") setPhase(r.phase, { status: "running" });
        if (view.status === "idle") view.status = "running";
        break;
      case "phase_finished":
        if (r.phase !== "system") {
          const st = endStatus(r);
          setPhase(r.phase, st === "done" ? { status: st, progress: 100 } : { status: st });
        }
        if (r.phase === "analysis") view.agentsActive = 0;
        break;
      case "step_started":
        view.toolsRunning += 1;
        break;
      case "step_finished":
        view.toolsRunning = Math.max(0, view.toolsRunning - 1);
        for (const o of r.outputs) view.events += o.rows ?? 0;
        break;
      case "agent_started":
        // the log writes a start record and, when the agent ends, a finish record of the same kind
        if (r.status === "started") view.agentsActive += 1;
        else view.agentsActive = Math.max(0, view.agentsActive - 1);
        break;
      case "finding_recorded":
        view.findings += 1;
        break;
      case "run_started":
        view.status = "running";
        break;
      case "run_finished":
        view.status = r.status === "failed" ? "failed" : r.status === "interrupted" ? "stopped" : "done";
        view.agentsActive = 0;
        view.toolsRunning = 0;
        break;
      case "interrupted":
        // only a genuine stop marker: not the "record unusable" fallback (status failed) and not a
        // recovery record that closes one old step (action_id is that step's seq, not its own)
        if (r.status !== "interrupted" || r.action_id !== r.seq) break;
        view.status = "stopped";
        view.agentsActive = 0;
        view.toolsRunning = 0;
        for (const p of (phases ?? base.phases).filter((x) => x.status === "running")) {
          setPhase(p.phase, { status: "interrupted" });
        }
        break;
      default:
        break;
    }
  }
  if (phases) view.phases = phases;
  return view;
}
