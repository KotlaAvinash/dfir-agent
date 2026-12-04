import type { PhaseState } from "../api/types";
import { useCase } from "./CaseContext";
import { PHASE_LABELS, PHASE_NUMBERS, phaseTabId } from "./model";

const STATUS_TEXT: Record<PhaseState["status"], string> = {
  not_started: "Not started",
  running: "Running",
  done: "Done",
  failed: "Failed",
  interrupted: "Interrupted",
};

function cardClass(p: PhaseState, open: boolean): string {
  const cls = ["phase"];
  if (p.status === "running") cls.push("active");
  else if (p.status === "done") cls.push("done");
  else if (p.status === "failed") cls.push("failed");
  else if (p.status === "interrupted") cls.push("interrupted");
  else cls.push("idle");
  if (open) cls.push("open");
  return cls.join(" ");
}

export function PhaseBar() {
  const { view, openTab, activeTab, tabs } = useCase();
  if (!view) return null;
  return (
    <section className="phases" aria-label="Phase bar">
      {view.phases.map((p) => {
        const id = phaseTabId(p.phase);
        const label = PHASE_LABELS[p.phase];
        const progress = Math.max(0, Math.min(100, Math.round(p.progress)));
        return (
          <button
            key={p.phase}
            type="button"
            className={`${cardClass(p, tabs.includes(id))}${activeTab === id ? " current" : ""}`}
            onClick={() => openTab(id)}
          >
            <span className="phase-title">
              <span aria-hidden="true">{PHASE_NUMBERS[p.phase]}</span> {label}
            </span>
            <span className="phase-status hint">{STATUS_TEXT[p.status]}</span>
            <span className="bar">
              <i
                role="progressbar"
                aria-label={`${label} progress`}
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={progress}
                style={{ width: `${progress}%` }}
              />
            </span>
            <span className="phase-info hint">{p.info || " "}</span>
          </button>
        );
      })}
    </section>
  );
}
