import type { PhaseName } from "../api/types";
import { LiveOverview } from "../views/LiveOverview";
import { useCase } from "./CaseContext";
import { OVERVIEW_TAB, PHASE_LABELS, tabTitle, type TabId } from "./model";

function NoLog() {
  return <p className="sub">This case has no activity log, so there is no progress or live data to show.</p>;
}

function PhasePanel({ phase }: { phase: PhaseName }) {
  const { view, detail } = useCase();
  const p = view?.phases.find((x) => x.phase === phase);
  return (
    <div className="panel-body">
      <h2>{PHASE_LABELS[phase]}</h2>
      {detail && !detail.has_activity_log ? <NoLog /> : <p className="sub">{p?.info || "Nothing recorded for this phase yet."}</p>}
    </div>
  );
}

function WorkspacePanel({ id }: { id: TabId }) {
  return (
    <div className="panel-body">
      <h2>{tabTitle(id)}</h2>
      <p className="sub">This view is built in a later step.</p>
    </div>
  );
}

export function TabPanel({ id }: { id: TabId }) {
  if (id === OVERVIEW_TAB) return <LiveOverview />;
  if (id.startsWith("phase:")) return <PhasePanel phase={id.slice(6) as PhaseName} />;
  return <WorkspacePanel id={id} />;
}
