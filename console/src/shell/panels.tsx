import type { PhaseName } from "../api/types";
import { ActivityLog } from "../views/ActivityLog";
import { Agents } from "../views/Agents";
import { Custody } from "../views/Custody";
import { Evidence } from "../views/Evidence";
import { Findings } from "../views/Findings";
import { LiveOverview } from "../views/LiveOverview";
import { Questions } from "../views/Questions";
import { Timeline } from "../views/Timeline";
import { Analysis } from "../views/phases/Analysis";
import { Examination } from "../views/phases/Examination";
import { Identification } from "../views/phases/Identification";
import { Preservation } from "../views/phases/Preservation";
import { Reporting } from "../views/phases/Reporting";
import { OVERVIEW_TAB, tabTitle, type TabId, type WorkspaceName } from "./model";

const PHASE_SCREENS: Record<PhaseName, () => JSX.Element> = {
  identification: Identification,
  preservation: Preservation,
  examination: Examination,
  analysis: Analysis,
  reporting: Reporting,
};

function PhasePanel({ phase }: { phase: PhaseName }) {
  const Screen = PHASE_SCREENS[phase];
  return <Screen />;
}

const WORKSPACE_SCREENS: Record<WorkspaceName, () => JSX.Element> = {
  evidence: Evidence,
  timeline: Timeline,
  findings: Findings,
  agents: Agents,
  custody: Custody,
  activity: ActivityLog,
  questions: Questions,
};

function WorkspacePanel({ id }: { id: TabId }) {
  const Screen = Object.prototype.hasOwnProperty.call(WORKSPACE_SCREENS, id.slice(3))
    ? WORKSPACE_SCREENS[id.slice(3) as WorkspaceName]
    : null;
  if (!Screen) {
    return (
      <div className="panel-body">
        <h2>{tabTitle(id)}</h2>
        <p className="sub">Unknown view.</p>
      </div>
    );
  }
  return <Screen />;
}

export function TabPanel({ id }: { id: TabId }) {
  if (id === OVERVIEW_TAB) return <LiveOverview />;
  if (id.startsWith("phase:")) return <PhasePanel phase={id.slice(6) as PhaseName} />;
  return <WorkspacePanel id={id} />;
}
