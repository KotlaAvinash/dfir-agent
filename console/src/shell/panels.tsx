import type { PhaseName } from "../api/types";
import { LiveOverview } from "../views/LiveOverview";
import { Analysis } from "../views/phases/Analysis";
import { Examination } from "../views/phases/Examination";
import { Identification } from "../views/phases/Identification";
import { Preservation } from "../views/phases/Preservation";
import { Reporting } from "../views/phases/Reporting";
import { OVERVIEW_TAB, tabTitle, type TabId } from "./model";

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
