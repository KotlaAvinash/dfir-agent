import { useEffect } from "react";
import type { CaseSummary } from "../api/types";
import { useCase } from "./CaseContext";
import { Drawer } from "./Drawer";
import { Header } from "./Header";
import { isClosable } from "./model";
import { TabPanel } from "./panels";
import { PhaseBar } from "./PhaseBar";
import { panelDomId, tabDomId, Tabs } from "./Tabs";
import { WorkspaceBar } from "./WorkspaceBar";

interface Props {
  cases: CaseSummary[];
  onSwitchCase: (id: string) => void;
  onCaseCreated?: (id: string) => void;
}

export function Shell({ cases, onSwitchCase, onCaseCreated }: Props) {
  const { caseId, detail, loadError, reload, activeTab, closeTab } = useCase();

  // Ctrl+W closes the active tab (the permanent Live overview is left alone).
  // Browsers reserve Ctrl+W for closing their own tab, so this only works in the desktop window.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.ctrlKey && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "w" && isClosable(activeTab)) {
        e.preventDefault();
        closeTab(activeTab);
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [activeTab, closeTab]);

  return (
    <div className="app">
      <Header cases={cases} caseId={caseId} onSwitchCase={onSwitchCase} onCaseCreated={onCaseCreated} />
      {detail?.settings_problem && (
        <div className="banner warn" role="status">
          Console settings: {detail.settings_problem}
        </div>
      )}
      {loadError && (
        <div className="banner bad" role="alert">
          Could not load case {caseId}: {loadError}{" "}
          <button type="button" onClick={reload}>
            Retry
          </button>
        </div>
      )}
      {!loadError && !detail && <p className="sub pad">Loading case…</p>}
      {detail && !detail.has_activity_log && (
        <div className="banner warn" role="alert">
          This case predates the console: it has no activity log, so phase progress and live updates are not available.
        </div>
      )}
      {detail && <PhaseBar />}
      <WorkspaceBar />
      <Tabs />
      <main id={panelDomId(activeTab)} role="tabpanel" aria-labelledby={tabDomId(activeTab)} className="panel">
        <TabPanel id={activeTab} />
      </main>
      <Drawer />
    </div>
  );
}
