import { useCase } from "./CaseContext";
import { WORKSPACE_LABELS, WORKSPACE_VIEWS, workspaceTabId } from "./model";

export function WorkspaceBar() {
  const { openTab, activeTab, detail, view } = useCase();
  const open = view || detail ? (detail?.open_questions ?? 0) : 0;
  return (
    <nav className="nav" aria-label="Workspace">
      {WORKSPACE_VIEWS.map((w) => (
        <button
          key={w}
          type="button"
          className={activeTab === workspaceTabId(w) ? "on" : ""}
          onClick={() => openTab(workspaceTabId(w))}
        >
          {WORKSPACE_LABELS[w]}
        </button>
      ))}
      {open > 0 && (
        <button
          type="button"
          className={activeTab === workspaceTabId("questions") ? "on" : ""}
          onClick={() => openTab(workspaceTabId("questions"))}
        >
          {WORKSPACE_LABELS.questions} <span className="badge" aria-label={`${open} open`}>{open}</span>
        </button>
      )}
    </nav>
  );
}
