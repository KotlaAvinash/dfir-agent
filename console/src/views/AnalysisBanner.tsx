import { useCallback } from "react";
import { useCase } from "../shell/CaseContext";
import { KeysPanel } from "./KeysPanel";

/** Opens the Model API key panel (A8) in the drawer. */
export function useOpenKeys(): () => void {
  const { openDrawer } = useCase();
  return useCallback(() => openDrawer({ kind: "Settings", title: "Model API key", body: <KeysPanel /> }), [openDrawer]);
}

const DEFAULT_FIX = "set ANTHROPIC_API_KEY (or save a key in Model API key) and resume the case";

/**
 * A2: a prominent banner when the run's AI analysis was skipped or failed. Text only: the reason is
 * the server's fixed text or a redacted one-line error; a key value is never part of it.
 */
export function AnalysisBanner() {
  const { detail } = useCase();
  const openKeys = useOpenKeys();
  const a = detail?.analysis;
  if (!a || (a.state !== "skipped" && a.state !== "failed")) return null;
  const head =
    a.state === "skipped"
      ? `AI analysis skipped: ${a.reason || "no model credentials"}`
      : `AI analysis failed: ${a.reason || "unknown reason"}`;
  const fix = a.fix || (a.state === "skipped" ? DEFAULT_FIX : null);
  return (
    <div className="banner bad" role="alert" aria-label="AI analysis">
      <strong>{head}</strong>
      {fix && <div>Fix: {fix}</div>}
      <div>
        <button type="button" onClick={openKeys}>
          Model API key
        </button>
      </div>
    </div>
  );
}
