import { useState } from "react";
import { createCase, stopCase } from "../api/client";
import type { CaseSummary, RunStatus } from "../api/types";
import { useOpenKeys } from "../views/AnalysisBanner";
import { NewCase } from "../views/NewCase";
import { useCase } from "./CaseContext";

const STATUS: Record<RunStatus, { label: string; cls: string }> = {
  running: { label: "Running", cls: "run" },
  done: { label: "Done", cls: "ok" },
  failed: { label: "Failed", cls: "bad" },
  stopped: { label: "Stopped", cls: "warn" },
  idle: { label: "Idle", cls: "q" },
};

export function formatElapsed(s: number | null): string {
  if (s === null || !Number.isFinite(s) || s < 0) return "—";
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = Math.floor(s % 60);
  return `${h}:${String(m).padStart(2, "0")}:${String(sec).padStart(2, "0")}`;
}

function Counter({ label, value }: { label: string; value: number | null }) {
  return (
    <div className="counter" role="group" aria-label={label}>
      <span className="counter-value">{value === null ? "—" : value.toLocaleString()}</span>
      <span className="counter-label">{label}</span>
    </div>
  );
}

const errText = (e: unknown) => (e instanceof Error ? e.message : "request failed");

/** Stop (with a confirmation) while a run is live; Resume when the last run failed or was interrupted. */
function RunActions() {
  const { caseId, detail, view, reload } = useCase();
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const status = view?.status ?? detail?.status;
  if (!detail || !status) return null;

  const stop = async () => {
    setBusy(true);
    setError(null);
    try {
      await stopCase(caseId);
      setConfirming(false);
      reload();
    } catch (e) {
      setError(errText(e));
      setConfirming(false);
    } finally {
      setBusy(false);
    }
  };
  const paths = detail.evidence_paths ?? [];
  const resume = async () => {
    setBusy(true);
    setError(null);
    try {
      await createCase({ case: caseId, evidence_paths: paths, brief: detail.brief ?? "" }, { resume: true });
      reload();
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  };

  const canResume = status === "failed" || status === "stopped";
  return (
    <div className="run-actions">
      {status === "running" && !confirming && (
        <button type="button" className="danger" disabled={busy} onClick={() => setConfirming(true)}>
          Stop run
        </button>
      )}
      {status === "running" && confirming && (
        <div role="group" aria-label="Confirm stop" className="confirm">
          <span>Stop the running case? Steps in progress are interrupted.</span>{" "}
          <button type="button" className="danger" disabled={busy} onClick={() => void stop()}>
            Yes, stop the run
          </button>{" "}
          <button type="button" disabled={busy} onClick={() => setConfirming(false)}>
            Cancel
          </button>
        </div>
      )}
      {canResume && (
        <button
          type="button"
          disabled={busy || paths.length === 0}
          title={paths.length === 0 ? "The last run recorded no evidence paths" : "Start another run on the same evidence"}
          onClick={() => void resume()}
        >
          Resume run
        </button>
      )}
      {error && (
        <span className="pill bad" role="alert">
          {error}
        </span>
      )}
    </div>
  );
}

interface Props {
  cases: CaseSummary[];
  caseId: string;
  onSwitchCase: (id: string) => void;
  onCaseCreated?: (id: string) => void;
}

export function Header({ cases, caseId, onSwitchCase, onCaseCreated }: Props) {
  const { view, elapsedS, connection, openDrawer, closeDrawer } = useCase();
  const openKeys = useOpenKeys();
  const status = view ? STATUS[view.status] : null;
  // keep the current case selectable even if it is missing from the list
  const options = cases.some((c) => c.id === caseId) ? cases : [{ id: caseId } as CaseSummary, ...cases];
  const created = (id: string) => {
    closeDrawer();
    (onCaseCreated ?? onSwitchCase)(id);
  };
  const newCase = () => openDrawer({ kind: "Case", title: "New case", body: <NewCase onCreated={created} /> });
  return (
    <header className="app-header">
      <h1 className="brand">DFIR console</h1>
      <label className="case-switch">
        <span className="hint">Case</span>
        <select aria-label="Case" value={caseId} onChange={(e) => onSwitchCase(e.target.value)}>
          {options.map((c) => (
            <option key={c.id} value={c.id}>
              {c.id}
            </option>
          ))}
        </select>
      </label>
      {status && <span className={`pill ${status.cls}`}>{status.label}</span>}
      <RunActions />
      <div className="counter" aria-label="Elapsed time">
        <span className="counter-value mono">{formatElapsed(elapsedS)}</span>
        <span className="counter-label">Elapsed</span>
      </div>
      <div className="counters">
        <Counter label="Agents active" value={view?.agentsActive ?? null} />
        <Counter label="Tools running" value={view?.toolsRunning ?? null} />
        <Counter label="Events" value={view?.events ?? null} />
        <Counter label="Findings" value={view?.findings ?? null} />
      </div>
      {connection && connection !== "connected" && (
        <span className="pill warn" role="status" aria-label="Connection">
          {connection === "reconnecting" ? "Reconnecting…" : "Disconnected"}
        </span>
      )}
      <div className="header-actions">
        <button type="button" onClick={newCase}>
          New case
        </button>{" "}
        <button type="button" onClick={openKeys}>
          Model API key
        </button>
      </div>
    </header>
  );
}
