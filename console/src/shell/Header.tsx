import type { CaseSummary, RunStatus } from "../api/types";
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

interface Props {
  cases: CaseSummary[];
  caseId: string;
  onSwitchCase: (id: string) => void;
}

export function Header({ cases, caseId, onSwitchCase }: Props) {
  const { view, elapsedS, connection } = useCase();
  const status = view ? STATUS[view.status] : null;
  // keep the current case selectable even if it is missing from the list
  const options = cases.some((c) => c.id === caseId) ? cases : [{ id: caseId } as CaseSummary, ...cases];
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
    </header>
  );
}
