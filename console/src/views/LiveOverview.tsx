import { memo, useCallback } from "react";
import type { ConnectionState, Finding } from "../api/types";
import { type RunningTool } from "../live/records";
import { useLiveActivity } from "../live/useLiveActivity";
import { useCase } from "../shell/CaseContext";
import { PHASE_LABELS } from "../shell/model";
import { AnalysisBanner } from "./AnalysisBanner";
import { LiveFeed, type OpenDrawer } from "./Feed";
import { FindingBody } from "./shared/FindingBody";

/** Most agent records kept in the feed list (newest first, the list scrolls). */
const FEED_ROWS = 300;

const STATUS_PILL: Record<Finding["status"], string> = { verified: "ok", rejected: "bad", draft: "q" };

const FindingRow = memo(function FindingRow({ finding, onOpen }: { finding: Finding; onOpen: OpenDrawer }) {
  return (
    <li>
      <span className={`sev ${finding.severity}`}>{finding.severity}</span>{" "}
      <button
        type="button"
        className="linklike"
        onClick={() => onOpen({ kind: "Finding", title: finding.title, body: <FindingBody finding={finding} /> })}
      >
        {finding.title}
      </button>{" "}
      <span className={`pill ${STATUS_PILL[finding.status]}`}>{finding.status}</span>
      <div>
        {finding.mitre.map((m) => (
          <span key={m} className="chip">
            {m}
          </span>
        ))}
      </div>
    </li>
  );
});

function Slot({ index, tool }: { index: number; tool: RunningTool | null }) {
  const label = tool ? `Slot ${index + 1}: ${tool.tool} ${tool.action}` : `Slot ${index + 1}: free`;
  return (
    <li className={`slot ${tool ? "busy" : ""}`} title={label} aria-label={label}>
      {tool ? tool.tool : "free"}
    </li>
  );
}

const CONNECTION_TEXT: Record<ConnectionState, [string, string]> = {
  connected: ["Live", "ok"],
  reconnecting: ["Reconnecting…", "warn"],
  closed: ["Disconnected", "bad"],
};

export function LiveOverview() {
  const { detail, loadError, openDrawer } = useCase();
  const live = useLiveActivity();
  const open = useCallback<OpenDrawer>((c) => openDrawer(c), [openDrawer]);

  if (!detail) return <div className="panel-body">{!loadError && <p className="sub">Loading…</p>}</div>;

  const phaseText = live.currentPhases.length
    ? live.currentPhases.map((p) => PHASE_LABELS[p.phase]).join(", ")
    : "Not started";
  const conn = live.connection ? CONNECTION_TEXT[live.connection] : null;
  // the list has one entry per agent and run; count each agent once
  const agentNames = new Set(live.agents.map((a) => a.name)).size;

  return (
    <div className="panel-body">
      <h2>Live overview</h2>
      <AnalysisBanner />
      {detail.brief ? <p className="sub">{detail.brief}</p> : <p className="sub">No brief recorded for this case.</p>}
      {!detail.has_activity_log ? (
        <p className="sub">This case has no activity log, so there is no progress or live data to show.</p>
      ) : (
        <>
          {live.loadError && (
            <p className="hint" role="alert">
              Some live data could not be loaded: {live.loadError}
            </p>
          )}
          <div className="grid g4">
            <div className="card" aria-label="Current phase">
              <h3>Current phase</h3>
              <div className="big">{phaseText}</div>
              <div className="hint">{live.currentPhases.map((p) => p.info).filter(Boolean).join(" · ")}</div>
            </div>
            <div className="card" aria-label="Agents active">
              <h3>Agents active</h3>
              <div className="big">{live.counters.agentsActive}</div>
              <div className="hint">{agentNames ? `${agentNames} agents in this case` : " "}</div>
            </div>
            <div className="card" aria-label="Tools running">
              <h3>Tools running</h3>
              <div className="big">{live.counters.toolsRunning}</div>
              <div className="hint">{live.counters.events.toLocaleString()} events loaded</div>
            </div>
            <div className="card">
              <h3>Updates</h3>
              {conn ? (
                <span className={`pill ${conn[1]}`} role="status" aria-label="Live updates">
                  {conn[0]}
                </span>
              ) : (
                <span className="pill q" role="status" aria-label="Live updates">
                  Connecting…
                </span>
              )}
              <div className="hint">{live.counters.findings} findings recorded</div>
            </div>
          </div>

          <div className="card" style={{ marginTop: 12 }}>
            <h3>Worker slots</h3>
            <ul className="slots" aria-label="Worker slots">
              {live.slots.map((t, i) => (
                <Slot key={i} index={i} tool={t} />
              ))}
            </ul>
          </div>

          <div className="grid g2" style={{ marginTop: 12 }}>
            <div className="card">
              <h3>Live agent feed</h3>
              <LiveFeed records={live.records} limit={FEED_ROWS} label="Live agent feed" emptyText="No agent activity yet." onOpen={open} />
            </div>
            <div className="card">
              <h3>Latest findings</h3>
              {live.findings.length === 0 ? (
                <p className="hint">No findings yet.</p>
              ) : (
                <ul className="findings-list" aria-label="Latest findings">
                  {live.findings.slice(0, 5).map((f) => (
                    <FindingRow key={f.id} finding={f} onOpen={open} />
                  ))}
                </ul>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
