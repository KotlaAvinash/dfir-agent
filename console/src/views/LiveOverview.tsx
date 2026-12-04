import { memo, useCallback, useRef, useState } from "react";
import type { ActivityRecord, ConnectionState, Finding } from "../api/types";
import { agentFeed, type RunningTool } from "../live/records";
import { useLiveActivity } from "../live/useLiveActivity";
import { useCase, type DrawerContent } from "../shell/CaseContext";
import { PHASE_LABELS } from "../shell/model";
import { RecordBody } from "../shell/RecordBody";

/** Most agent records kept in the feed list (newest first, the list scrolls). */
const FEED_ROWS = 300;

const WHO_CLASS: Record<string, string> = {
  lead: "lead",
  windows: "win",
  memory: "mem",
  correlator: "cor",
  verifier: "ver",
};

function whoOf(actor: string): { name: string; cls: string } {
  const name = actor.includes(":") ? actor.slice(actor.indexOf(":") + 1) : actor;
  return { name, cls: WHO_CLASS[name] ?? "" };
}

type OpenDrawer = (c: DrawerContent) => void;

/** One feed line. Memoised on the (immutable) record, so a new record never re-renders old rows. */
const FeedRow = memo(function FeedRow({ record, onOpen }: { record: ActivityRecord; onOpen: OpenDrawer }) {
  const who = whoOf(record.actor);
  const text = record.message ?? record.action;
  return (
    <li data-seq={record.seq}>
      <span className="ts">{record.ts_start.slice(11, 19)}</span>
      <span className={`who ${who.cls}`}>{who.name}</span>
      {" → "}
      <button
        type="button"
        className="linklike"
        onClick={() => onOpen({ kind: "Activity record", title: text, body: <RecordBody record={record} /> })}
      >
        {text}
      </button>
    </li>
  );
});

function FindingBody({ finding }: { finding: Finding }) {
  return (
    <>
      <p>
        <span className={`sev ${finding.severity}`}>{finding.severity}</span> <span className="pill q">{finding.status}</span>
      </p>
      <p>{finding.summary}</p>
      {finding.reason && <p className="hint">Verifier: {finding.reason}</p>}
      <table>
        <tbody>
          <tr>
            <th scope="row">Agent</th>
            <td className="mono">{finding.agent}</td>
          </tr>
          <tr>
            <th scope="row">MITRE</th>
            <td className="mono">{finding.mitre.join(", ") || "none"}</td>
          </tr>
          <tr>
            <th scope="row">Cited events</th>
            <td className="mono">{finding.event_ids.join(", ") || "none"}</td>
          </tr>
        </tbody>
      </table>
    </>
  );
}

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

/**
 * Hold policy for the newest-first feed. Browsers do not scroll-anchor at scrollTop 0, so rows
 * inserted at the top would move under the pointer and a click could land on the wrong row.
 * While the pointer is over the feed, or the reader has scrolled away from the top, records
 * newer than `frozenAt` are held back (counted, not inserted). Moving the pointer out while at
 * the top, or showing them explicitly, inserts them.
 */
function useFeedHold(newestSeq: number) {
  const newest = useRef(newestSeq);
  newest.current = newestSeq;
  const flags = useRef({ over: false, away: false });
  const listRef = useRef<HTMLUListElement>(null);
  const [frozenAt, setFrozenAt] = useState<number | null>(null);

  const apply = (over: boolean, away: boolean) => {
    flags.current = { over, away };
    setFrozenAt((f) => (over || away ? (f ?? newest.current) : null));
  };
  return {
    frozenAt,
    listRef,
    handlers: {
      onPointerEnter: () => apply(true, flags.current.away),
      onPointerLeave: () => apply(false, flags.current.away),
      onScroll: () => apply(flags.current.over, (listRef.current?.scrollTop ?? 0) > 0),
    },
    showNew: () => {
      if (listRef.current) listRef.current.scrollTop = 0;
      apply(false, false);
    },
  };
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
  const feed = agentFeed(live.records, FEED_ROWS);
  const hold = useFeedHold(feed.length ? feed[0].seq : 0);
  const shown = hold.frozenAt === null ? feed : feed.filter((r) => r.seq <= hold.frozenAt!);
  const held = feed.length - shown.length;

  if (!detail) return <div className="panel-body">{!loadError && <p className="sub">Loading…</p>}</div>;

  const phaseText = live.currentPhases.length
    ? live.currentPhases.map((p) => PHASE_LABELS[p.phase]).join(", ")
    : "Not started";
  const conn = live.connection ? CONNECTION_TEXT[live.connection] : null;

  return (
    <div className="panel-body">
      <h2>Live overview</h2>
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
              <div className="hint">{live.agents.length ? `${live.agents.length} agents in this case` : " "}</div>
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
              {held > 0 && (
                <button type="button" className="feed-new" onClick={hold.showNew}>
                  {held} new {held === 1 ? "record" : "records"} — show
                </button>
              )}
              {shown.length === 0 ? (
                <p className="hint">No agent activity yet.</p>
              ) : (
                <ul className="feed" aria-label="Live agent feed" ref={hold.listRef} {...hold.handlers}>
                  {shown.map((r) => (
                    <FeedRow key={r.seq} record={r} onOpen={open} />
                  ))}
                </ul>
              )}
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
