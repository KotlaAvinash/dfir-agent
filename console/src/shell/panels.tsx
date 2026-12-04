import type { ReactNode } from "react";
import type { ActivityRecord, PhaseName } from "../api/types";
import { useCase } from "./CaseContext";
import { OVERVIEW_TAB, PHASE_LABELS, tabTitle, type TabId } from "./model";

/** Field list used by the drawer for an activity record. All values render as text. */
export function RecordBody({ record }: { record: ActivityRecord }) {
  const rows: [string, ReactNode][] = [
    ["Seq", record.seq],
    ["Started", record.ts_start],
    ["Phase", record.phase],
    ["Kind", record.kind],
    ["Actor", record.actor],
    ["Action", record.action],
    ["Status", record.status],
    ["Tool", record.tool],
    ["Evidence", record.evidence_id],
    ["Message", record.message],
    ["Error", record.error],
  ];
  return (
    <>
      <table>
        <tbody>
          {rows
            .filter(([, v]) => v !== null && v !== undefined && v !== "")
            .map(([k, v]) => (
              <tr key={k}>
                <th scope="row">{k}</th>
                <td className="mono">{v}</td>
              </tr>
            ))}
        </tbody>
      </table>
      {record.command && (
        <>
          <h3 className="hint">Command line</h3>
          <pre>{record.command.join(" ")}</pre>
        </>
      )}
      {record.outputs.length > 0 && (
        <>
          <h3 className="hint">Output files</h3>
          <ul>
            {record.outputs.map((o) => (
              <li key={o.path} className="mono">
                {o.path} ({o.format})
              </li>
            ))}
          </ul>
        </>
      )}
    </>
  );
}

function NoLog() {
  return <p className="sub">This case has no activity log, so there is no progress or live data to show.</p>;
}

/** Placeholder for the Live overview; Task 3 replaces it. Lists the latest live records. */
function OverviewPanel() {
  const { detail, view, liveRecords, openDrawer } = useCase();
  const latest = liveRecords.slice(-8).reverse();
  return (
    <div className="panel-body">
      <h2>Live overview</h2>
      {detail?.brief ? <p className="sub">{detail.brief}</p> : <p className="sub">No brief recorded for this case.</p>}
      {detail && !detail.has_activity_log ? (
        <NoLog />
      ) : latest.length === 0 ? (
        <p className="sub">
          {view?.status === "running" ? "Waiting for the next activity record…" : "No new activity."}
        </p>
      ) : (
        <div className="feed" aria-label="Latest activity">
          {latest.map((r) => (
            <div key={r.seq}>
              <button
                type="button"
                className="linklike"
                onClick={() =>
                  openDrawer({ kind: "Activity record", title: r.message ?? r.action, body: <RecordBody record={r} /> })
                }
              >
                <span className="ts">{r.ts_start.slice(11, 19)}</span>
                {r.message ?? r.action}
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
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
  if (id === OVERVIEW_TAB) return <OverviewPanel />;
  if (id.startsWith("phase:")) return <PhasePanel phase={id.slice(6) as PhaseName} />;
  return <WorkspacePanel id={id} />;
}
