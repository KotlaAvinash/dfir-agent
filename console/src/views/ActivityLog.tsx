import { useState, type FormEvent } from "react";
import { getActivity, getAgents } from "../api/client";
import { PHASES, type ActivityKind, type ActivityPage, type ActivityParams, type ActivityPhase, type ActivityStatus } from "../api/types";
import { useCase } from "../shell/CaseContext";
import { RecordBody } from "../shell/RecordBody";
import { CopyButton, NoLog, Section, StatusPill, useResource } from "./phases/common";
import { distinctRuns, Pager, RunSelect } from "./shared/controls";

/** Records requested per page; the API allows 1000, the screen never shows more than 500. */
const PAGE_LIMIT = 200;
const MAX_ROWS = 500;

const KINDS: readonly ActivityKind[] = [
  "phase_started", "phase_finished", "step_started", "step_finished", "agent_started", "agent_step",
  "agent_tool_call", "finding_recorded", "finding_verified", "artifact_written", "stage_failed",
  "case_opened", "run_finished", "interrupted",
];
const STATUSES: readonly ActivityStatus[] = ["started", "done", "partial", "failed", "skipped", "interrupted"];
const ALL_PHASES: readonly ActivityPhase[] = [...PHASES, "system"];

interface Draft {
  phase: string;
  actor: string;
  evidence: string;
  kind: string;
  status: string;
  /** null = the latest run of the case; "" = every run. */
  run: string | null;
}

const EMPTY: Draft = { phase: "", actor: "", evidence: "", kind: "", status: "", run: null };

interface Loaded {
  cursor: number;
  page: ActivityPage;
}

/** The activity log, one server page at a time (cursor paging by seq); never the whole log. */
export function ActivityLog() {
  const { caseId, detail, openDrawer } = useCase();
  const [draft, setDraft] = useState<Draft>(EMPTY);
  const [applied, setApplied] = useState<Draft>(EMPTY);
  /** after_seq of every page visited so far; the last one is the page on screen. */
  const [cursors, setCursors] = useState<number[]>([0]);
  const cursor = cursors[cursors.length - 1];

  const hasLog = detail?.has_activity_log ?? false;
  const latestRun = detail?.run_id ?? "";
  const run = applied.run ?? latestRun;

  const agents = useResource(() => getAgents(caseId), caseId, 0, hasLog);
  const runs = distinctRuns([latestRun, ...(agents.data ?? []).map((a) => a.run_id)]);

  const params: ActivityParams = {
    phase: (applied.phase || undefined) as ActivityPhase | undefined,
    actor: applied.actor || undefined,
    evidence_id: applied.evidence || undefined,
    kind: (applied.kind || undefined) as ActivityKind | undefined,
    status: (applied.status || undefined) as ActivityStatus | undefined,
    run_id: run || undefined,
    after_seq: cursor || undefined,
    limit: PAGE_LIMIT,
  };
  const res = useResource(
    async (): Promise<Loaded> => ({ cursor, page: await getActivity(caseId, params) }),
    caseId,
    JSON.stringify(params),
    hasLog,
  );

  const apply = (e: FormEvent) => {
    e.preventDefault();
    setApplied({ ...draft, actor: draft.actor.trim(), evidence: draft.evidence.trim() });
    setCursors([0]);
  };
  const clear = () => {
    setDraft(EMPTY);
    setApplied(EMPTY);
    setCursors([0]);
  };
  const set = (k: keyof Draft) => (v: string) => setDraft((d) => ({ ...d, [k]: v }));

  if (!detail) return <div className="panel-body"><h2>Activity log</h2><p className="sub">Loading…</p></div>;
  if (!hasLog) {
    return (
      <div className="panel-body">
        <h2>Activity log</h2>
        <NoLog />
      </div>
    );
  }

  const loaded = res.data;
  const settled = loaded !== null && loaded.cursor === cursor;
  const total = loaded?.page.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_LIMIT));

  return (
    <div className="panel-body">
      <h2>Activity log</h2>
      <form className="filters" aria-label="Activity filters" onSubmit={apply}>
        <label>
          Phase{" "}
          <select value={draft.phase} onChange={(e) => set("phase")(e.target.value)}>
            <option value="">All</option>
            {ALL_PHASES.map((p) => (
              <option key={p} value={p}>{p}</option>
            ))}
          </select>
        </label>
        <label>
          Actor <input type="text" value={draft.actor} onChange={(e) => set("actor")(e.target.value)} />
        </label>
        <label>
          Evidence <input type="text" value={draft.evidence} onChange={(e) => set("evidence")(e.target.value)} />
        </label>
        <label>
          Kind{" "}
          <select value={draft.kind} onChange={(e) => set("kind")(e.target.value)}>
            <option value="">All</option>
            {KINDS.map((k) => (
              <option key={k} value={k}>{k}</option>
            ))}
          </select>
        </label>
        <label>
          Status{" "}
          <select value={draft.status} onChange={(e) => set("status")(e.target.value)}>
            <option value="">All</option>
            {STATUSES.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
        </label>
        <RunSelect id="activity-run" value={draft.run ?? latestRun} runs={runs} onChange={set("run")} />
        <button type="submit">Apply filters</button>
        <button type="button" onClick={clear}>Clear</button>
      </form>
      <Section what="the activity log" res={res} isEmpty={(d) => d.page.records.length === 0} empty="No activity records match these filters.">
        {(d) => (
          <>
            <Pager
              status={`${d.page.total} records · page ${cursors.length} of ${pages}`}
              hasPrev={settled && cursors.length > 1}
              hasNext={settled && d.page.next_after_seq !== null}
              onPrev={() => setCursors((c) => c.slice(0, -1))}
              onNext={() => d.page.next_after_seq !== null && setCursors((c) => [...c, d.page.next_after_seq as number])}
            />
            <table aria-label="Activity log">
              <thead>
                <tr>
                  <th>Seq</th>
                  <th>Time</th>
                  <th>Phase</th>
                  <th>Actor</th>
                  <th>Kind</th>
                  <th>Status</th>
                  <th>Message</th>
                  <th>Output files</th>
                </tr>
              </thead>
              <tbody>
                {d.page.records.slice(0, MAX_ROWS).map((r) => (
                  <tr
                    key={r.seq}
                    className="click"
                    onClick={() => openDrawer({ kind: "Activity", title: `#${r.seq} ${r.action}`, body: <RecordBody record={r} /> })}
                  >
                    <td className="mono">{r.seq}</td>
                    <td className="mono">{r.ts_start}</td>
                    <td>{r.phase}</td>
                    <td className="mono">{r.actor}</td>
                    <td>{r.kind}</td>
                    <td>
                      <StatusPill status={r.status} />
                    </td>
                    <td className="wrap">{r.message ?? r.error ?? r.action}</td>
                    <td onClick={(e) => e.stopPropagation()}>
                      {r.outputs.map((o) => (
                        <div key={o.path} className="output">
                          <span className="mono wrap">{o.path}</span> <span className="chip">{o.format}</span>{" "}
                          <CopyButton text={o.path} label={`path ${o.path}`} />
                        </div>
                      ))}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </Section>
    </div>
  );
}
