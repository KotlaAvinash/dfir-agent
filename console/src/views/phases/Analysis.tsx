import { useEffect, useMemo, useRef, useState } from "react";
import { fileUrl, getActivity, getAgents, getTrail } from "../../api/client";
import type { ActivityRecord, Agent, TrailEntry } from "../../api/types";
import { agentKey, agentTitle, highestSeq, mergeRecords, recordText } from "../../live/records";
import { useCase } from "../../shell/CaseContext";
import { LiveFeed } from "../Feed";
import { PhaseLog } from "./PhaseLog";
import { AnalysisBanner } from "../AnalysisBanner";
import { YaraHits } from "../YaraHits";
import { NoLog, PhaseHeader, Section, StatusPill, useResource } from "./common";

/** Most agent records kept in the feed list (newest first, the list scrolls). */
const FEED_ROWS = 300;
/** Records the first page of the feed asks for. */
const FIRST_PAGE = 200;

function TrailItem({ e }: { e: TrailEntry }) {
  return (
    <li className={e.is_error ? "trail err" : "trail"}>
      <span className="ts">{e.ts.slice(11, 19)}</span>
      <span className="pill q">{e.kind.replace("_", " ")}</span>
      {e.tool && <span className="mono"> {e.tool}</span>}
      <div className="wrap">{e.text}</div>
      {e.args && <pre>{JSON.stringify(e.args, null, 2)}</pre>}
    </li>
  );
}

function AgentLogLink({ caseId, agent }: { caseId: string; agent: Agent }) {
  if (!agent.log_path) return null;
  return (
    <a href={fileUrl(caseId, agent.log_path)} download aria-label="Download agent log" onClick={(e) => e.stopPropagation()}>
      Agent log
    </a>
  );
}

/** The reasoning trail and tool calls of one agent, paged with "load more". */
export function TrailBody({ caseId, agent }: { caseId: string; agent: Agent }) {
  const [entries, setEntries] = useState<TrailEntry[]>([]);
  const [next, setNext] = useState<number | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // bumped whenever the agent or run changes: a page for an earlier one is dropped, never merged
  const generation = useRef(0);

  const load = (after?: number) => {
    const mine = generation.current;
    setBusy(true);
    setError(null);
    return getTrail(caseId, agent.name, after, agent.run_id).then(
      (p) => {
        if (mine !== generation.current) return;
        setEntries((cur) => {
          const have = new Set(cur.map((x) => x.index));
          return cur.concat(p.entries.filter((x) => !have.has(x.index)));
        });
        setNext(p.next_after);
        setLoaded(true);
        setBusy(false);
      },
      (e: unknown) => {
        if (mine !== generation.current) return;
        setError(e instanceof Error ? e.message : "request failed");
        setLoaded(true);
        setBusy(false);
      },
    );
  };

  useEffect(() => {
    // a new agent or run starts from an empty trail, even when this instance is reused
    generation.current += 1;
    setEntries([]);
    setNext(null);
    setLoaded(false);
    void load();
    // one first page per opened agent and run
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [caseId, agent.name, agent.run_id]);

  return (
    <>
      <table>
        <tbody>
          <tr>
            <th scope="row">Role</th>
            <td>{agent.role}</td>
          </tr>
          <tr>
            <th scope="row">Model</th>
            <td>{agent.model ?? "unknown"}</td>
          </tr>
          <tr>
            <th scope="row">Status</th>
            <td>{agent.status}</td>
          </tr>
          <tr>
            <th scope="row">Steps</th>
            <td>
              {agent.steps_used}
              {agent.step_budget !== null ? `/${agent.step_budget}` : ""}
            </td>
          </tr>
          {agent.log_path && (
            <tr>
              <th scope="row">Agent log</th>
              <td>
                <AgentLogLink caseId={caseId} agent={agent} />
              </td>
            </tr>
          )}
        </tbody>
      </table>
      <h3 className="hint">Reasoning trail and tool calls</h3>
      {error && (
        <p className="hint err" role="alert">
          Could not load the trail: {error}
        </p>
      )}
      {!loaded ? (
        <p className="sub">Loading…</p>
      ) : entries.length === 0 && !error ? (
        <p className="hint">No reasoning trail recorded for this agent yet.</p>
      ) : (
        <ul className="trail-list" aria-label="Reasoning trail">
          {entries.map((e) => (
            <TrailItem key={e.index} e={e} />
          ))}
        </ul>
      )}
      {next !== null && (
        <button type="button" className="feed-new" disabled={busy} onClick={() => void load(next)}>
          Load more
        </button>
      )}
    </>
  );
}

export function Analysis() {
  const { caseId, detail, view, liveRecords, openDrawer } = useCase();
  const hasLog = detail?.has_activity_log ?? false;

  const startedAgents = useMemo(() => highestSeq(liveRecords, ["agent_started"]), [liveRecords]);
  const analysis = view?.phases.find((p) => p.phase === "analysis");
  const agents = useResource(
    () => getAgents(caseId),
    caseId,
    `${view?.agentsActive ?? 0}|${startedAgents}|${analysis?.status ?? ""}`,
    hasLog,
  );
  const page = useResource(
    () => getActivity(caseId, { after_seq: Math.max(0, (detail?.last_seq ?? 0) - FIRST_PAGE), limit: FIRST_PAGE }),
    caseId,
    0,
    hasLog,
  );
  const records = useMemo(() => mergeRecords(page.data?.records ?? [], liveRecords), [page.data, liveRecords]);

  // the current action of an agent is the message of its latest record in the agent's own run
  const latest = useMemo(() => {
    const m = new Map<string, ActivityRecord>();
    for (const r of liveRecords) {
      if (!r.actor.startsWith("agent:")) continue;
      const name = r.actor.slice(6);
      m.set(agentKey(name, r.run_id), r);
      m.set(agentKey(name, null), r); // an older server that tags no agent with a run
    }
    return m;
  }, [liveRecords]);

  if (!detail) {
    return (
      <div className="panel-body">
        <PhaseHeader phase="analysis" />
        <p className="sub">Loading…</p>
      </div>
    );
  }
  const hypotheses = detail.hypotheses ?? [];
  // like every phase screen, this one shows the latest run; the Agents view shows all runs.
  // An agent without a run (an older server, or one not started yet) is not from an earlier run: keep it.
  const ofLatestRun = (list: Agent[]) =>
    detail.run_id ? list.filter((a) => a.run_id === null || a.run_id === detail.run_id) : list;

  return (
    <div className="panel-body">
      <PhaseHeader phase="analysis" />
      <AnalysisBanner />
      {!hasLog ? (
        <NoLog />
      ) : (
        <>
          <Section what="the agents" res={agents} isEmpty={(d) => ofLatestRun(d).length === 0} empty="No agents have started yet.">
            {(list) => (
              <ul className="agents" aria-label="Agents">
                {ofLatestRun(list).map((a) => {
                  const key = agentKey(a.name, a.run_id);
                  const current = latest.get(key);
                  const action = current ? recordText(current) : a.current_action;
                  const pct = a.step_budget ? Math.min(100, Math.round((a.steps_used / a.step_budget) * 100)) : 0;
                  const open = () =>
                    openDrawer({ kind: "Agent", title: agentTitle(a), body: <TrailBody key={key} caseId={caseId} agent={a} /> });
                  return (
                    <li key={key} className="card agent" onClick={open}>
                      <div>
                        <button type="button" className="linklike" onClick={(e) => { e.stopPropagation(); open(); }}>
                          {a.name}
                        </button>{" "}
                        <StatusPill status={a.status} />
                      </div>
                      <div className="hint">{a.role}</div>
                      <div className="hint">{a.model ?? "model unknown"}</div>
                      {a.log_path && (
                        <div className="hint">
                          <AgentLogLink caseId={caseId} agent={a} />
                        </div>
                      )}
                      <div>{action ?? "no activity yet"}</div>
                      <div className="hint">
                        {a.steps_used}
                        {a.step_budget !== null ? `/${a.step_budget}` : ""} steps
                      </div>
                      {a.step_budget ? (
                        <div className="bar">
                          <i style={{ width: `${pct}%` }} />
                        </div>
                      ) : null}
                    </li>
                  );
                })}
              </ul>
            )}
          </Section>

          <YaraHits refreshKey={analysis?.status ?? ""} />

          {hypotheses.length > 0 && (
            <div className="card" style={{ marginTop: 12 }}>
              <h3>Hypotheses</h3>
              <ul aria-label="Hypotheses">
                {hypotheses.map((h) => (
                  <li key={h.id}>
                    <span className="mono">{h.id}</span> {h.text} <StatusPill status={h.status} />
                    {h.agent && <span className="hint"> · {h.agent}</span>}
                  </li>
                ))}
              </ul>
            </div>
          )}

          <div className="card" style={{ marginTop: 12 }}>
            <h3>Live feed</h3>
            {page.error && (
              <p className="hint err" role="alert">
                Could not load recent activity: {page.error}
              </p>
            )}
            <LiveFeed records={records} limit={FEED_ROWS} label="Analysis feed" emptyText="No agent activity yet." onOpen={openDrawer} />
          </div>
        </>
      )}
      <PhaseLog phase="analysis" />
    </div>
  );
}
