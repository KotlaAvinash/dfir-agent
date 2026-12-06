import { useState } from "react";
import { getAgents } from "../api/client";
import { agentKey, agentTitle } from "../live/records";
import { useCase } from "../shell/CaseContext";
import { TrailBody } from "./phases/Analysis";
import { Section, StatusPill, useResource } from "./phases/common";
import { distinctRuns, RunSelect } from "./shared/controls";

/** Every agent of the case across runs; the run filter narrows it to one run. */
export function Agents() {
  const { caseId, detail, view, openDrawer } = useCase();
  const res = useResource(() => getAgents(caseId), caseId, `${view?.agentsActive ?? 0}|${view?.status ?? ""}`);
  const [picked, setPicked] = useState<string | null>(null);
  const all = res.data ?? [];
  const runs = detail?.runs ?? distinctRuns([detail?.run_id, ...all.map((a) => a.run_id)]);
  // latest run by default; an older server that tags no agent with a run shows everything
  const run = picked ?? runs[0] ?? "";
  const shown = run && all.some((a) => a.run_id) ? all.filter((a) => a.run_id === run) : all;

  return (
    <div className="panel-body">
      <h2>Agents</h2>
      <Section what="the agents" res={res} isEmpty={(d) => d.length === 0} empty="No agents have run in this case yet.">
        {() => (
          <>
            <div className="filters">
              <RunSelect id="agents-run" value={run} runs={runs} onChange={setPicked} />
            </div>
            {shown.length === 0 ? (
              <p className="hint">No agents ran in this run.</p>
            ) : (
              <table aria-label="Agents">
                <thead>
                  <tr>
                    <th>Agent</th>
                    <th>Role</th>
                    <th>Model</th>
                    <th>Status</th>
                    <th>Steps</th>
                    <th>Run</th>
                    <th>Current action</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((a) => (
                    <tr
                      key={agentKey(a.name, a.run_id)}
                      className="click"
                      onClick={() =>
                        openDrawer({ kind: "Agent", title: agentTitle(a), body: <TrailBody key={agentKey(a.name, a.run_id)} caseId={caseId} agent={a} /> })
                      }
                    >
                      <td>
                        <button type="button" className="linklike">
                          {a.name}
                        </button>
                      </td>
                      <td>{a.role}</td>
                      <td className="mono">{a.model ?? "unknown"}</td>
                      <td>
                        <StatusPill status={a.status} />
                      </td>
                      <td>
                        {a.steps_used}
                        {a.step_budget ? ` / ${a.step_budget}` : ""}
                      </td>
                      <td className="mono">{a.run_id ?? "–"}</td>
                      <td className="wrap">{a.current_action ?? "–"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </>
        )}
      </Section>
    </div>
  );
}
