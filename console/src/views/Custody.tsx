import { useState } from "react";
import { getCustody } from "../api/client";
import { useCase } from "../shell/CaseContext";
import { Section, useResource } from "./phases/common";
import { distinctRuns, RunSelect } from "./shared/controls";

/** The custody log, in file order; the run filter keeps the records one run wrote. */
export function Custody() {
  const { caseId, detail, view } = useCase();
  const res = useResource(() => getCustody(caseId), caseId, `${view?.status ?? ""}|${view?.phases.map((p) => p.status).join(",") ?? ""}`);
  const [picked, setPicked] = useState<string | null>(null);
  const all = res.data ?? [];
  const runs = detail?.runs ?? distinctRuns([detail?.run_id, ...all.map((c) => c.run_id)]);
  // latest run by default; an older server that tags no record with a run shows everything
  const run = picked ?? runs[0] ?? "";
  const shown = run && all.some((c) => c.run_id) ? all.filter((c) => c.run_id === run) : all;

  return (
    <div className="panel-body">
      <h2>Custody</h2>
      <Section what="the custody log" res={res} isEmpty={(d) => d.length === 0} empty="No custody records have been written for this case yet.">
        {() => (
          <>
            <div className="filters">
              <RunSelect id="custody-run" value={run} runs={runs} onChange={setPicked} />
            </div>
            {shown.length === 0 ? (
              <p className="hint">No custody records for this run.</p>
            ) : (
              <table aria-label="Custody">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Event</th>
                    <th>Evidence</th>
                    <th>Detail</th>
                    <th>SHA-256</th>
                    <th>MD5</th>
                    <th>Activity seq</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((c, i) => (
                    <tr key={`${c.ts}|${i}`}>
                      <td className="mono">{c.ts}</td>
                      <td>{c.event}</td>
                      <td className="mono">{c.evidence_id ?? "–"}</td>
                      <td className="wrap">{c.detail}</td>
                      <td className="mono wrap">{c.sha256 ?? "–"}</td>
                      <td className="mono wrap">{c.md5 ?? "–"}</td>
                      <td className="mono">{c.activity_seq ?? "–"}</td>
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
