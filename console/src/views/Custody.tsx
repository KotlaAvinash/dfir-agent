import { useState } from "react";
import { getCustody } from "../api/client";
import { useCase } from "../shell/CaseContext";
import { Section, useResource } from "./phases/common";
import { distinctRuns, RunSelect } from "./shared/controls";

/** The custody log, in file order; the run filter keeps the records one run wrote. */
export function Custody() {
  const { caseId, view } = useCase();
  const res = useResource(() => getCustody(caseId), caseId, `${view?.status ?? ""}|${view?.phases.map((p) => p.status).join(",") ?? ""}`);
  const [run, setRun] = useState("");
  const all = res.data ?? [];
  const shown = run ? all.filter((c) => c.run_id === run) : all;

  return (
    <div className="panel-body">
      <h2>Custody</h2>
      <Section what="the custody log" res={res} isEmpty={(d) => d.length === 0} empty="No custody records have been written for this case yet.">
        {() => (
          <>
            <div className="filters">
              <RunSelect id="custody-run" value={run} runs={distinctRuns(all.map((c) => c.run_id))} onChange={setRun} />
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
