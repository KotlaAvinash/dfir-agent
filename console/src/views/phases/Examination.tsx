import { useMemo } from "react";
import { getSteps } from "../../api/client";
import type { Step } from "../../api/types";
import { deriveRunning, highestSeq, slotView } from "../../live/records";
import { MIN_SLOTS } from "../../live/useLiveActivity";
import { useCase } from "../../shell/CaseContext";
import { fileUrl } from "../../api/client";
import { PhaseLog } from "./PhaseLog";
import {
  CommandBox,
  commandLine,
  formatDuration,
  NoLog,
  OutputFilesTable,
  PhaseHeader,
  Section,
  StatusPill,
  useResource,
} from "./common";

export function StepBody({ step, caseId }: { step: Step; caseId: string }) {
  const rows: [string, string | null][] = [
    ["Tool", step.tool],
    ["Version", step.tool_version],
    ["Action", step.action],
    ["Evidence", step.evidence_id],
    ["Status", step.status],
    ["Rows", step.rows === null ? null : step.rows.toLocaleString()],
    ["Elapsed", step.elapsed_s === null ? null : formatDuration(step.elapsed_s)],
    ["Timeout", step.timeout_s === null ? null : formatDuration(step.timeout_s)],
    ["Worker slot", step.worker_slot === null ? null : String(step.worker_slot + 1)],
  ];
  return (
    <>
      <table>
        <tbody>
          {rows
            .filter(([, v]) => v !== null && v !== "")
            .map(([k, v]) => (
              <tr key={k}>
                <th scope="row">{k}</th>
                <td className="mono wrap">{v}</td>
              </tr>
            ))}
          {step.log_path && (
            <tr>
              <th scope="row">Tool log</th>
              <td className="mono wrap">
                <a href={fileUrl(caseId, step.log_path)} download aria-label="Download tool log">
                  {step.log_path}
                </a>
              </td>
            </tr>
          )}
        </tbody>
      </table>
      {step.error && (
        <p className="hint err" role="alert">
          Error: {step.error}
        </p>
      )}
      <h3 className="hint">Command line</h3>
      {step.command.length > 0 ? <CommandBox command={commandLine(step.command)} label="command" /> : <p className="hint">No command recorded.</p>}
      <h3 className="hint">Log tail</h3>
      {step.log_tail ? <pre>{step.log_tail}</pre> : <p className="hint">No log output recorded.</p>}
      <h3 className="hint">Output files</h3>
      {step.outputs.length === 0 ? <p className="hint">No output files recorded.</p> : <OutputFilesTable caseId={caseId} files={step.outputs} />}
    </>
  );
}

export function Examination() {
  const { caseId, detail, openDrawer, liveRecords } = useCase();
  const hasLog = detail?.has_activity_log ?? false;

  // Reload the step list whenever a step starts or finishes; rows keep their identity (step_id).
  const stepEvents = useMemo(() => highestSeq(liveRecords, ["step_started", "step_finished", "interrupted"]), [liveRecords]);
  const steps = useResource(() => getSteps(caseId), caseId, stepEvents, hasLog);

  const slots = useMemo(() => slotView(deriveRunning(steps.data ?? [], liveRecords), MIN_SLOTS), [steps.data, liveRecords]);

  if (!detail) {
    return (
      <div className="panel-body">
        <PhaseHeader phase="examination" />
        <p className="sub">Loading…</p>
      </div>
    );
  }

  return (
    <div className="panel-body">
      <PhaseHeader phase="examination" />
      {!hasLog ? (
        <NoLog />
      ) : (
        <Section what="the tool runs" res={steps} isEmpty={(d) => d.length === 0} empty="No tool runs recorded yet.">
          {(list) => {
            const done = list.filter((s) => s.status === "done").length;
            const failed = list.filter((s) => s.status === "failed").length;
            const running = list.filter((s) => s.status === "running").length;
            const rows = list.reduce((n, s) => n + (s.status === "done" ? (s.rows ?? 0) : 0), 0);
            return (
              <>
                <div className="grid g4" aria-label="Step summary">
                  <div className="card">
                    <h3>Steps done</h3>
                    <div className="big">
                      {done}/{list.length}
                    </div>
                  </div>
                  <div className="card" aria-label="Running steps">
                    <h3>Running</h3>
                    <div className="big">{running}</div>
                  </div>
                  <div className="card" aria-label="Failed steps">
                    <h3>Failed</h3>
                    <div className="big">{failed}</div>
                  </div>
                  <div className="card" aria-label="Rows loaded">
                    <h3>Rows loaded</h3>
                    <div className="big">{rows.toLocaleString()}</div>
                  </div>
                </div>

                <div className="card" style={{ marginTop: 12 }}>
                  <h3>Worker slots</h3>
                  <ul className="slots" aria-label="Worker slots">
                    {slots.map((t, i) => (
                      <li
                        key={i}
                        className={`slot ${t ? "busy" : ""}`}
                        aria-label={t ? `Slot ${i + 1}: ${t.tool} ${t.action}` : `Slot ${i + 1}: free`}
                      >
                        {t ? t.tool : "free"}
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="card" style={{ marginTop: 12 }}>
                  <h3>Tool runs</h3>
                  <table aria-label="Tool runs">
                    <thead>
                      <tr>
                        <th>Tool</th>
                        <th>Evidence</th>
                        <th>Status</th>
                        <th>Rows</th>
                        <th>Elapsed</th>
                        <th>Timeout</th>
                      </tr>
                    </thead>
                    <tbody>
                      {list.map((s) => (
                        <tr
                          key={s.step_id}
                          className="click"
                          onClick={() =>
                            openDrawer({
                              kind: "Tool run",
                              title: `${s.tool} ${s.action}`,
                              body: <StepBody step={s} caseId={caseId} />,
                            })
                          }
                        >
                          <td>
                            <button type="button" className="linklike">
                              {s.tool}
                            </button>
                            <div className="hint">{s.action}</div>
                            {s.error && <div className="hint err">{s.error}</div>}
                          </td>
                          <td className="mono">{s.evidence_id ?? "–"}</td>
                          <td>
                            <StatusPill status={s.status} />
                          </td>
                          <td>{s.rows === null ? "–" : s.rows.toLocaleString()}</td>
                          <td>{formatDuration(s.elapsed_s)}</td>
                          <td>{formatDuration(s.timeout_s)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            );
          }}
        </Section>
      )}
      <PhaseLog phase="examination" />
    </div>
  );
}
