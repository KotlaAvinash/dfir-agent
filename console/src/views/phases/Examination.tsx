import { useMemo, useState, type MouseEvent } from "react";
import { fileUrl, getSteps, openIn } from "../../api/client";
import type { Step, StepCounts } from "../../api/types";
import { deriveRunning, highestSeq, slotView } from "../../live/records";
import { MIN_SLOTS } from "../../live/useLiveActivity";
import { useCase } from "../../shell/CaseContext";
import { Coverage } from "../Coverage";
import { PhaseLog } from "./PhaseLog";
import {
  baseName,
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
    ["Tool name", step.tool_name ?? null],
    ["Family", step.family ?? null],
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

/** Family order of the tool cards; anything else (or none) is "other", last. */
export const FAMILY_ORDER = [
  "eventlogs",
  "execution",
  "persistence",
  "filesystem",
  "user_activity",
  "browser",
  "network",
  "malware",
] as const;
export const OTHER_FAMILY = "other";

const FINAL = new Set(["done", "partial", "failed", "skipped", "interrupted"]);
const OK = new Set(["done", "partial"]);

/** The server's step_counts definition (derive.step_counts), for a server that sends no counts. */
export function stepCounts(steps: readonly Pick<Step, "status">[]): StepCounts {
  const sts = steps.map((s) => s.status as string);
  return {
    total: sts.length,
    finished: sts.filter((s) => FINAL.has(s)).length,
    done: sts.filter((s) => OK.has(s)).length,
    running: sts.filter((s) => s === "running").length,
  };
}

/** Steps grouped by family in FAMILY_ORDER, then "other"; empty groups left out; step order kept. */
export function groupByFamily(steps: readonly Step[]): [string, Step[]][] {
  const known = new Set<string>(FAMILY_ORDER);
  const by = new Map<string, Step[]>();
  for (const s of steps) {
    const f = s.family && known.has(s.family) ? s.family : OTHER_FAMILY;
    const list = by.get(f) ?? [];
    list.push(s);
    by.set(f, list);
  }
  return [...FAMILY_ORDER, OTHER_FAMILY].filter((f) => by.has(f)).map((f) => [f, by.get(f)!]);
}

const TIMELINE_EXPLORER = "TimelineExplorer";
const isCsv = (p: string) => /\.csv$/i.test(p);
const stop = (e: MouseEvent) => e.stopPropagation();

function ToolCard({ step, caseId, onOpen }: { step: Step; caseId: string; onOpen: () => void }) {
  const [openError, setOpenError] = useState<string | null>(null);
  const [opening, setOpening] = useState<string | null>(null);
  const name = step.tool_name || step.tool || step.action;
  const log = step.log ?? step.log_path;
  const raw = step.raw_files ?? [];

  const open = async (e: MouseEvent, rel: string) => {
    e.stopPropagation();
    setOpenError(null);
    setOpening(rel);
    try {
      await openIn(caseId, TIMELINE_EXPLORER, rel);
    } catch (err) {
      setOpenError(err instanceof Error ? err.message : "could not open the file");
    } finally {
      setOpening(null);
    }
  };

  return (
    <li className="card tool-card click" aria-label={`Tool run ${name} ${step.evidence_id ?? ""}`.trim()} onClick={onOpen}>
      <div>
        <button type="button" className="linklike" onClick={(e) => { e.stopPropagation(); onOpen(); }}>
          {name}
        </button>{" "}
        {step.tool_version && <span className="hint mono">{step.tool_version}</span>} <StatusPill status={step.status} />
      </div>
      <div className="hint">
        {step.action}
        {step.evidence_id ? ` · ${step.evidence_id}` : ""}
      </div>
      <div>
        {step.rows === null ? "–" : step.rows.toLocaleString()} rows · {formatDuration(step.elapsed_s)}
      </div>
      {step.error && <div className="hint err">{step.error}</div>}
      {(raw.length > 0 || log) && (
        <div className="tool-files">
          {raw.map((rel) => (
            <div key={rel} className="mono wrap">
              <a href={fileUrl(caseId, rel)} download aria-label={`Download ${baseName(rel)}`} onClick={stop}>
                {baseName(rel)}
              </a>
              {isCsv(rel) && (
                <>
                  {" "}
                  <button
                    type="button"
                    disabled={opening !== null}
                    aria-label={`Open ${baseName(rel)} in Timeline Explorer`}
                    onClick={(e) => void open(e, rel)}
                  >
                    Open in Timeline Explorer
                  </button>
                </>
              )}
            </div>
          ))}
          {log && (
            <div>
              <a href={fileUrl(caseId, log)} download aria-label="Download tool log" onClick={stop}>
                tool log
              </a>
            </div>
          )}
        </div>
      )}
      {openError && (
        <p className="hint err" role="alert">
          {openError}
        </p>
      )}
    </li>
  );
}

export function Examination() {
  const { caseId, detail, view, openDrawer, liveRecords } = useCase();
  const hasLog = detail?.has_activity_log ?? false;

  // Reload the step list whenever a step starts or finishes; cards keep their identity (step_id).
  const stepEvents = useMemo(() => highestSeq(liveRecords, ["step_started", "step_finished", "interrupted"]), [liveRecords]);
  const steps = useResource(() => getSteps(caseId), caseId, stepEvents, hasLog);

  const slots = useMemo(() => slotView(deriveRunning(steps.data ?? [], liveRecords), MIN_SLOTS), [steps.data, liveRecords]);
  const serverCounts = view?.phases.find((p) => p.phase === "examination")?.counts;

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
        <>
          <Section what="the tool runs" res={steps} isEmpty={(d) => d.length === 0} empty="No tool runs recorded yet.">
            {(list) => {
              // A7: the same numbers as the phase card (the server's counts); the same definition otherwise
              const c = serverCounts ?? stepCounts(list);
              const failed = list.filter((s) => s.status === "failed").length;
              const rows = list.reduce((n, s) => n + (OK.has(s.status) ? (s.rows ?? 0) : 0), 0);
              return (
                <>
                  <div className="grid g4" aria-label="Step summary">
                    <div className="card" aria-label="Steps finished">
                      <h3>Steps finished</h3>
                      <div className="big">
                        {c.finished}/{c.total}
                      </div>
                    </div>
                    <div className="card" aria-label="Steps done">
                      <h3>Done</h3>
                      <div className="big">{c.done}</div>
                    </div>
                    <div className="card" aria-label="Running steps">
                      <h3>Running</h3>
                      <div className="big">{c.running}</div>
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

                  <div className="tool-runs" aria-label="Tool runs">
                    {groupByFamily(list).map(([family, group]) => (
                      <section key={family} aria-label={`Family ${family}`} className="family" style={{ marginTop: 12 }}>
                        <h3>{family.replace("_", " ")}</h3>
                        <ul className="tool-cards">
                          {group.map((s) => (
                            <ToolCard
                              key={s.step_id}
                              step={s}
                              caseId={caseId}
                              onOpen={() =>
                                openDrawer({
                                  kind: "Tool run",
                                  title: `${s.tool} ${s.action}`,
                                  body: <StepBody step={s} caseId={caseId} />,
                                })
                              }
                            />
                          ))}
                        </ul>
                      </section>
                    ))}
                  </div>
                </>
              );
            }}
          </Section>
          <Coverage refreshKey={stepEvents} />
        </>
      )}
      <PhaseLog phase="examination" />
    </div>
  );
}
