import { useEffect, useMemo, useRef, useState } from "react";
import { fileUrl, getPhaseLog } from "../../api/client";
import type { PhaseLogFile, PhaseLogResponse, PhaseName } from "../../api/types";
import { useCase } from "../../shell/CaseContext";
import { ErrorNote, formatBytes, Loading } from "./common";

/** Most lines kept in memory and on screen (the newest ones). */
export const MAX_LOG_LINES = 2000;
/** How often a running case's log is asked for new text. */
export const POLL_MS = 2000;

const PROBLEM_STATUSES = ["failed", "partial", "interrupted", "skipped"];

interface Block {
  lines: string[];
  /** Evidence id from the block header, null for none (`-`) or a header that is not an action. */
  evidence: string | null;
  problem: boolean;
}

const isHeader = (line: string) => line.startsWith("[") || line.startsWith("=====");

function textLines(text: string): string[] {
  if (text === "") return [];
  const lines = text.split("\n");
  if (lines[lines.length - 1] === "") lines.pop();
  return lines;
}

/**
 * Splits phase.log text into blocks (src/dfir/activity.py `_block`): a block starts at a line that
 * begins with `[` or `=====`, and its indented field lines follow. Header fields are separated by ` · `:
 * phase, actor, action, evidence id, status.
 */
export function parseBlocks(lines: readonly string[]): Block[] {
  const blocks: Block[] = [];
  let cur: Block | null = null;
  for (const line of lines) {
    if (cur === null || isHeader(line)) {
      cur = { lines: [], evidence: null, problem: false };
      blocks.push(cur);
      if (line.startsWith("[")) {
        const fields = line.split(" · ");
        if (fields.length >= 5) {
          const ev = fields[3].trim();
          cur.evidence = ev === "" || ev === "-" ? null : ev;
        }
        const head = line.trimEnd();
        if (PROBLEM_STATUSES.some((s) => head.endsWith(`· ${s}`))) cur.problem = true;
      }
    }
    cur.lines.push(line);
    if (line.startsWith("    error:")) cur.problem = true;
  }
  return blocks;
}

function PhaseLogPanel({ caseId, phase, running }: { caseId: string; phase: PhaseName; running: boolean }) {
  const [lines, setLines] = useState<string[]>([]);
  const [files, setFiles] = useState<PhaseLogFile[]>([]);
  const [truncated, setTruncated] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [level, setLevel] = useState<"all" | "problems">("all");
  const [evidence, setEvidence] = useState("");
  const next = useRef<number | null>(null);
  const busy = useRef(false);
  const wasRunning = useRef(false);
  const finalQueued = useRef(false);

  // one in-flight request outlives a change of `running`, so only unmounting drops its answer
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  useEffect(() => {
    const apply = (r: PhaseLogResponse, first: boolean) => {
      const chunk = r.log;
      const fresh = textLines(chunk.text);
      // text that does not continue where the last chunk ended (a replaced file) restarts the view
      const restart = first || chunk.offset !== next.current;
      next.current = chunk.next_offset;
      setLines((cur) => {
        const all = restart ? fresh : cur.concat(fresh);
        return all.length > MAX_LOG_LINES ? all.slice(all.length - MAX_LOG_LINES) : all;
      });
      setFiles(r.files);
      if (first) setTruncated(chunk.truncated);
      setError(null);
    };
    const load = (first: boolean) => {
      if (busy.current) return;
      busy.current = true;
      const done = () => {
        busy.current = false;
        // the final load was asked for while this request was in flight
        if (finalQueued.current && alive.current) {
          finalQueued.current = false;
          load(next.current === null);
        }
      };
      getPhaseLog(caseId, phase, first ? undefined : (next.current ?? undefined)).then(
        (r) => {
          if (alive.current) {
            apply(r, first);
            setLoaded(true);
          }
          done();
        },
        (e: unknown) => {
          if (alive.current) {
            setError(e instanceof Error ? e.message : "request failed");
            setLoaded(true);
          }
          done();
        },
      );
    };
    // the first load is the tail; while the case runs, later loads continue from next_offset
    if (next.current === null) load(true);
    if (!running) {
      // polling just stopped: one last load picks up what was written since the final tick
      if (wasRunning.current && next.current !== null) {
        if (busy.current) finalQueued.current = true;
        else load(false);
      }
      wasRunning.current = false;
      return;
    }
    wasRunning.current = true;
    // a failed first load is retried by the next tick
    const timer = setInterval(() => load(next.current === null), POLL_MS);
    return () => clearInterval(timer);
  }, [caseId, phase, running]);

  const blocks = useMemo(() => parseBlocks(lines), [lines]);
  const evidenceIds = useMemo(
    () => [...new Set(blocks.map((b) => b.evidence).filter((e): e is string => e !== null))].sort(),
    [blocks],
  );
  const shown = blocks.filter((b) => (level === "all" || b.problem) && (evidence === "" || b.evidence === evidence));

  return (
    <div className="card" style={{ marginTop: 12 }}>
      <h3>Phase log</h3>
      {error && <ErrorNote what="the phase log" message={error} />}
      {!loaded ? (
        <Loading />
      ) : (
        <>
          <div className="filters">
            <label>
              Level{" "}
              <select aria-label="Level" value={level} onChange={(e) => setLevel(e.target.value === "problems" ? "problems" : "all")}>
                <option value="all">All</option>
                <option value="problems">Problems</option>
              </select>
            </label>{" "}
            <label>
              Evidence{" "}
              <select aria-label="Evidence" value={evidence} onChange={(e) => setEvidence(e.target.value)}>
                <option value="">All</option>
                {evidenceIds.map((id) => (
                  <option key={id} value={id}>
                    {id}
                  </option>
                ))}
              </select>
            </label>
          </div>
          {truncated && <p className="hint">Only the end of a long log is shown. Download the full file below.</p>}
          {lines.length === 0 ? (
            <p className="hint">No phase log yet.</p>
          ) : shown.length === 0 ? (
            <p className="hint">No log entries match these filters.</p>
          ) : (
            <pre aria-label="Phase log text" tabIndex={0} style={{ maxHeight: 360, overflow: "auto" }}>
              {shown.map((b) => b.lines.join("\n")).join("\n")}
            </pre>
          )}
          {files.length > 0 && (
            <ul aria-label="Phase log files">
              {files.map((f) => (
                <li key={f.path}>
                  <a href={fileUrl(caseId, f.path)} download>
                    {f.name}
                  </a>{" "}
                  <span className="hint">{formatBytes(f.size_bytes)}</span>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </div>
  );
}

/** The text log of one phase (`logs/<n>-<phase>/phase.log`) with level and evidence filters and downloads. */
export function PhaseLog({ phase }: { phase: PhaseName }) {
  const { caseId, detail } = useCase();
  return <PhaseLogPanel key={`${caseId}|${phase}`} caseId={caseId} phase={phase} running={detail?.status === "running"} />;
}
