import { useEffect, useRef, useState, type ReactNode } from "react";
import { fileUrl } from "../../api/client";
import type { OutputFile, PhaseName } from "../../api/types";
import { useCase } from "../../shell/CaseContext";
import { PHASE_LABELS } from "../../shell/model";

// ---- data loading -----------------------------------------------------------------------------

export interface Resource<T> {
  data: T | null;
  error: string | null;
  loading: boolean;
}

/**
 * Loads one thing for the open case. `refreshKey` triggers a reload that keeps the old data on
 * screen (rows stay mounted, so clicks and open drawers are never lost); a different `caseId`
 * drops it. A superseded request never overwrites a newer one.
 */
export function useResource<T>(
  load: () => Promise<T>,
  caseId: string,
  refreshKey: string | number = 0,
  enabled = true,
): Resource<T> {
  const loadRef = useRef(load);
  loadRef.current = load;
  const [state, setState] = useState<{ caseId: string; data: T | null; error: string | null; done: boolean }>({
    caseId,
    data: null,
    error: null,
    done: false,
  });

  useEffect(() => {
    if (!enabled) return;
    let cancelled = false;
    loadRef.current().then(
      (data) => {
        if (!cancelled) setState({ caseId, data, error: null, done: true });
      },
      (e: unknown) => {
        if (!cancelled)
          setState((s) => ({
            caseId,
            data: s.caseId === caseId ? s.data : null,
            error: e instanceof Error ? e.message : "request failed",
            done: true,
          }));
      },
    );
    return () => {
      cancelled = true;
    };
  }, [caseId, refreshKey, enabled]);

  const mine = state.caseId === caseId;
  return {
    data: mine ? state.data : null,
    error: mine ? state.error : null,
    loading: enabled && !(mine && state.done),
  };
}

// ---- formatting -------------------------------------------------------------------------------

export function formatBytes(n: number | null | undefined): string {
  if (n === null || n === undefined) return "unknown";
  if (n < 1024) return `${n} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let v = n;
  let i = -1;
  do {
    v /= 1024;
    i += 1;
  } while (v >= 1024 && i < units.length - 1);
  return `${v.toFixed(1)} ${units[i]}`;
}

export function formatDuration(s: number | null | undefined): string {
  if (s === null || s === undefined) return "–";
  if (s < 60) return `${Math.round(s * 10) / 10}s`;
  const m = Math.floor(s / 60);
  const sec = Math.round(s % 60);
  if (m < 60) return `${m}m ${sec}s`;
  return `${Math.floor(m / 60)}h ${m % 60}m`;
}

export const baseName = (p: string): string => p.split(/[\\/]/).pop() || p;

/**
 * One PowerShell word. Anything outside [A-Za-z0-9_./:\=-] is wrapped in single quotes (nothing
 * expands inside them) with embedded single quotes doubled, so a pasted command means what it says.
 */
export function shellWord(a: string): string {
  if (a !== "" && /^[A-Za-z0-9_./:\\=-]+$/.test(a)) return a;
  return `'${a.replace(/['‘’‚‛]/g, (c) => c + c)}'`;
}

/**
 * The path relative to the case folder, or null when the path is outside it (or unknown, or has
 * a `..` segment). The files route takes case-relative paths only. Windows-style folders
 * compare case-insensitively; a backslash counts as `/`.
 */
export function toCaseRelative(path: string, caseDir: string | null | undefined): string | null {
  if (!caseDir || path.includes("\0")) return null;
  const norm = (x: string) => x.replace(/\\/g, "/");
  const dir = norm(caseDir).replace(/\/+$/, "");
  const p = norm(path);
  const windows = /^[A-Za-z]:/.test(dir) || caseDir.includes("\\");
  const fold = (x: string) => (windows ? x.toLowerCase() : x);
  if (!fold(p).startsWith(`${fold(dir)}/`)) return null;
  const rel = p.slice(dir.length + 1);
  if (rel === "" || rel.split("/").some((seg) => seg === ".." || seg === "")) return null;
  return rel;
}

/**
 * A tool command as one PowerShell line. The `& ` call operator is always present: a program path
 * that needed quoting (a space in it) is only a string to PowerShell without it.
 */
export const commandLine = (argv: readonly string[]): string => `& ${argv.map(shellWord).join(" ")}`;

// ---- small components -------------------------------------------------------------------------

export function Loading() {
  return <p className="sub">Loading…</p>;
}

export function ErrorNote({ what, message }: { what: string; message: string }) {
  return (
    <p className="hint err" role="alert">
      Could not load {what}: {message}
    </p>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="hint">{children}</p>;
}

export function NoLog() {
  return <p className="sub">This case has no activity log, so there is no progress or live data to show.</p>;
}

/** Renders loading / error / empty / content for one resource. */
export function Section<T>({
  what,
  res,
  isEmpty,
  empty,
  children,
}: {
  what: string;
  res: Resource<T>;
  isEmpty: (data: T) => boolean;
  empty: ReactNode;
  children: (data: T) => ReactNode;
}) {
  if (res.error && res.data === null) return <ErrorNote what={what} message={res.error} />;
  if (res.data === null) return <Loading />;
  return (
    <>
      {res.error && <ErrorNote what={what} message={res.error} />}
      {isEmpty(res.data) ? <Empty>{empty}</Empty> : children(res.data)}
    </>
  );
}

export function CopyButton({ text, label }: { text: string; label: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => () => {
    if (timer.current) clearTimeout(timer.current);
  }, []);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setState("copied");
    } catch {
      setState("failed");
    }
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => setState("idle"), 2000);
  };
  return (
    <button type="button" className="copy" aria-label={`Copy ${label}`} onClick={() => void copy()}>
      {state === "copied" ? "Copied" : state === "failed" ? "Copy failed" : "Copy"}
    </button>
  );
}

/** A command shown as text with a copy button. */
export function CommandBox({ command, label }: { command: string; label: string }) {
  return (
    <div className="cmd">
      <pre>{command}</pre>
      <CopyButton text={command} label={label} />
    </div>
  );
}

const PILL: Record<string, string> = {
  running: "run",
  done: "ok",
  verified: "ok",
  failed: "bad",
  rejected: "bad",
  encrypted: "warn",
  unsupported: "warn",
  interrupted: "warn",
  stopped: "warn",
  partial: "warn",
  queued: "q",
  skipped: "q",
  pending: "q",
  draft: "q",
  missing: "warn",
  listed: "q",
  unpacked: "q",
  attached: "q",
  merged: "q",
};

export function StatusPill({ status }: { status: string }) {
  return <span className={`pill ${PILL[status] ?? "q"}`}>{status.replace("_", " ")}</span>;
}

/** Output files with path, format, size and both hashes; every file has a download link. */
export function OutputFilesTable({ caseId, files }: { caseId: string; files: readonly OutputFile[] }) {
  const { detail } = useCase();
  const caseDir = detail?.case_dir ?? null;
  if (files.length === 0) return <p className="hint">No output files recorded.</p>;
  return (
    <table aria-label="Output files">
      <thead>
        <tr>
          <th>Path</th>
          <th>Format</th>
          <th>Size</th>
          <th>SHA-256</th>
          <th>MD5</th>
          <th />
        </tr>
      </thead>
      <tbody>
        {files.map((o) => (
          <tr key={o.path}>
            <td className="mono wrap">{o.path}</td>
            <td>{o.format}</td>
            <td>{formatBytes(o.size_bytes)}</td>
            <td className="mono wrap">{o.sha256 ?? "–"}</td>
            <td className="mono wrap">{o.md5 ?? "–"}</td>
            <td>
              {(() => {
                const rel = toCaseRelative(o.path, caseDir);
                return rel === null ? (
                  <span className="hint">{caseDir ? "outside case folder" : "case folder unknown"}</span>
                ) : (
                  <a href={fileUrl(caseId, rel)} download aria-label={`Download ${baseName(o.path)}`}>
                    download
                  </a>
                );
              })()}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** Heading with the phase's state from the live view. */
export function PhaseHeader({ phase }: { phase: PhaseName }) {
  const { view } = useCase();
  const p = view?.phases.find((x) => x.phase === phase);
  return (
    <>
      <h2>
        {PHASE_LABELS[phase]} {p && <StatusPill status={p.status} />}
      </h2>
      {p?.info && <p className="sub">{p.info}</p>}
    </>
  );
}
