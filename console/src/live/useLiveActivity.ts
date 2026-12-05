import { useEffect, useMemo, useRef, useState } from "react";
import { getActivity, getAgents, getFindings, getSteps } from "../api/client";
import type { ActivityRecord, Agent, ConnectionState, Finding, PhaseState, Step } from "../api/types";
import { useCase } from "../shell/CaseContext";
import { deriveRunning, findingKey, highestSeq, mergeRecords, recordFindingKey, slotView, verdictOf, type RunningTool } from "./records";

/** How many of the newest records the first page asks for. */
const FIRST_PAGE = 200;
/** Worker slots always shown (free ones included), as in the prototype. */
export const MIN_SLOTS = 8;

export interface LiveCounters {
  agentsActive: number;
  toolsRunning: number;
  events: number;
  findings: number;
}

export interface LiveActivity {
  /** Latest page plus everything streamed since, ascending by seq, no duplicates. */
  records: readonly ActivityRecord[];
  connection: ConnectionState | null;
  hasLog: boolean;
  /** Phases that are running now (or, when none is, the last one that ran). */
  currentPhases: PhaseState[];
  counters: LiveCounters;
  running: RunningTool[];
  /** One entry per worker slot; null when the slot is free. */
  slots: (RunningTool | null)[];
  agents: Agent[];
  /** Newest first. */
  findings: Finding[];
  /** The first page or a side list could not be loaded. */
  loadError: string | null;
}

function currentPhases(phases: readonly PhaseState[]): PhaseState[] {
  const running = phases.filter((p) => p.status === "running");
  if (running.length) return running;
  const started = phases.filter((p) => p.status !== "not_started");
  return started.length ? [started[started.length - 1]] : [];
}

function newestFirst(findings: Finding[]): Finding[] {
  const key = (f: Finding) => f.recorded_ts ?? "";
  return [...findings].sort((a, b) => (key(a) < key(b) ? 1 : key(a) > key(b) ? -1 : b.id.localeCompare(a.id)));
}

/**
 * Live data for the overview. There is exactly one SSE subscription per case and it lives in the
 * case context; this hook adds the latest page of records (loaded once) and the lists the
 * overview shows (running steps, agents, findings), and merges them into an append-only,
 * seq-keyed record list so rows already shown are never replaced.
 */
export function useLiveActivity(): LiveActivity {
  const { caseId, detail, view, liveRecords, connection } = useCase();
  const hasLog = detail?.has_activity_log ?? false;
  const loaded = detail !== null;

  const lastSeqRef = useRef(0);
  if (detail) lastSeqRef.current = Math.max(lastSeqRef.current, detail.last_seq);

  const [page, setPage] = useState<ActivityRecord[]>([]);
  const [steps, setSteps] = useState<Step[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [error, setError] = useState<string | null>(null);

  // First page: once per case, as soon as the case is known.
  useEffect(() => {
    if (!loaded || !hasLog) return;
    let cancelled = false;
    const after = Math.max(0, lastSeqRef.current - FIRST_PAGE);
    getActivity(caseId, { after_seq: after, limit: FIRST_PAGE }).then(
      (p) => {
        if (!cancelled) setPage((cur) => mergeRecords(cur, p.records));
      },
      (e: unknown) => {
        if (!cancelled) setError(e instanceof Error ? e.message : "could not load recent activity");
      },
    );
    return () => {
      cancelled = true;
    };
  }, [caseId, loaded, hasLog]);

  // Steps follow step events (by newest seq, not a count: the live store is capped).
  const stepSeq = useMemo(() => highestSeq(liveRecords, ["step_started", "step_finished", "interrupted"]), [liveRecords]);
  useEffect(() => {
    if (!loaded || !hasLog) return;
    let cancelled = false;
    getSteps(caseId).then(
      (s) => {
        if (!cancelled) setSteps(s);
      },
      () => {
        // the slots then follow the live records only
      },
    );
    return () => {
      cancelled = true;
    };
  }, [caseId, loaded, hasLog, stepSeq]);

  // Side lists follow the counters: refetch when the number of findings or active agents changes.
  const findingCount = view?.findings ?? 0;
  const agentsActive = view?.agentsActive ?? 0;
  useEffect(() => {
    if (!loaded || !hasLog) return;
    let cancelled = false;
    getFindings(caseId).then(
      (f) => {
        if (!cancelled) setFindings(f);
      },
      (e: unknown) => {
        if (!cancelled) setError(e instanceof Error ? e.message : "could not load findings");
      },
    );
    return () => {
      cancelled = true;
    };
  }, [caseId, loaded, hasLog, findingCount]);
  useEffect(() => {
    if (!loaded || !hasLog) return;
    let cancelled = false;
    getAgents(caseId).then(
      (a) => {
        if (!cancelled) setAgents(a);
      },
      () => {
        // the agent count still comes from the case counters
      },
    );
    return () => {
      cancelled = true;
    };
  }, [caseId, loaded, hasLog, agentsActive]);

  const records = useMemo(() => mergeRecords(page, liveRecords), [page, liveRecords]);
  const running = useMemo(() => deriveRunning(steps, records), [steps, records]);
  const slots = useMemo(() => slotView(running, MIN_SLOTS), [running]);
  // Verifier records update a finding's status live (no refetch needed).
  const sortedFindings = useMemo(() => {
    const verdict = new Map<string, { status: Finding["status"]; reason: string | null }>();
    for (const r of records) {
      if (r.kind !== "finding_verified") continue;
      const id = recordFindingKey(r);
      if (id === null) continue;
      verdict.set(id, verdictOf(r));
    }
    const patched = findings.map((f) => {
      const v = verdict.get(findingKey(f.id) ?? f.id);
      return v && (f.status !== v.status || f.reason !== v.reason) ? { ...f, ...v } : f;
    });
    return newestFirst(patched);
  }, [findings, records]);
  const phases = useMemo(() => currentPhases(view?.phases ?? []), [view?.phases]);

  // A step the server reports as running has its own count; the live derivation can only differ
  // while the snapshot catches up, so the counter from the case view stays the headline number.
  const counters: LiveCounters = {
    agentsActive,
    toolsRunning: view?.toolsRunning ?? 0,
    events: view?.events ?? 0,
    findings: findingCount,
  };

  return {
    records,
    connection,
    hasLog,
    currentPhases: phases,
    counters,
    running,
    slots,
    agents,
    findings: sortedFindings,
    loadError: error,
  };
}
