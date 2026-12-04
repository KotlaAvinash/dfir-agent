import type { ActivityRecord, Step } from "../api/types";

/**
 * Append-only merge of activity records keyed by `seq`.
 *
 * - A seq that is already stored is ignored (the stored object is kept, so memoised rows never
 *   re-render and a replay after a reconnect cannot duplicate anything).
 * - The result is ascending by seq. When nothing new is added the same array is returned.
 * - `cap` trims the oldest records; the newest `cap` are kept.
 */
export function mergeRecords(
  existing: readonly ActivityRecord[],
  incoming: readonly ActivityRecord[],
  cap = Number.POSITIVE_INFINITY,
): ActivityRecord[] {
  if (incoming.length === 0) return existing as ActivityRecord[];
  const have = new Set<number>();
  for (const r of existing) have.add(r.seq);
  const fresh: ActivityRecord[] = [];
  for (const r of incoming) {
    if (have.has(r.seq)) continue;
    have.add(r.seq);
    fresh.push(r);
  }
  if (fresh.length === 0) return existing as ActivityRecord[];

  let merged: ActivityRecord[];
  const lastSeq = existing.length ? existing[existing.length - 1].seq : -Infinity;
  fresh.sort((a, b) => a.seq - b.seq);
  if (fresh[0].seq > lastSeq) {
    merged = existing.concat(fresh);
  } else {
    merged = existing.concat(fresh).sort((a, b) => a.seq - b.seq);
  }
  return merged.length > cap ? merged.slice(merged.length - cap) : merged;
}

export interface RunningTool {
  /** seq of the step_started record; pairs with the finish record's action_id. */
  actionId: number;
  tool: string;
  action: string;
  evidenceId: string | null;
  slot: number;
  startedAt: string | null;
  message: string | null;
}

function slotOf(details: Record<string, unknown> | null): number | null {
  const s = details?.worker_slot;
  return typeof s === "number" && Number.isInteger(s) && s >= 0 ? s : null;
}

/**
 * Tools that have started and not finished. Begins with the steps the server reports as running
 * (their start may be older than the records at hand), then replays the records: a
 * `step_started` adds a tool, the `step_finished` with the same `action_id` removes it.
 * Every tool gets its own slot: its reported slot when free, otherwise the lowest free one.
 */
export function deriveRunning(steps: readonly Step[], records: readonly ActivityRecord[]): RunningTool[] {
  const running = new Map<number, Omit<RunningTool, "slot"> & { want: number | null }>();
  for (const s of steps) {
    if (s.status !== "running") continue;
    running.set(s.action_id, {
      actionId: s.action_id, tool: s.tool, action: s.action, evidenceId: s.evidence_id,
      startedAt: null, message: null, want: s.worker_slot,
    });
  }
  for (const r of records) {
    if (r.kind === "step_started") {
      const prev = running.get(r.action_id);
      running.set(r.action_id, {
        actionId: r.action_id, tool: r.tool ?? prev?.tool ?? r.action, action: r.action,
        evidenceId: r.evidence_id, startedAt: r.ts_start, message: r.message,
        want: slotOf(r.details) ?? prev?.want ?? null,
      });
    } else if (r.kind === "step_finished") {
      running.delete(r.action_id);
    }
  }

  const entries = [...running.values()].sort((a, b) => a.actionId - b.actionId);
  const taken = new Set<number>();
  const out: RunningTool[] = [];
  const pending: typeof entries = [];
  for (const e of entries) {
    if (e.want !== null && !taken.has(e.want)) {
      taken.add(e.want);
      out.push({ ...strip(e), slot: e.want });
    } else {
      pending.push(e);
    }
  }
  for (const e of pending) {
    let slot = 0;
    while (taken.has(slot)) slot += 1;
    taken.add(slot);
    out.push({ ...strip(e), slot });
  }
  return out.sort((a, b) => a.slot - b.slot);
}

function strip(e: Omit<RunningTool, "slot"> & { want: number | null }): Omit<RunningTool, "slot"> {
  const { want: _want, ...rest } = e;
  return rest;
}

/** One entry per slot: the tool running in it, or null when the slot is free. */
export function slotView(running: readonly RunningTool[], minSlots: number): (RunningTool | null)[] {
  const highest = running.reduce((m, r) => Math.max(m, r.slot + 1), 0);
  const view: (RunningTool | null)[] = Array.from({ length: Math.max(minSlots, highest) }, () => null);
  for (const r of running) view[r.slot] = r;
  return view;
}

/** The records that belong in the live agent feed (agents and the verifier), newest first. */
export function agentFeed(records: readonly ActivityRecord[], limit: number): ActivityRecord[] {
  const out: ActivityRecord[] = [];
  for (let i = records.length - 1; i >= 0 && out.length < limit; i--) {
    const r = records[i];
    if (r.actor.startsWith("agent:") || r.actor === "system:verifier") out.push(r);
  }
  return out;
}

/** Finding ids compare as text without a leading "F": the log writes 7, the API may say "F7". */
export const findingKey = (id: unknown): string | null =>
  typeof id === "string" || typeof id === "number" ? String(id).replace(/^F/i, "") : null;

/** The finding a record is about: `details.finding_id` (real log) or `details.id` (older shape). */
export function recordFindingKey(r: ActivityRecord): string | null {
  const d = r.details as { finding_id?: unknown; id?: unknown } | null;
  return findingKey(d?.finding_id ?? d?.id);
}

/**
 * Verifier outcome of a `finding_verified` record: `details.decision` when present, else the
 * record status (failed = rejected). The reason is `details.verify_note`, else `error`.
 */
export function verdictOf(r: ActivityRecord): { status: "verified" | "rejected"; reason: string | null } {
  const d = r.details as { decision?: unknown; verify_note?: unknown } | null;
  const rejected = typeof d?.decision === "string" ? d.decision === "rejected" : r.status === "failed";
  if (!rejected) return { status: "verified", reason: null };
  return { status: "rejected", reason: typeof d?.verify_note === "string" ? d.verify_note : r.error };
}
