import type { ActivityRecord, ConnectionState } from "./types";

const MIN_RETRY_MS = 1000;
const MAX_RETRY_MS = 30_000;

/**
 * Subscribe to the live activity stream of a case.
 *
 * - Resumes after `lastSeq` (first connection) via `after_seq`; the browser's own automatic
 *   reconnects carry `Last-Event-ID`, and a replacement source (after the browser gave up)
 *   resumes from the highest seq seen.
 * - Records already seen (by seq) are dropped, so a replay after a reconnect never duplicates.
 * - Returns an unsubscribe function; after it, no more callbacks fire.
 */
export function subscribeActivity(
  caseId: string,
  lastSeq: number,
  onRecord: (record: ActivityRecord) => void,
  onState: (state: ConnectionState) => void,
): () => void {
  let stopped = false;
  let source: EventSource | null = null;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let retryMs = MIN_RETRY_MS;
  let state: ConnectionState | null = null;
  let highest = lastSeq;
  const seen = new Set<number>();

  const setState = (s: ConnectionState) => {
    if (s === state) return;
    state = s;
    onState(s);
  };

  const connect = () => {
    timer = null;
    const url = `/api/cases/${encodeURIComponent(caseId)}/stream?after_seq=${highest}`;
    const es = new EventSource(url, { withCredentials: true });
    source = es;

    es.onopen = () => {
      if (stopped || source !== es) return;
      retryMs = MIN_RETRY_MS;
      setState("connected");
    };

    es.onmessage = (ev: MessageEvent<string>) => {
      if (stopped || source !== es) return;
      let rec: unknown;
      try {
        rec = JSON.parse(ev.data);
      } catch {
        return;
      }
      const seq = (rec as { seq?: unknown } | null)?.seq;
      if (typeof seq !== "number" || !Number.isFinite(seq)) return;
      if (seq <= lastSeq || seen.has(seq)) return;
      seen.add(seq);
      if (seq > highest) highest = seq;
      onRecord(rec as ActivityRecord);
    };

    es.onerror = () => {
      if (stopped || source !== es) return;
      setState("reconnecting");
      if (es.readyState === 2 /* CLOSED */) {
        // The browser will not retry on its own (e.g. a non-200 answer): open a fresh source.
        es.close();
        source = null;
        timer = setTimeout(connect, retryMs);
        retryMs = Math.min(retryMs * 2, MAX_RETRY_MS);
      }
      // else: CONNECTING, the browser retries and sends Last-Event-ID itself.
    };
  };

  connect();

  return () => {
    if (stopped) return;
    stopped = true;
    if (timer !== null) clearTimeout(timer);
    timer = null;
    source?.close();
    source = null;
    setState("closed");
  };
}
