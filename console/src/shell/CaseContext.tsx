import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { getCase } from "../api/client";
import { subscribeActivity } from "../api/sse";
import type { ActivityRecord, CaseDetail, ConnectionState } from "../api/types";
import { mergeRecords } from "../live/records";
import { applyRecords, type LiveView } from "./liveState";
import { useTabs, type TabsApi } from "./useTabs";

/** What the drawer shows. `body` is rendered inside the case providers, so it can follow live data. */
export interface DrawerContent {
  kind: string;
  title: string;
  body: ReactNode;
}

export interface CaseContextValue extends TabsApi {
  caseId: string;
  /** The case as last fetched; null while loading or after a load error. */
  detail: CaseDetail | null;
  loadError: string | null;
  /** `detail` plus the live records that arrived after it: status, phases and counters. */
  view: LiveView | null;
  /**
   * Every record received over SSE for this case, oldest first. Append-only and keyed by seq: a
   * refetch never removes records (applyRecords skips the ones the snapshot already covers).
   */
  liveRecords: readonly ActivityRecord[];
  connection: ConnectionState | null;
  /** Elapsed run time in seconds, ticking while the case runs; null when unknown. */
  elapsedS: number | null;
  drawer: DrawerContent | null;
  openDrawer: (content: DrawerContent) => void;
  closeDrawer: () => void;
  reload: () => void;
}

const Ctx = createContext<CaseContextValue | null>(null);

export function useCase(): CaseContextValue {
  const v = useContext(Ctx);
  if (!v) throw new Error("useCase must be used inside <CaseProvider>");
  return v;
}

/** Records are applied in batches so a burst renders once. */
const FLUSH_MS = 50;
/** Most live records kept in memory; older ones are covered by the server snapshot. */
const LIVE_CAP = 5000;
/** The server snapshot is re-read at most this often while records keep arriving. */
const REFETCH_MS = 1500;

/** How often a case without an activity log is re-read while it could still start one. */
const LOG_POLL_MS = 3000;

interface Snapshot {
  detail: CaseDetail;
  fetchedAt: number;
}

export function CaseProvider({ caseId, children }: { caseId: string; children: ReactNode }) {
  const tabs = useTabs(caseId);
  const [snap, setSnap] = useState<Snapshot | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [live, setLive] = useState<ActivityRecord[]>([]);
  const [connection, setConnection] = useState<ConnectionState | null>(null);
  const [drawer, setDrawer] = useState<DrawerContent | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const [reloadKey, setReloadKey] = useState(0);
  /** seq to resume the stream from, fixed by the first snapshot. */
  const [streamFrom, setStreamFrom] = useState<number | null>(null);

  const accept = useCallback((detail: CaseDetail) => {
    setSnap({ detail, fetchedAt: Date.now() });
    // -1 = no activity log yet; it becomes the log's last seq once the log appears
    setStreamFrom((from) => (from === null || from < 0 ? (detail.has_activity_log ? detail.last_seq : -1) : from));
  }, []);

  // initial load (and manual reload)
  useEffect(() => {
    let cancelled = false;
    setLoadError(null);
    getCase(caseId).then(
      (d) => {
        if (!cancelled) accept(d);
      },
      (e: unknown) => {
        if (!cancelled) setLoadError(e instanceof Error ? e.message : "could not load the case");
      },
    );
    return () => {
      cancelled = true;
    };
  }, [caseId, reloadKey, accept]);

  // A case that has no activity log yet (a run about to start) is polled until the log appears.
  const waitingForLog =
    snap !== null && !snap.detail.has_activity_log && (snap.detail.status === "running" || snap.detail.status === "idle");
  useEffect(() => {
    if (!waitingForLog) return;
    let stopped = false;
    const t = setInterval(() => {
      getCase(caseId).then(
        (d) => {
          if (!stopped) accept(d);
        },
        () => {
          // try again on the next tick
        },
      );
    }, LOG_POLL_MS);
    return () => {
      stopped = true;
      clearInterval(t);
    };
  }, [waitingForLog, caseId, accept]);

  // live stream: one connection per open case that has an activity log
  const buffer = useRef<ActivityRecord[]>([]);
  const refetchTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => {
    if (streamFrom === null || streamFrom < 0) return;
    let stopped = false;
    let flushTimer: ReturnType<typeof setTimeout> | null = null;

    const refetch = () => {
      refetchTimer.current = null;
      getCase(caseId).then(
        (d) => {
          if (!stopped) accept(d);
        },
        () => {
          // keep showing the last snapshot plus live records
        },
      );
    };
    const flush = () => {
      flushTimer = null;
      const batch = buffer.current;
      buffer.current = [];
      if (stopped || batch.length === 0) return;
      setLive((l) => mergeRecords(l, batch, LIVE_CAP));
      refetchTimer.current ??= setTimeout(refetch, REFETCH_MS);
    };

    const unsubscribe = subscribeActivity(
      caseId,
      streamFrom,
      (r) => {
        buffer.current.push(r);
        flushTimer ??= setTimeout(flush, FLUSH_MS);
      },
      (s) => {
        if (!stopped) setConnection(s);
      },
    );
    return () => {
      stopped = true;
      unsubscribe();
      if (flushTimer) clearTimeout(flushTimer);
      if (refetchTimer.current) clearTimeout(refetchTimer.current);
      refetchTimer.current = null;
      buffer.current = [];
    };
  }, [caseId, streamFrom, accept]);

  const view = useMemo(() => (snap ? applyRecords(snap.detail, live) : null), [snap, live]);

  // elapsed-time ticker, only while a run is in progress
  const running = view?.status === "running";
  useEffect(() => {
    if (!running) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [running]);

  const elapsedS = useMemo(() => {
    if (!snap || snap.detail.elapsed_s === null) return null;
    const extra = running ? Math.max(0, (now - snap.fetchedAt) / 1000) : 0;
    return Math.floor(snap.detail.elapsed_s + extra);
  }, [snap, running, now]);

  const openDrawer = useCallback((c: DrawerContent) => setDrawer(c), []);
  const closeDrawer = useCallback(() => setDrawer(null), []);
  const reload = useCallback(() => setReloadKey((k) => k + 1), []);

  const value: CaseContextValue = {
    caseId,
    detail: snap?.detail ?? null,
    loadError,
    view,
    liveRecords: live,
    connection,
    elapsedS,
    drawer,
    openDrawer,
    closeDrawer,
    reload,
    ...tabs,
  };
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}
