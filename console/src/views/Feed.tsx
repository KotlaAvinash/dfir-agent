import { memo, useRef, useState } from "react";
import type { ActivityRecord } from "../api/types";
import { agentFeed, recordText } from "../live/records";
import type { DrawerContent } from "../shell/CaseContext";
import { RecordBody } from "../shell/RecordBody";

const WHO_CLASS: Record<string, string> = {
  lead: "lead",
  windows: "win",
  memory: "mem",
  correlator: "cor",
  verifier: "ver",
};

export function whoOf(actor: string): { name: string; cls: string } {
  const name = actor.includes(":") ? actor.slice(actor.indexOf(":") + 1) : actor;
  return { name, cls: WHO_CLASS[name] ?? "" };
}

export type OpenDrawer = (c: DrawerContent) => void;

/** One feed line. Memoised on the (immutable) record, so a new record never re-renders old rows. */
export const FeedRow = memo(function FeedRow({ record, onOpen }: { record: ActivityRecord; onOpen: OpenDrawer }) {
  const who = whoOf(record.actor);
  const text = recordText(record);
  return (
    <li data-seq={record.seq}>
      <span className="ts">{record.ts_start.slice(11, 19)}</span>
      <span className={`who ${who.cls}`}>{who.name}</span>
      {" â†’ "}
      <button
        type="button"
        className="linklike"
        onClick={() => onOpen({ kind: "Activity record", title: text, body: <RecordBody record={record} /> })}
      >
        {text}
      </button>
    </li>
  );
});

/**
 * Hold policy for a newest-first feed. Browsers do not scroll-anchor at scrollTop 0, so rows
 * inserted at the top would move under the pointer and a click could land on the wrong row.
 * While the pointer is over the feed, or the reader has scrolled away from the top, records
 * newer than `frozenAt` are held back (counted, not inserted). Moving the pointer out while at
 * the top, or showing them explicitly, inserts them.
 */
export function useFeedHold(newestSeq: number) {
  const newest = useRef(newestSeq);
  newest.current = newestSeq;
  const flags = useRef({ over: false, away: false });
  const listRef = useRef<HTMLUListElement>(null);
  const [frozenAt, setFrozenAt] = useState<number | null>(null);

  const apply = (over: boolean, away: boolean) => {
    flags.current = { over, away };
    setFrozenAt((f) => (over || away ? (f ?? newest.current) : null));
  };
  return {
    frozenAt,
    listRef,
    handlers: {
      onPointerEnter: () => apply(true, flags.current.away),
      onPointerLeave: () => apply(false, flags.current.away),
      onScroll: () => apply(flags.current.over, (listRef.current?.scrollTop ?? 0) > 0),
    },
    showNew: () => {
      if (listRef.current) listRef.current.scrollTop = 0;
      apply(false, false);
    },
  };
}

/**
 * The agent feed with the hold policy; shared by the overview and the Analysis screen. It takes
 * the whole record list (oldest first) so a hold can pick its rows at the freeze point first and
 * only then keep the newest `limit` of them: records arriving while held never push rows off.
 */
export function LiveFeed({
  records,
  limit,
  label,
  emptyText,
  onOpen,
}: {
  /** Ascending by seq; any kind, the feed keeps the agent and verifier records. */
  records: readonly ActivityRecord[];
  limit: number;
  label: string;
  emptyText: string;
  onOpen: OpenDrawer;
}) {
  const newestAgent = agentFeed(records, 1)[0];
  const hold = useFeedHold(newestAgent ? newestAgent.seq : 0);
  const shown = agentFeed(records, limit, hold.frozenAt ?? Number.POSITIVE_INFINITY);
  const held = hold.frozenAt === null ? 0 : agentFeed(records, Number.POSITIVE_INFINITY).filter((r) => r.seq > hold.frozenAt!).length;
  return (
    <>
      {held > 0 && (
        <button type="button" className="feed-new" onClick={hold.showNew}>
          {held} new {held === 1 ? "record" : "records"} — show
        </button>
      )}
      {shown.length === 0 ? (
        <p className="hint">{emptyText}</p>
      ) : (
        <ul className="feed" aria-label={label} ref={hold.listRef} {...hold.handlers}>
          {shown.map((r) => (
            <FeedRow key={r.seq} record={r} onOpen={onOpen} />
          ))}
        </ul>
      )}
    </>
  );
}
