import { useState, type FormEvent } from "react";
import { getTimeline } from "../api/client";
import type { TimelinePage, TimelineParams, TimelineRow } from "../api/types";
import { useCase } from "../shell/CaseContext";
import { Empty, Section, useResource } from "./phases/common";
import { Pager } from "./shared/controls";

/** Hard ceiling on rows on screen, whatever the server sends (Review Focus 3). */
const MAX_ROWS = 500;
const PAGE_SIZES = [50, 100, 250, 500] as const;
const DEFAULT_PAGE_SIZE = 100;

type Filters = Pick<TimelineParams, "from" | "to" | "host" | "user" | "artifact" | "q">;
const EMPTY: Filters = {};

const FIELDS: { key: keyof Filters; label: string; placeholder?: string }[] = [
  { key: "from", label: "From (UTC)", placeholder: "2026-12-02T10:00:00Z" },
  { key: "to", label: "To (UTC)", placeholder: "2026-12-02T11:00:00Z" },
  { key: "host", label: "Host" },
  { key: "user", label: "User" },
  { key: "artifact", label: "Artifact" },
  { key: "q", label: "Text" },
];

function TimelineRowBody({ row }: { row: TimelineRow }) {
  const rows: [string, string | null | undefined][] = [
    ["Event ID", String(row.event_id)],
    ["Time (UTC)", row.ts_utc],
    ["Host", row.host],
    ["User", row.user],
    ["Artifact", row.artifact],
    ["Event type", row.event_type],
    ["Message", row.message],
    ["raw_ref", row.raw_ref],
    ["source_file", row.source_file ?? "not recorded"],
    ["Cited by findings", row.cited_by.join(", ") || "none"],
  ];
  return (
    <table>
      <tbody>
        {rows
          .filter(([, v]) => v !== null && v !== undefined && v !== "")
          .map(([k, v]) => (
            <tr key={k}>
              <th scope="row">{k}</th>
              <td className="mono wrap">{v}</td>
            </tr>
          ))}
      </tbody>
    </table>
  );
}

export function Timeline() {
  const { caseId, openDrawer } = useCase();
  const [draft, setDraft] = useState<Filters>(EMPTY);
  const [applied, setApplied] = useState<Filters>(EMPTY);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState<number>(DEFAULT_PAGE_SIZE);

  const params: TimelineParams = { ...applied, page, page_size: Math.min(pageSize, MAX_ROWS) };
  const res = useResource(() => getTimeline(caseId, params), caseId, JSON.stringify(params));

  const apply = (e: FormEvent) => {
    e.preventDefault();
    const clean: Filters = {};
    for (const f of FIELDS) {
      const v = draft[f.key]?.trim();
      if (v) clean[f.key] = v;
    }
    setApplied(clean);
    setPage(1);
  };
  const clear = () => {
    setDraft(EMPTY);
    setApplied(EMPTY);
    setPage(1);
  };

  const data: TimelinePage | null = res.data;
  const settled = data !== null && data.page === page && data.page_size === params.page_size;
  const pages = data ? Math.max(1, Math.ceil(data.total / Math.max(1, data.page_size))) : 1;

  return (
    <div className="panel-body">
      <h2>Timeline</h2>
      <form className="filters" aria-label="Timeline filters" onSubmit={apply}>
        {FIELDS.map((f) => (
          <label key={f.key}>
            {f.label}{" "}
            <input
              type="text"
              value={draft[f.key] ?? ""}
              placeholder={f.placeholder}
              onChange={(e) => setDraft((d) => ({ ...d, [f.key]: e.target.value }))}
            />
          </label>
        ))}
        <label>
          Page size{" "}
          <select
            value={pageSize}
            onChange={(e) => {
              setPageSize(Number(e.target.value));
              setPage(1);
            }}
          >
            {PAGE_SIZES.map((n) => (
              <option key={n} value={n}>
                {n}
              </option>
            ))}
          </select>
        </label>
        <button type="submit">Apply filters</button>
        <button type="button" onClick={clear}>
          Clear
        </button>
      </form>
      <Section
        what="the timeline"
        res={res}
        isEmpty={(d) => d.rows.length === 0}
        empty="No events match these filters."
      >
        {(d) => (
          <>
            <Pager
              status={`${d.total} events · page ${d.page} of ${pages}`}
              hasPrev={settled && page > 1}
              hasNext={settled && page < pages}
              onPrev={() => setPage((p) => Math.max(1, p - 1))}
              onNext={() => setPage((p) => p + 1)}
            />
            <table aria-label="Timeline">
              <thead>
                <tr>
                  <th>Time (UTC)</th>
                  <th>Host</th>
                  <th>User</th>
                  <th>Artifact</th>
                  <th>Event</th>
                  <th>Findings</th>
                </tr>
              </thead>
              <tbody>
                {d.rows.slice(0, MAX_ROWS).map((r) => (
                  <tr
                    key={r.event_id}
                    className="click"
                    onClick={() => openDrawer({ kind: "Event", title: `Event ${r.event_id}`, body: <TimelineRowBody row={r} /> })}
                  >
                    <td className="mono">{r.ts_utc}</td>
                    <td>{r.host ?? "–"}</td>
                    <td>{r.user ?? "–"}</td>
                    <td>{r.artifact}</td>
                    <td className="wrap">
                      {r.event_type && <span className="hint">{r.event_type} </span>}
                      {r.message}
                    </td>
                    <td>
                      {r.cited_by.map((f) => (
                        <span key={f} className="chip" title={`Cited by finding ${f}`}>
                          {f}
                        </span>
                      ))}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </Section>
      {data !== null && data.rows.length === 0 && page > 1 && (
        <Empty>
          <button type="button" className="linklike" onClick={() => setPage(1)}>
            Back to the first page
          </button>
        </Empty>
      )}
    </div>
  );
}
