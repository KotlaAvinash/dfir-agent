import { useMemo, useState } from "react";
import { getFinding, getFindings } from "../api/client";
import type { Finding, Severity } from "../api/types";
import { useCase } from "../shell/CaseContext";
import { Section, StatusPill, useResource } from "./phases/common";
import { FindingBody } from "./shared/FindingBody";

const SEVERITY_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const CONFIDENCE_RANK: Record<string, number> = { high: 3, medium: 2, low: 1 };

type SortKey = "id" | "severity" | "title" | "mitre" | "status" | "confidence";
type Sort = { key: SortKey; dir: 1 | -1 } | null;

const COLUMNS: { key: SortKey; label: string }[] = [
  { key: "id", label: "ID" },
  { key: "severity", label: "Severity" },
  { key: "title", label: "Title" },
  { key: "mitre", label: "MITRE" },
  { key: "status", label: "Status" },
  { key: "confidence", label: "Confidence" },
];

const text = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

function compare(key: SortKey, a: Finding, b: Finding): number {
  switch (key) {
    case "severity":
      return (SEVERITY_RANK[a.severity] ?? -1) - (SEVERITY_RANK[b.severity] ?? -1);
    case "confidence": {
      const rank = (f: Finding) => CONFIDENCE_RANK[(f.confidence ?? "").toLowerCase()] ?? 0;
      return rank(a) - rank(b) || text(a.confidence ?? "", b.confidence ?? "");
    }
    case "mitre":
      // findings without a technique sort after those with one when ascending
      return text(a.mitre[0] ?? "￿", b.mitre[0] ?? "￿");
    case "status":
      return text(a.status, b.status);
    case "title":
      return text(a.title.toLowerCase(), b.title.toLowerCase());
    case "id":
      return a.id.localeCompare(b.id, undefined, { numeric: true });
  }
}

/** The finding with its narrative (summary) and the event rows it cites, read from the case database. */
function FindingDrawerBody({ caseId, finding }: { caseId: string; finding: Finding }) {
  const detail = useResource(() => getFinding(caseId, finding.id), caseId);
  return (
    <>
      <FindingBody finding={finding} />
      <h3 className="hint">Cited event rows</h3>
      <Section
        what="the cited events"
        res={detail}
        isEmpty={(d) => d.cited_events.length === 0}
        empty="This finding cites no events."
      >
        {(d) => (
          <table aria-label="Cited events">
            <thead>
              <tr>
                <th>ID</th>
                <th>Time (UTC)</th>
                <th>Host</th>
                <th>Event</th>
                <th>raw_ref</th>
              </tr>
            </thead>
            <tbody>
              {d.cited_events.map((e) => (
                <tr key={e.event_id}>
                  <td className="mono">{e.event_id}</td>
                  {e.exists ? (
                    <>
                      <td className="mono">{e.ts_utc}</td>
                      <td>{e.host ?? "–"}</td>
                      <td className="wrap">
                        {e.artifact} {e.message}
                      </td>
                      <td className="mono wrap">
                        {e.raw_ref}
                        {e.source_file && <div className="hint">{e.source_file}</div>}
                      </td>
                    </>
                  ) : (
                    <td colSpan={4} className="hint err">
                      Event {e.event_id} does not exist in the case database.
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>
    </>
  );
}

export function Findings() {
  const { caseId, detail, openDrawer } = useCase();
  const res = useResource(() => getFindings(caseId), caseId, detail?.finding_count ?? 0);
  const [sort, setSort] = useState<Sort>(null);

  const rows = useMemo(() => {
    const list = res.data ?? [];
    if (!sort) return list;
    return [...list].sort((a, b) => sort.dir * compare(sort.key, a, b));
  }, [res.data, sort]);

  const toggle = (key: SortKey) =>
    setSort((s) => (s?.key === key ? { key, dir: s.dir === 1 ? -1 : 1 } : { key, dir: key === "severity" || key === "confidence" ? -1 : 1 }));

  return (
    <div className="panel-body">
      <h2>Findings</h2>
      <Section
        what="the findings"
        res={res}
        isEmpty={(d) => d.length === 0}
        empty="No findings have been recorded for this case yet."
      >
        {() => (
          <table aria-label="Findings">
            <thead>
              <tr>
                {COLUMNS.map((c) => (
                  <th key={c.key} aria-sort={sort?.key === c.key ? (sort.dir === 1 ? "ascending" : "descending") : "none"}>
                    <button type="button" className="linklike" aria-label={`Sort by ${c.label.toLowerCase()}`} onClick={() => toggle(c.key)}>
                      {c.label}
                      {sort?.key === c.key ? (sort.dir === 1 ? " ▲" : " ▼") : ""}
                    </button>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((f) => (
                <tr
                  key={f.id}
                  className="click"
                  onClick={() => openDrawer({ kind: "Finding", title: f.title, body: <FindingDrawerBody caseId={caseId} finding={f} /> })}
                >
                  <td className="mono">{f.id}</td>
                  <td>
                    <span className={`sev ${f.severity}`}>{f.severity}</span>
                  </td>
                  <td>{f.title}</td>
                  <td className="mono">{f.mitre.join(", ") || "–"}</td>
                  <td>
                    <StatusPill status={f.status} />
                    {f.contested && <span className="pill warn">contested</span>}
                  </td>
                  <td>{f.confidence ?? "–"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>
    </div>
  );
}
