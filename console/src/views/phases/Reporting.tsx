import { useMemo } from "react";
import ReactMarkdown from "react-markdown";
import { getActivity, getFileText, getFindings } from "../../api/client";
import type { ActivityRecord, Finding, OutputFile } from "../../api/types";
import { highestSeq, mergeRecords, recordFindingKey, verdictOf } from "../../live/records";
import { useCase } from "../../shell/CaseContext";
import { FindingBody } from "../shared/FindingBody";
import { PhaseLog } from "./PhaseLog";
import { Empty, ErrorNote, Loading, OutputFilesTable, PhaseHeader, Section, StatusPill, toCaseRelative, useResource } from "./common";

const isReportMd = (o: OutputFile) => /(^|[\\/])report\.md$/i.test(o.path);

/** Report Markdown as inert text: raw HTML is dropped, links and images become plain text. */
export function ReportMarkdown({ source }: { source: string }) {
  return (
    <ReactMarkdown
      skipHtml
      components={{
        a: ({ children }) => <span>{children}</span>,
        img: ({ alt }) => <span>{alt ?? ""}</span>,
      }}
    >
      {source}
    </ReactMarkdown>
  );
}

/** Page cap: a safety stop, far above any real number of reporting-phase records. */
const MAX_PAGES = 200;

/** Every reporting-phase record, paged by `next_after_seq` until the last page. */
async function loadReportingRecords(caseId: string): Promise<ActivityRecord[]> {
  const out: ActivityRecord[] = [];
  let after: number | undefined;
  for (let i = 0; i < MAX_PAGES; i++) {
    const p = await getActivity(caseId, { phase: "reporting", limit: 500, after_seq: after });
    out.push(...p.records);
    if (p.next_after_seq === null || p.next_after_seq === undefined) break;
    after = p.next_after_seq;
  }
  return out;
}

function ReportPreview({ caseId, file }: { caseId: string; file: OutputFile | null }) {
  const { detail } = useCase();
  const rel = file ? toCaseRelative(file.path, detail?.case_dir) : null;
  const text = useResource(() => getFileText(caseId, rel!), caseId, rel ?? "", rel !== null);
  if (!file) return <Empty>The report has not been written yet.</Empty>;
  if (rel === null) return <Empty>The report is outside the case folder, so it cannot be previewed.</Empty>;
  if (text.error && text.data === null) return <ErrorNote what="the report" message={text.error} />;
  if (text.data === null) return <Loading />;
  return <ReportMarkdown source={text.data} />;
}

export function Reporting() {
  const { caseId, detail, view, liveRecords, openDrawer } = useCase();
  const hasLog = detail?.has_activity_log ?? false;

  const verdicts = useMemo(() => highestSeq(liveRecords, ["finding_verified"]), [liveRecords]);
  const findings = useResource(() => getFindings(caseId), caseId, `${view?.findings ?? 0}|${verdicts}`);
  const page = useResource(() => loadReportingRecords(caseId), caseId, 0, hasLog);

  // verifier records that arrived live override the status of a finding without a refetch
  const list = useMemo<Finding[]>(() => {
    const verdict = new Map<string, ReturnType<typeof verdictOf>>();
    for (const r of liveRecords) {
      if (r.kind !== "finding_verified") continue;
      const k = recordFindingKey(r);
      if (k !== null) verdict.set(k, verdictOf(r));
    }
    return (findings.data ?? []).map((f) => {
      const v = verdict.get(f.id.replace(/^F/i, ""));
      return v ? { ...f, ...v } : f;
    });
  }, [findings.data, liveRecords]);

  const files = useMemo(() => {
    const merged = mergeRecords(page.data ?? [], liveRecords.filter((r) => r.phase === "reporting"));
    const byPath = new Map<string, OutputFile>();
    for (const r of merged) for (const o of r.outputs) byPath.set(o.path, o);
    return [...byPath.values()];
  }, [page.data, liveRecords]);
  const report = files.find(isReportMd) ?? null;

  const count = (s: Finding["status"]) => list.filter((f) => f.status === s).length;
  const rejected = list.filter((f) => f.status === "rejected");
  const drafts = list.filter((f) => f.status === "draft");
  const coverage = useMemo(() => {
    const m = new Map<string, { total: number; verified: number }>();
    for (const f of list) {
      for (const t of f.mitre) {
        const c = m.get(t) ?? { total: 0, verified: 0 };
        c.total += 1;
        if (f.status === "verified") c.verified += 1;
        m.set(t, c);
      }
    }
    return [...m.entries()].sort(([a], [b]) => a.localeCompare(b));
  }, [list]);

  const open = (f: Finding) => openDrawer({ kind: "Finding", title: f.title, body: <FindingBody finding={f} /> });

  return (
    <div className="panel-body">
      <PhaseHeader phase="reporting" />
      <Section what="the findings" res={findings} isEmpty={(d) => d.length === 0} empty="No findings were recorded for this case.">
        {() => (
          <>
            <div className="grid g3" aria-label="Finding counts">
              <div className="card" aria-label="Verified findings">
                <h3>Verified</h3>
                <div className="big">{count("verified")}</div>
              </div>
              <div className="card" aria-label="Rejected findings">
                <h3>Rejected</h3>
                <div className="big">{count("rejected")}</div>
              </div>
              <div className="card" aria-label="Draft findings">
                <h3>Draft</h3>
                <div className="big">{count("draft")}</div>
              </div>
            </div>

            <div className="card" style={{ marginTop: 12 }}>
              <h3>Rejected findings and reasons</h3>
              {rejected.length === 0 ? (
                <p className="hint">No findings were rejected.</p>
              ) : (
                <ul aria-label="Rejected findings and reasons">
                  {rejected.map((f) => (
                    <li key={f.id}>
                      <button type="button" className="linklike" onClick={() => open(f)}>
                        {f.title}
                      </button>{" "}
                      <StatusPill status="rejected" />
                      <div className="hint">{f.reason ?? "no reason recorded"}</div>
                    </li>
                  ))}
                </ul>
              )}
              {drafts.length > 0 && (
                <p className="hint">
                  {drafts.length} draft {drafts.length === 1 ? "finding is" : "findings are"} not verified yet:{" "}
                  {drafts.map((f) => f.title).join("; ")}
                </p>
              )}
            </div>

            <div className="card" style={{ marginTop: 12 }} aria-label="MITRE coverage">
              <h3>MITRE ATT&amp;CK coverage</h3>
              {coverage.length === 0 ? (
                <p className="hint">No techniques are mapped yet.</p>
              ) : (
                <div>
                  {coverage.map(([t, c]) => (
                    <span key={t} className="chip" title={`${c.verified} verified of ${c.total}`}>
                      {t} ({c.verified}/{c.total})
                    </span>
                  ))}
                </div>
              )}
            </div>
          </>
        )}
      </Section>

      <div className="card" style={{ marginTop: 12 }} aria-label="Report files">
        <h3>Output files</h3>
        {!hasLog ? (
          <p className="hint">This case has no activity log, so its output files are not listed.</p>
        ) : page.error && page.data === null ? (
          <ErrorNote what="the output files" message={page.error} />
        ) : files.length === 0 ? (
          <p className="hint">No report files have been written yet.</p>
        ) : (
          <OutputFilesTable caseId={caseId} files={files} />
        )}
      </div>

      <div className="card" style={{ marginTop: 12 }} aria-label="Report preview">
        <h3>Report preview</h3>
        <ReportPreview caseId={caseId} file={report} />
      </div>
      <PhaseLog phase="reporting" />
    </div>
  );
}
