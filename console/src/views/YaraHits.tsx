import { getDetections } from "../api/client";
import { useCase } from "../shell/CaseContext";
import { Section, useResource } from "./phases/common";

const PAGE_SIZE = 200;

/** yara_scan detections: severity, rule, matched file path and the file's sha256 (text only). */
export function YaraHits({ refreshKey }: { refreshKey: string | number }) {
  const { caseId } = useCase();
  const res = useResource(() => getDetections(caseId, { parser: "yara_scan", page_size: PAGE_SIZE }), caseId, refreshKey);
  return (
    <div className="card" style={{ marginTop: 12 }}>
      <h3>YARA hits</h3>
      <Section what="the YARA hits" res={res} isEmpty={(d) => d.rows.length === 0} empty="No YARA hits.">
        {(d) => (
          <>
            {d.total > d.rows.length && (
              <p className="hint">
                Showing {d.rows.length} of {d.total} hits.
              </p>
            )}
            <table aria-label="YARA hits">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Rule</th>
                  <th>Evidence</th>
                  <th>Path</th>
                  <th>File SHA-256</th>
                </tr>
              </thead>
              <tbody>
                {d.rows.map((h) => (
                  <tr key={h.id}>
                    <td>
                      <span className={`sev ${h.severity ?? "info"}`}>{h.severity ?? "info"}</span>
                    </td>
                    <td className="mono wrap">{h.rule_name ?? h.rule_id ?? "–"}</td>
                    <td className="mono">{h.evidence_id ?? "–"}</td>
                    <td className="mono wrap">{h.object_path ?? "–"}</td>
                    <td className="mono wrap">{h.file_sha256 ?? "not hashed"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </Section>
    </div>
  );
}
