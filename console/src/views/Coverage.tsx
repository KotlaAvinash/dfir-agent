import { getCoverage } from "../api/client";
import type { CoverageItem, CoverageState } from "../api/types";
import { useCase } from "../shell/CaseContext";
import { Section, useResource } from "./phases/common";

const STATE: Record<CoverageState, { text: string; cls: string }> = {
  parsed: { text: "parsed", cls: "ok" },
  no_records: { text: "no records", cls: "q" },
  not_parsed: { text: "not parsed", cls: "warn" },
  missing: { text: "missing", cls: "warn" },
  failed: { text: "failed", cls: "bad" },
  engine_dissect: { text: "parsed by Dissect", cls: "q" },
};

/** States the analyst has to look at: the artifact was not in the extraction, or its tool failed. */
const HIGHLIGHT = new Set<string>(["missing", "failed"]);

export function CoverageTable({ item }: { item: CoverageItem }) {
  const name = `Coverage ${item.evidence_id}${item.label && item.label !== item.evidence_id ? ` (${item.label})` : ""}`;
  return (
    <table aria-label={name}>
      <caption className="hint">{name}</caption>
      <thead>
        <tr>
          <th>Artifact</th>
          <th>Family</th>
          <th>Tool</th>
          <th>Engine</th>
          <th>Found</th>
          <th>Parsed rows</th>
          <th>State</th>
        </tr>
      </thead>
      <tbody>
        {item.artifacts.map((a) => {
          const st = STATE[a.state] ?? { text: String(a.state), cls: "q" };
          const hl = HIGHLIGHT.has(a.state);
          return (
            <tr key={a.key} className={hl ? "hl" : undefined} data-state={a.state}>
              <td className="mono">{a.key}</td>
              <td>{a.family}</td>
              <td>{a.tool}</td>
              <td>{a.engine}</td>
              <td>{a.found.toLocaleString()}</td>
              <td>{a.parsed_rows.toLocaleString()}</td>
              <td>
                <span className={`pill ${st.cls}`}>{st.text}</span>
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

/** Artifact coverage per evidence item: what the extraction found and what its step made of it. */
export function Coverage({ refreshKey }: { refreshKey: string | number }) {
  const { caseId } = useCase();
  const res = useResource(() => getCoverage(caseId), caseId, refreshKey);
  return (
    <div className="card" style={{ marginTop: 12 }}>
      <h3>Artifact coverage</h3>
      <Section
        what="the coverage"
        res={res}
        isEmpty={(d) => !d.items || d.items.length === 0}
        empty="No coverage yet: no evidence item has an extraction index or a tool step."
      >
        {(d) =>
          d.items.map((it) => <CoverageTable key={it.evidence_id} item={it} />)
        }
      </Section>
    </div>
  );
}
