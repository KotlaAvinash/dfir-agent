import { getCustody, getEvidence } from "../../api/client";
import type { CustodyRecord, EvidenceItem } from "../../api/types";
import { useCase } from "../../shell/CaseContext";
import { baseName, PhaseHeader, Section, useResource } from "./common";
import { PhaseLog } from "./PhaseLog";

export type AcquisitionState = { label: string; cls: "ok" | "bad" | "q"; detail: string | null };

/** Reads the manifest's acquisition_match (a string or a small object, or nothing when no log was found). */
export function acquisitionState(m: EvidenceItem["acquisition_match"]): AcquisitionState {
  if (m === null || m === undefined || m === "") return { label: "no acquisition log", cls: "q", detail: null };
  if (typeof m === "object") {
    if (m.verified === true) return { label: "match", cls: "ok", detail: m.detail ?? m.log ?? null };
    if (m.verified === false) return { label: "mismatch", cls: "bad", detail: m.detail ?? m.log ?? null };
    return { label: "no acquisition log", cls: "q", detail: m.detail ?? m.log ?? null };
  }
  const t = m.trim().toLowerCase();
  if (/mismatch|differ|fail/.test(t)) return { label: "mismatch", cls: "bad", detail: m };
  if (/^(match|matched|verified|ok|true|yes)$/.test(t)) return { label: "match", cls: "ok", detail: null };
  if (/^(none|no|missing|no.?log|n\/a)$/.test(t)) return { label: "no acquisition log", cls: "q", detail: null };
  return { label: m, cls: "q", detail: null };
}

function stateOf(e: EvidenceItem, custody: readonly CustodyRecord[]): { text: string; cls: "ok" | "warn" | "q" } {
  if (custody.some((c) => c.event === "evidence_changed" && c.evidence_id === e.evidence_id)) {
    return { text: "changed since the last run", cls: "warn" };
  }
  // "pending" is only the manifest's intake default: not a state worth repeating here (A3)
  if (!e.sha256) return { text: e.status === "pending" ? "not hashed" : `not hashed (${e.status})`, cls: "q" };
  return { text: "hashed · no change recorded", cls: "ok" };
}

export function Preservation() {
  const { caseId, view } = useCase();
  // Reload when preservation records arrive (hashes land, custody grows); old rows stay mounted.
  const status = view?.phases.find((p) => p.phase === "preservation");
  const key = `${status?.status ?? ""}|${status?.progress ?? 0}|${status?.info ?? ""}|${view?.events ?? 0}`;
  const evidence = useResource(() => getEvidence(caseId), caseId, key);
  const custody = useResource(() => getCustody(caseId), caseId, key);
  const records = custody.data ?? [];

  return (
    <div className="panel-body">
      <PhaseHeader phase="preservation" />
      <Section
        what="the evidence hashes"
        res={evidence}
        isEmpty={(d) => d.length === 0}
        empty="Nothing has been preserved yet: no evidence is registered."
      >
        {(items) => (
          <table aria-label="Preserved evidence">
            <thead>
              <tr>
                <th>ID</th>
                <th>File</th>
                <th>SHA-256</th>
                <th>MD5</th>
                <th>Acquisition hash</th>
                <th>State</th>
              </tr>
            </thead>
            <tbody>
              {items.map((e) => {
                const acq = acquisitionState(e.acquisition_match);
                const st = stateOf(e, records);
                return (
                  <tr key={e.evidence_id}>
                    <td className="mono">{e.evidence_id}</td>
                    <td>{e.label ?? baseName(e.path)}</td>
                    <td className="mono wrap">{e.sha256 ?? "–"}</td>
                    <td className="mono wrap">{e.md5 ?? "–"}</td>
                    <td>
                      <span className={`pill ${acq.cls}`}>{acq.label}</span>
                      {acq.detail && <div className="hint">{acq.detail}</div>}
                    </td>
                    <td>
                      <span className={`pill ${st.cls}`}>{st.text}</span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </Section>

      <div className="card" style={{ marginTop: 12 }}>
        <h3>Custody feed</h3>
        <Section
          what="the custody log"
          res={custody}
          isEmpty={(d) => d.length === 0}
          empty="No custody records yet."
        >
          {(rows) => (
            <ul className="feed" aria-label="Custody feed">
              {rows.map((c, i) => (
                <li key={`${c.ts}|${c.event}|${c.evidence_id ?? ""}|${i}`}>
                  <span className="ts">{c.ts.slice(11, 19) || c.ts}</span>
                  <span className="who">{c.event}</span>
                  {c.evidence_id && <span className="pill q">{c.evidence_id}</span>} {c.detail}
                </li>
              ))}
            </ul>
          )}
        </Section>
      </div>
      <PhaseLog phase="preservation" />
    </div>
  );
}
