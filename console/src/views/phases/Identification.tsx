import { getEvidence, getQuestions } from "../../api/client";
import type { CaseDetail, EvidenceItem, Question } from "../../api/types";
import { useCase } from "../../shell/CaseContext";
import { PhaseLog } from "./PhaseLog";
import { baseName, CommandBox, formatBytes, PhaseHeader, Section, shellWord, StatusPill, useResource } from "./common";

function confidence(e: EvidenceItem): string | null {
  if (e.log_score === null || e.log_score === undefined) return null;
  return `${Math.round(e.log_score * 100)}%${e.log_status ? ` ${e.log_status}` : ""}`;
}

/** Why an item cannot be examined, or its notes; encrypted, unsupported and missing items always say why. */
function reasonOf(e: EvidenceItem): string[] {
  if (e.notes.length > 0) return e.notes;
  if (e.status === "encrypted" || e.status === "unsupported" || e.status === "missing") return ["no reason recorded"];
  return [];
}

export function EvidenceBody({ item }: { item: EvidenceItem }) {
  const rows: [string, string | null][] = [
    ["Evidence ID", item.evidence_id],
    ["Label", item.label],
    ["Path", item.path],
    ["Kind", item.kind],
    ["Log type", item.log_type ?? null],
    ["Host", item.host],
    ["OS", item.os],
    ["Filesystems", item.filesystems.join(", ") || null],
    ["Size", formatBytes(item.size)],
    ["Playbook", item.playbook],
    ["Status", item.status],
    ["SHA-256", item.sha256],
    ["MD5", item.md5],
  ];
  const extra = [...item.segments, ...(item.members ?? [])];
  return (
    <>
      <table>
        <tbody>
          {rows
            .filter(([, v]) => v)
            .map(([k, v]) => (
              <tr key={k}>
                <th scope="row">{k}</th>
                <td className="mono wrap">{v}</td>
              </tr>
            ))}
        </tbody>
      </table>
      {extra.length > 0 && (
        <>
          <h3 className="hint">Segments and member files</h3>
          <ul>
            {extra.map((p) => (
              <li key={p} className="mono wrap">
                {p}
              </li>
            ))}
          </ul>
        </>
      )}
      {item.notes.length > 0 && (
        <>
          <h3 className="hint">Notes</h3>
          <ul>
            {item.notes.map((n) => (
              <li key={n}>{n}</li>
            ))}
          </ul>
        </>
      )}
    </>
  );
}

/** The evidence table of the Identification phase (also used by the Evidence workspace view). */
export function EvidenceTable({ items }: { items: readonly EvidenceItem[] }) {
  const { openDrawer } = useCase();
  return (
    <table aria-label="Evidence">
      <thead>
        <tr>
          <th>ID</th>
          <th>File</th>
          <th>Type</th>
          <th>Host / OS</th>
          <th>Size</th>
          <th>Playbook</th>
          <th>Status</th>
          <th>Notes</th>
        </tr>
      </thead>
      <tbody>
        {items.map((e) => {
          const conf = confidence(e);
          const reasons = reasonOf(e);
          return (
            <tr
              key={e.evidence_id}
              className="click"
              onClick={() => openDrawer({ kind: "Evidence", title: e.label ?? baseName(e.path), body: <EvidenceBody item={e} /> })}
            >
              <td className="mono">
                <button type="button" className="linklike">
                  {e.evidence_id}
                </button>
              </td>
              <td>
                <div>{e.label ?? baseName(e.path)}</div>
                <div className="hint mono wrap">{baseName(e.path)}</div>
              </td>
              <td>
                <div>{e.log_type ?? e.kind}</div>
                {conf && <div className="hint">{conf}</div>}
              </td>
              <td>{[e.host, e.os].filter(Boolean).join(" / ") || "–"}</td>
              <td>{formatBytes(e.size)}</td>
              <td className="mono">{e.playbook ?? "–"}</td>
              <td>
                <StatusPill status={e.status} />
              </td>
              <td>
                {reasons.length === 0 ? "–" : reasons.map((n) => <div key={n}>{n}</div>)}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

const CASE_FOLDER_PLACEHOLDER = "<case folder>";

/** The exact command that answers a question; the case folder is a marked placeholder when unknown. */
export function answerCommand(q: Question, detail: CaseDetail | null): { command: string; placeholder: boolean } {
  const dir = detail?.case_dir;
  return {
    command: `dfir answer --case-dir ${dir ? shellWord(dir) : CASE_FOLDER_PLACEHOLDER} ${shellWord(q.id)} <value>`,
    placeholder: !dir,
  };
}

export function QuestionsPanel({ questions }: { questions: readonly Question[] }) {
  const { detail } = useCase();
  const open = questions.filter((q) => q.status === "open");
  const answered = questions.filter((q) => q.status === "answered");
  const needsFolder = open.some((q) => answerCommand(q, detail).placeholder);
  return (
    <div className="card" style={{ marginTop: 12 }}>
      <h3>Open analyst questions</h3>
      {open.length === 0 ? (
        <p className="hint">No open questions.</p>
      ) : (
        <>
          <p className="hint">
            Answer a question by running its command in a terminal. Replace {"<value>"} with your answer
            {needsFolder ? (
              <>
                {" "}
                and replace <span className="placeholder">{CASE_FOLDER_PLACEHOLDER}</span> with the path of this case&apos;s folder
                (the server did not report it)
              </>
            ) : null}
            .
          </p>
          <ul className="questions" aria-label="Open questions">
            {open.map((q) => {
              const { command } = answerCommand(q, detail);
              return (
                <li key={q.id}>
                  <div>
                    <span className="mono">{q.id}</span> {q.evidence_id && <span className="pill q">{q.evidence_id}</span>} {q.text}
                  </div>
                  {q.guesses.length > 0 && (
                    <div className="hint">
                      Guesses: {q.guesses.map((g) => `${g.profile} (${Math.round(g.score * 100)}%)`).join(", ")}
                    </div>
                  )}
                  {q.samples.length > 0 && <pre>{q.samples.join("\n")}</pre>}
                  <CommandBox command={command} label={`command for ${q.id}`} />
                </li>
              );
            })}
          </ul>
        </>
      )}
      {answered.length > 0 && (
        <p className="hint">
          Answered: {answered.map((q) => `${q.id} = ${q.answer ?? ""}${q.applied ? "" : " (not applied yet)"}`).join("; ")}
        </p>
      )}
    </div>
  );
}

export function Identification() {
  const { caseId, detail, view } = useCase();
  const idStatus = view?.phases.find((p) => p.phase === "identification")?.status ?? "";
  const evidence = useResource(() => getEvidence(caseId), caseId, `${idStatus}|${view?.phases.length ?? 0}`);
  const questions = useResource(() => getQuestions(caseId), caseId, detail?.open_questions ?? 0);
  return (
    <div className="panel-body">
      <PhaseHeader phase="identification" />
      <Section
        what="the evidence"
        res={evidence}
        isEmpty={(d) => d.length === 0}
        empty="No evidence has been registered for this case yet."
      >
        {(items) => <EvidenceTable items={items} />}
      </Section>
      <Section
        what="the questions"
        res={questions}
        isEmpty={() => false}
        empty=""
      >
        {(qs) => <QuestionsPanel questions={qs} />}
      </Section>
      <PhaseLog phase="identification" />
    </div>
  );
}
