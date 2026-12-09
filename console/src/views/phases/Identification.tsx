import { useState, type FormEvent } from "react";
import { answerQuestion, getEvidence, getQuestions } from "../../api/client";
import type { CaseDetail, EvidenceItem, ProcessingStatus, Question } from "../../api/types";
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
    ["Processing", item.processing ? item.processing.replace(/_/g, " ") : null],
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

const PROCESSING: Record<ProcessingStatus, { text: string; cls: string }> = {
  parsed: { text: "parsed", cls: "ok" },
  parsed_with_limitations: { text: "parsed with limitations", cls: "warn" },
  failed: { text: "failed", cls: "bad" },
  not_started: { text: "not started", cls: "q" },
};

/**
 * A3: the derived processing status, plus the manifest status where it says something (encrypted,
 * attached, missing ...). The manifest's "pending" is only its intake default, so it is not shown
 * once the server derives a processing status.
 */
export function ItemStatus({ e }: { e: EvidenceItem }) {
  const p = e.processing ? PROCESSING[e.processing] : undefined;
  if (!p) return <StatusPill status={e.status} />;
  return (
    <>
      <span className={`pill ${p.cls}`}>{p.text}</span>
      {e.status !== "pending" && (
        <>
          {" "}
          <StatusPill status={e.status} />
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
                <ItemStatus e={e} />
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

/**
 * The answer control a question kind needs (A1): a select of yes and the guessed profiles for a log
 * type confirmation, a number for a year, a password box for an archive password (never echoed back),
 * text otherwise. Posts to the answer endpoint and shows the server's error detail.
 */
export function AnswerBox({ q, onAnswered }: { q: Question; onAnswered?: () => void }) {
  const { caseId } = useCase();
  const confirmOptions = q.kind === "confirm_log_type" ? ["yes", ...q.guesses.map((g) => g.profile).filter((p) => p !== "yes")] : null;
  const [value, setValue] = useState(confirmOptions ? confirmOptions[0] : "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const id = `answer-${q.id}`;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!value.trim()) return;
    setBusy(true);
    setError(null);
    setDone(null);
    try {
      const res = await answerQuestion(caseId, q.id, value);
      if (q.kind === "archive") setValue("");
      setDone(`recorded${res.answer ? `: ${res.answer}` : ""}`);
      onAnswered?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : "the answer could not be recorded");
    } finally {
      setBusy(false);
    }
  };

  let control;
  if (confirmOptions) {
    control = (
      <select id={id} value={value} onChange={(e) => setValue(e.target.value)}>
        {confirmOptions.map((o) => (
          <option key={o} value={o}>
            {o}
          </option>
        ))}
      </select>
    );
  } else if (q.kind === "archive") {
    control = <input id={id} type="password" autoComplete="new-password" value={value} onChange={(e) => setValue(e.target.value)} />;
  } else if (q.kind === "year") {
    control = <input id={id} type="number" min={1990} max={2100} value={value} onChange={(e) => setValue(e.target.value)} />;
  } else {
    const placeholder =
      q.kind === "timezone" ? "UTC, +HH:MM or Europe/Berlin" : q.kind === "log_type" ? "profile name or a short description" : undefined;
    control = (
      <input id={id} type="text" autoComplete="off" value={value} placeholder={placeholder} list={q.guesses.length ? `${id}-g` : undefined} onChange={(e) => setValue(e.target.value)} />
    );
  }

  return (
    <form className="answer" autoComplete="off" onSubmit={(e) => void submit(e)}>
      <label htmlFor={id}>Answer {q.id}</label> {control}
      {q.kind === "log_type" && q.guesses.length > 0 && (
        <datalist id={`${id}-g`}>
          {q.guesses.map((g) => (
            <option key={g.profile} value={g.profile} />
          ))}
        </datalist>
      )}{" "}
      <button type="submit" disabled={busy || !value.trim()} aria-label={`Submit answer to ${q.id}`}>
        Submit
      </button>
      {done && <span className="hint"> {done}</span>}
      {error && (
        <p className="hint err" role="alert">
          {error}
        </p>
      )}
    </form>
  );
}

export function QuestionsPanel({ questions, onAnswered }: { questions: readonly Question[]; onAnswered?: () => void }) {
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
            Answer a question here, or by running its command in a terminal. Replace {"<value>"} with your answer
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
                  <AnswerBox q={q} onAnswered={onAnswered} />
                  <div className="hint">Or in a terminal:</div>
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
  const { caseId, detail, view, reload } = useCase();
  const [answered, setAnswered] = useState(0);
  const idStatus = view?.phases.find((p) => p.phase === "identification")?.status ?? "";
  const evidence = useResource(() => getEvidence(caseId), caseId, `${idStatus}|${view?.phases.length ?? 0}`);
  const questions = useResource(() => getQuestions(caseId), caseId, `${detail?.open_questions ?? 0}|${answered}`);
  const onAnswered = () => {
    setAnswered((n) => n + 1);
    reload();
  };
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
        {(qs) => <QuestionsPanel questions={qs} onAnswered={onAnswered} />}
      </Section>
      <PhaseLog phase="identification" />
    </div>
  );
}
