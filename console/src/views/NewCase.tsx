import { useState, type FormEvent } from "react";
import { ApiError, createCase } from "../api/client";
import type { CreateCaseRequest } from "../api/types";
import { KeysPanel } from "./KeysPanel";

/** Evidence paths, one per line; blank lines dropped. */
export const splitPaths = (text: string): string[] =>
  text
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);

/**
 * New case form: POST /api/cases. When the case already exists (409) it offers Resume, which posts
 * the same body with `resume: true` (another run in that case).
 */
export function NewCase({ onCreated }: { onCreated: (id: string) => void }) {
  const [caseId, setCaseId] = useState("");
  const [paths, setPaths] = useState("");
  const [brief, setBrief] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  /** The body that got 409: Resume posts exactly it again. */
  const [conflict, setConflict] = useState<CreateCaseRequest | null>(null);
  const [showKeys, setShowKeys] = useState(false);

  const send = async (body: CreateCaseRequest, resume: boolean) => {
    setBusy(true);
    setError(null);
    try {
      const res = resume ? await createCase(body, { resume: true }) : await createCase(body);
      setConflict(null);
      onCreated(res.id || body.case);
    } catch (e) {
      setError(e instanceof Error ? e.message : "request failed");
      setConflict(!resume && e instanceof ApiError && e.status === 409 ? body : null);
    } finally {
      setBusy(false);
    }
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void send({ case: caseId.trim(), evidence_paths: splitPaths(paths), brief }, false);
  };

  return (
    <>
    <form aria-label="New case" className="newcase" onSubmit={submit}>
      <label>
        <span>Case id</span>
        <input type="text" value={caseId} required autoComplete="off" onChange={(e) => setCaseId(e.target.value)} />
      </label>
      <label>
        <span>Evidence paths (one per line)</span>
        <textarea rows={3} value={paths} required spellCheck={false} onChange={(e) => setPaths(e.target.value)} />
      </label>
      <label>
        <span>Brief</span>
        <textarea rows={4} value={brief} onChange={(e) => setBrief(e.target.value)} />
      </label>
      <div>
        <button type="submit" disabled={busy}>
          Start case
        </button>{" "}
        <button type="button" className="linklike" aria-expanded={showKeys} onClick={() => setShowKeys((s) => !s)}>
          Model API key
        </button>
      </div>
      <p className="hint">The AI analysis needs a model API key; without one the run skips it.</p>
      {error && (
        <div className="hint err" role="alert">
          {error}
          {conflict && (
            <>
              {" "}
              <button type="button" disabled={busy} onClick={() => void send(conflict, true)}>
                Resume {conflict.case}
              </button>
            </>
          )}
        </div>
      )}
    </form>
    {showKeys && <KeysPanel />}
    </>
  );
}
