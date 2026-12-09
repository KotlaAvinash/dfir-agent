import { useCallback, useEffect, useState, type FormEvent } from "react";
import { deleteKey, getKeyStatus, saveKey } from "../api/client";
import type { KeyProviderStatus } from "../api/types";

const errText = (e: unknown) => (e instanceof Error ? e.message : "request failed");

/**
 * One provider: its status (present / absent and the source only) and a password box to save a
 * new key. The typed value lives only in this input's state; it is cleared after a save and never
 * rendered anywhere else (the server never echoes it).
 */
function ProviderRow({ p, onChanged }: { p: KeyProviderStatus; onChanged: () => void }) {
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (!value) return;
    setBusy(true);
    setError(null);
    setNote(null);
    try {
      await saveKey(p.name, value);
      setValue("");
      setNote("saved");
      onChanged();
    } catch (err) {
      setError(errText(err));
    } finally {
      setBusy(false);
    }
  };
  const remove = async () => {
    setBusy(true);
    setError(null);
    setNote(null);
    try {
      await deleteKey(p.name);
      setNote("removed");
      onChanged();
    } catch (err) {
      setError(errText(err));
    } finally {
      setBusy(false);
    }
  };

  const id = `key-${p.name}`;
  return (
    <tr aria-label={`${p.name} key`}>
      <th scope="row" className="mono">
        {p.name}
      </th>
      <td>
        <span className={`pill ${p.present ? "ok" : "warn"}`}>{p.present ? "present" : "absent"}</span>
        {p.present && p.source && <span className="hint"> ({p.source})</span>}
      </td>
      <td>
        <form autoComplete="off" onSubmit={(e) => void save(e)} className="keyform">
          <label htmlFor={id} className="hint">
            API key for {p.name}
          </label>{" "}
          <input
            id={id}
            type="password"
            autoComplete="new-password"
            spellCheck={false}
            data-lpignore="true"
            data-1p-ignore="true"
            value={value}
            onChange={(e) => setValue(e.target.value)}
          />{" "}
          <button type="submit" disabled={busy || !value} aria-label={`Save ${p.name} key`}>
            Save
          </button>{" "}
          <button type="button" disabled={busy || !p.present} aria-label={`Remove ${p.name} key`} onClick={() => void remove()}>
            Remove
          </button>
          {note && <span className="hint"> {note}</span>}
          {error && (
            <p className="hint err" role="alert">
              {error}
            </p>
          )}
        </form>
      </td>
    </tr>
  );
}

/** "Model API key" settings (A8): GET /api/keys/status, POST / DELETE /api/keys/{provider}. */
export function KeysPanel() {
  const [providers, setProviders] = useState<KeyProviderStatus[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [gen, setGen] = useState(0);
  const refresh = useCallback(() => setGen((g) => g + 1), []);

  useEffect(() => {
    let cancelled = false;
    getKeyStatus().then(
      (s) => {
        if (!cancelled) {
          setProviders(Array.isArray(s.providers) ? s.providers : []);
          setError(null);
        }
      },
      (e: unknown) => {
        if (!cancelled) setError(errText(e));
      },
    );
    return () => {
      cancelled = true;
    };
  }, [gen]);

  return (
    <section aria-label="Model API key" className="card">
      <h3>Model API key</h3>
      <p className="hint">
        Keys are saved to the operating system&apos;s credential store. The console shows only whether a key is present and
        where it comes from, never the key itself. The analysis also reads ANTHROPIC_API_KEY from the environment.
      </p>
      {error && (
        <p className="hint err" role="alert">
          Could not load the key status: {error}
        </p>
      )}
      {providers === null ? (
        !error && <p className="sub">Loading…</p>
      ) : providers.length === 0 ? (
        <p className="hint">No model providers are configured in models.yaml.</p>
      ) : (
        <table aria-label="Model providers">
          <tbody>
            {providers.map((p) => (
              <ProviderRow key={p.name} p={p} onChanged={refresh} />
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
