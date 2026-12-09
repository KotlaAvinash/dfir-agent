import { useCallback, useEffect, useState } from "react";
import { listCases } from "./api/client";
import type { CaseSummary } from "./api/types";
import { CaseProvider } from "./shell/CaseContext";
import { Shell } from "./shell/Shell";
import { NewCase } from "./views/NewCase";

const CASE_KEY = "dfir.case";

function rememberedCase(): string | null {
  try {
    return localStorage.getItem(CASE_KEY);
  } catch {
    return null;
  }
}

export function App() {
  const [cases, setCases] = useState<CaseSummary[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [caseId, setCaseId] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let cancelled = false;
    setError(null);
    listCases().then(
      (list) => {
        if (cancelled) return;
        setCases(list);
        setCaseId((cur) => {
          if (cur && list.some((c) => c.id === cur)) return cur;
          const saved = rememberedCase();
          return list.find((c) => c.id === saved)?.id ?? list[0]?.id ?? null;
        });
      },
      (e: unknown) => {
        if (!cancelled) setError(e instanceof Error ? e.message : "could not load the case list");
      },
    );
    return () => {
      cancelled = true;
    };
  }, [attempt]);

  const switchCase = useCallback((id: string) => {
    setCaseId(id);
    try {
      localStorage.setItem(CASE_KEY, id);
    } catch {
      // not remembered
    }
  }, []);

  // a new case (or a resumed one): reload the list and open it
  const caseCreated = useCallback(
    (id: string) => {
      switchCase(id);
      setAttempt((a) => a + 1);
    },
    [switchCase],
  );

  if (error) {
    return (
      <main className="pad">
        <div className="banner bad" role="alert">
          Could not load the case list: {error}{" "}
          <button type="button" onClick={() => setAttempt((a) => a + 1)}>
            Retry
          </button>
        </div>
      </main>
    );
  }
  if (!cases) return <p className="sub pad">Loading cases…</p>;
  if (!caseId) {
    return (
      <main className="pad">
        <h2>DFIR console</h2>
        <p className="sub">No cases yet. Create one to start an investigation.</p>
        <NewCase onCreated={caseCreated} />
      </main>
    );
  }
  return (
    <CaseProvider key={caseId} caseId={caseId}>
      <Shell cases={cases} onSwitchCase={switchCase} onCaseCreated={caseCreated} />
    </CaseProvider>
  );
}
