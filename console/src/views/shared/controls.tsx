import type { ReactNode } from "react";

/** Previous / next buttons with a status line; the caller says what page it is on. */
export function Pager({
  status,
  hasPrev,
  hasNext,
  onPrev,
  onNext,
}: {
  status: ReactNode;
  hasPrev: boolean;
  hasNext: boolean;
  onPrev: () => void;
  onNext: () => void;
}) {
  return (
    <div className="pager">
      <button type="button" disabled={!hasPrev} onClick={onPrev}>
        Previous page
      </button>
      <button type="button" disabled={!hasNext} onClick={onNext}>
        Next page
      </button>
      <span className="hint">{status}</span>
    </div>
  );
}

/** Run filter shared by Activity log, Agents and Custody. "" means every run. */
export function RunSelect({
  id,
  value,
  runs,
  onChange,
}: {
  id: string;
  value: string;
  runs: readonly string[];
  onChange: (v: string) => void;
}) {
  const all = value && !runs.includes(value) ? [...runs, value] : runs;
  return (
    <label htmlFor={id}>
      Run{" "}
      <select id={id} value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="">All runs</option>
        {all.map((r) => (
          <option key={r} value={r}>
            {r}
          </option>
        ))}
      </select>
    </label>
  );
}

/** Run ids in first-seen order, without blanks or repeats. */
export function distinctRuns(ids: readonly (string | null | undefined)[]): string[] {
  return [...new Set(ids.filter((x): x is string => !!x))];
}
