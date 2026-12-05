import type { ReactNode } from "react";
import type { ActivityRecord } from "../api/types";
import { commandLine } from "../views/phases/common";

/** Field list used by the drawer for an activity record. All values render as text. */
export function RecordBody({ record }: { record: ActivityRecord }) {
  const rows: [string, ReactNode][] = [
    ["Seq", record.seq],
    ["Started", record.ts_start],
    ["Phase", record.phase],
    ["Kind", record.kind],
    ["Actor", record.actor],
    ["Action", record.action],
    ["Status", record.status],
    ["Tool", record.tool],
    ["Evidence", record.evidence_id],
    ["Message", record.message],
    ["Error", record.error],
  ];
  return (
    <>
      <table>
        <tbody>
          {rows
            .filter(([, v]) => v !== null && v !== undefined && v !== "")
            .map(([k, v]) => (
              <tr key={k}>
                <th scope="row">{k}</th>
                <td className="mono">{v}</td>
              </tr>
            ))}
        </tbody>
      </table>
      {record.command && record.command.length > 0 && (
        <>
          <h3 className="hint">Command line</h3>
          <pre>{commandLine(record.command)}</pre>
        </>
      )}
      {record.outputs.length > 0 && (
        <>
          <h3 className="hint">Output files</h3>
          <ul>
            {record.outputs.map((o) => (
              <li key={o.path} className="mono">
                {o.path} ({o.format})
              </li>
            ))}
          </ul>
        </>
      )}
    </>
  );
}
