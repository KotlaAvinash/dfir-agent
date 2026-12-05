import type { Finding } from "../../api/types";

export function FindingBody({ finding }: { finding: Finding }) {
  return (
    <>
      <p>
        <span className={`sev ${finding.severity}`}>{finding.severity}</span> <span className="pill q">{finding.status}</span>
      </p>
      <p>{finding.summary}</p>
      {finding.reason && <p className="hint">Verifier: {finding.reason}</p>}
      <table>
        <tbody>
          <tr>
            <th scope="row">Agent</th>
            <td className="mono">{finding.agent}</td>
          </tr>
          <tr>
            <th scope="row">MITRE</th>
            <td className="mono">{finding.mitre.join(", ") || "none"}</td>
          </tr>
          <tr>
            <th scope="row">Cited events</th>
            <td className="mono">{finding.event_ids.join(", ") || "none"}</td>
          </tr>
        </tbody>
      </table>
    </>
  );
}
