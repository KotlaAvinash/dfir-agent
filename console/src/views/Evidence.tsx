import { getEvidence } from "../api/client";
import { useCase } from "../shell/CaseContext";
import { EvidenceTable } from "./phases/Identification";
import { Section, useResource } from "./phases/common";

/** Every evidence item of the case: the same table as the Identification phase. */
export function Evidence() {
  const { caseId, view } = useCase();
  const res = useResource(() => getEvidence(caseId), caseId, `${view?.phases.length ?? 0}|${view?.phases[0]?.status ?? ""}`);
  return (
    <div className="panel-body">
      <h2>Evidence</h2>
      <Section
        what="the evidence"
        res={res}
        isEmpty={(d) => d.length === 0}
        empty="No evidence has been registered for this case yet."
      >
        {(items) => <EvidenceTable items={items} />}
      </Section>
    </div>
  );
}
