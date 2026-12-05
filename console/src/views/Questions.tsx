import { getQuestions } from "../api/client";
import { useCase } from "../shell/CaseContext";
import { QuestionsPanel } from "./phases/Identification";
import { Section, useResource } from "./phases/common";

/** All analyst questions of the case, with the command that answers each open one. */
export function Questions() {
  const { caseId, detail } = useCase();
  const res = useResource(() => getQuestions(caseId), caseId, detail?.open_questions ?? 0);
  return (
    <div className="panel-body">
      <h2>Questions</h2>
      <Section what="the questions" res={res} isEmpty={(d) => d.length === 0} empty="No questions have been asked for this case.">
        {(qs) => <QuestionsPanel questions={qs} />}
      </Section>
    </div>
  );
}
