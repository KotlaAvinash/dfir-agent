import { useCallback, useState } from "react";
import { getQuestions } from "../api/client";
import { useCase } from "../shell/CaseContext";
import { QuestionsPanel } from "./phases/Identification";
import { Section, useResource } from "./phases/common";

/** All analyst questions of the case, each open one with an answer box and its dfir answer command. */
export function Questions() {
  const { caseId, detail, reload } = useCase();
  const [answered, setAnswered] = useState(0);
  const res = useResource(() => getQuestions(caseId), caseId, `${detail?.open_questions ?? 0}|${answered}`);
  const onAnswered = useCallback(() => {
    setAnswered((n) => n + 1);
    reload();
  }, [reload]);
  return (
    <div className="panel-body">
      <h2>Questions</h2>
      <Section what="the questions" res={res} isEmpty={(d) => d.length === 0} empty="No questions have been asked for this case.">
        {(qs) => <QuestionsPanel questions={qs} onAnswered={onAnswered} />}
      </Section>
    </div>
  );
}
