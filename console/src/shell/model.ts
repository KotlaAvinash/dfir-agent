import type { PhaseName } from "../api/types";

export const OVERVIEW_TAB = "overview";

export const PHASE_LABELS: Record<PhaseName, string> = {
  identification: "Identification",
  preservation: "Preservation",
  examination: "Examination",
  analysis: "Analysis",
  reporting: "Reporting",
};

/** Circled numbers ①–⑤ shown on the phase cards. */
export const PHASE_NUMBERS: Record<PhaseName, string> = {
  identification: "①",
  preservation: "②",
  examination: "③",
  analysis: "④",
  reporting: "⑤",
};

export type WorkspaceName = "evidence" | "timeline" | "findings" | "agents" | "custody" | "activity" | "questions";

export const WORKSPACE_LABELS: Record<WorkspaceName, string> = {
  evidence: "Evidence",
  timeline: "Timeline",
  findings: "Findings",
  agents: "Agents",
  custody: "Custody",
  activity: "Activity log",
  questions: "Questions",
};

/** Always shown; Questions is added by the workspace bar only while questions are open. */
export const WORKSPACE_VIEWS: readonly WorkspaceName[] = [
  "evidence",
  "timeline",
  "findings",
  "agents",
  "custody",
  "activity",
];

/** Tab ids: "overview", "phase:<name>" or "ws:<name>". */
export type TabId = string;

export const phaseTabId = (p: PhaseName): TabId => `phase:${p}`;
export const workspaceTabId = (w: WorkspaceName): TabId => `ws:${w}`;

export function isTabId(id: unknown): id is TabId {
  if (typeof id !== "string") return false;
  if (id === OVERVIEW_TAB) return true;
  if (id.startsWith("phase:")) return Object.prototype.hasOwnProperty.call(PHASE_LABELS, id.slice(6));
  if (id.startsWith("ws:")) return Object.prototype.hasOwnProperty.call(WORKSPACE_LABELS, id.slice(3));
  return false;
}

export function tabTitle(id: TabId): string {
  if (id === OVERVIEW_TAB) return "Live overview";
  if (id.startsWith("phase:")) return PHASE_LABELS[id.slice(6) as PhaseName] ?? id;
  if (id.startsWith("ws:")) return WORKSPACE_LABELS[id.slice(3) as WorkspaceName] ?? id;
  return id;
}

export const isClosable = (id: TabId) => id !== OVERVIEW_TAB;
