import type {
  ActivityPage,
  ActivityParams,
  Agent,
  CaseDetail,
  CaseSummary,
  CreateCaseRequest,
  CreateCaseResponse,
  CustodyRecord,
  EvidenceItem,
  Finding,
  FindingDetail,
  PhaseLogResponse,
  PhaseName,
  Question,
  Step,
  TimelinePage,
  TimelineParams,
  TrailPage,
} from "./types";

export class ApiError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

const BASE = "/api";

type Query = object;

function query(params?: Query): string {
  if (!params) return "";
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "") continue;
    qs.set(k, String(v));
  }
  const s = qs.toString().replace(/\+/g, "%20");
  return s ? `?${s}` : "";
}

const enc = encodeURIComponent;

async function errorMessage(res: Response): Promise<string> {
  const fallback = `${res.status} ${res.statusText}`.trim();
  try {
    const body: unknown = await res.json();
    if (body && typeof body === "object") {
      const d = (body as { detail?: unknown; message?: unknown }).detail ?? (body as { message?: unknown }).message;
      if (typeof d === "string" && d) return d;
    }
  } catch {
    // not JSON: use the status line
  }
  return fallback;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, { ...init, credentials: "same-origin" });
  } catch (e) {
    throw new ApiError(0, e instanceof Error ? e.message : "network error");
  }
  if (!res.ok) throw new ApiError(res.status, await errorMessage(res));
  try {
    return (await res.json()) as T;
  } catch {
    throw new ApiError(res.status, "response was not valid JSON");
  }
}

const caseBase = (id: string) => `/cases/${enc(id)}`;

export const listCases = () => request<CaseSummary[]>("/cases");
export const getCase = (id: string) => request<CaseDetail>(caseBase(id));
export const getActivity = (id: string, params?: ActivityParams) =>
  request<ActivityPage>(`${caseBase(id)}/activity${query(params)}`);
export const getEvidence = (id: string) => request<EvidenceItem[]>(`${caseBase(id)}/evidence`);
export const getSteps = (id: string) => request<Step[]>(`${caseBase(id)}/steps`);
export const getAgents = (id: string) => request<Agent[]>(`${caseBase(id)}/agents`);
/** An agent's trail in one run; an agent runs once per run, so pass its run_id. */
export const getTrail = (id: string, agent: string, after?: number, runId?: string | null) =>
  request<TrailPage>(`${caseBase(id)}/agents/${enc(agent)}/trail${query({ after, run_id: runId })}`);
export const getPhaseLog = (id: string, phase: PhaseName, offset?: number) =>
  request<PhaseLogResponse>(`${caseBase(id)}/phase-logs/${enc(phase)}${query({ offset })}`);
export const getFindings = (id: string) => request<Finding[]>(`${caseBase(id)}/findings`);
export const getFinding = (id: string, findingId: string) =>
  request<FindingDetail>(`${caseBase(id)}/findings/${enc(findingId)}`);
export const getTimeline = (id: string, params?: TimelineParams) =>
  request<TimelinePage>(`${caseBase(id)}/timeline${query(params)}`);
export const getCustody = (id: string) => request<CustodyRecord[]>(`${caseBase(id)}/custody`);
export const getQuestions = (id: string) => request<Question[]>(`${caseBase(id)}/questions`);

/** URL of a case output file (download only; the server sends it as an attachment). */
export const fileUrl = (id: string, path: string) => `${BASE}${caseBase(id)}/files${query({ path })}`;

/** Text of a case file (the report preview). Same route as downloads; capped so a huge file cannot hang the page. */
export async function getFileText(id: string, path: string, maxChars = 500_000): Promise<string> {
  let res: Response;
  try {
    res = await fetch(fileUrl(id, path), { credentials: "same-origin" });
  } catch (e) {
    throw new ApiError(0, e instanceof Error ? e.message : "network error");
  }
  if (!res.ok) throw new ApiError(res.status, await errorMessage(res));
  const text = await res.text();
  return text.length > maxChars ? `${text.slice(0, maxChars)}\n\n[truncated]` : text;
}

export const createCase = (body: CreateCaseRequest) =>
  request<CreateCaseResponse>("/cases", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });

export const stopCase = (id: string) => request<{ ok: boolean }>(`${caseBase(id)}/stop`, { method: "POST" });
