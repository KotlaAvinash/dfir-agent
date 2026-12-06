// Untrusted text (evidence names, log lines, agent text, report Markdown) must render as inert text.
import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ESLint } from "eslint";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildFixtureCases, FIXTURE_CASE_ID } from "../mock/fixture-case";
import type { ActivityRecord, CaseDetail, CaseSummary } from "./api/types";

const cases = buildFixtureCases();
const fx = cases[FIXTURE_CASE_ID];

vi.mock("./api/client", async (importOriginal) => {
  const orig = await importOriginal<typeof import("./api/client")>();
  return {
    ...orig,
    listCases: vi.fn(),
    getCase: vi.fn(),
    getActivity: vi.fn(),
    getSteps: vi.fn(),
    getAgents: vi.fn(),
    getFindings: vi.fn(),
    getEvidence: vi.fn(),
    getQuestions: vi.fn(),
    getCustody: vi.fn(),
    getTrail: vi.fn(),
    getFileText: vi.fn(),
  };
});
vi.mock("./api/sse", () => ({ subscribeActivity: vi.fn() }));

import {
  getActivity, getAgents, getCase, getCustody, getEvidence, getFileText, getFindings, getQuestions, getSteps, getTrail, listCases,
} from "./api/client";
import { subscribeActivity } from "./api/sse";
import { App } from "./App";

const SCRIPT = "<script>alert(1)</script>";
const IMG = "<img src=x onerror=alert(1)>";
const AGENT_TEXT = `see javascript:alert(1) and [x](javascript:alert(1)) and <a href="javascript:alert(2)">click</a>`;

function summary(d: CaseDetail): CaseSummary {
  return {
    id: d.id, status: d.status, phase: d.phase, started: d.started,
    evidence_count: d.evidence_count, finding_count: d.finding_count, event_count: d.event_count,
  };
}

function hostile(): ActivityRecord[] {
  const base = structuredClone(fx.activity);
  const last = base[base.length - 1].seq;
  const rec = (n: number, over: Partial<ActivityRecord>): ActivityRecord => ({
    ...structuredClone(base[base.length - 1]), seq: last + n, action_id: last + n, outputs: [], ...over,
  });
  // hostile records first so they are on the first page of every list
  return [
    rec(1, { phase: "examination", kind: "step_finished", actor: "tool:hayabusa", message: IMG, error: SCRIPT }),
    rec(2, { phase: "analysis", kind: "agent_step", actor: "agent:lead", message: AGENT_TEXT }),
    ...base,
  ];
}

/** Nothing executable or navigable may be in the DOM, wherever the hostile text surfaced. */
function expectInert(root: ParentNode = document.body) {
  expect(root.querySelector("script")).toBeNull();
  expect(root.querySelector("img")).toBeNull();
  expect(root.querySelector("iframe, object, embed")).toBeNull();
  expect(root.querySelector('a[href^="javascript:" i], [src^="javascript:" i]')).toBeNull();
  expect(root.querySelector("[onerror], [onclick], [onload]")).toBeNull();
  expect((window as unknown as { pwned?: unknown }).pwned).toBeUndefined();
}

beforeEach(() => {
  localStorage.clear();
  const activity = hostile();
  const evidence = structuredClone(fx.evidence);
  evidence[0].label = SCRIPT;
  evidence[1].label = IMG;
  vi.mocked(listCases).mockResolvedValue([summary(fx.detail)]);
  vi.mocked(getCase).mockImplementation(async () => structuredClone(fx.detail));
  vi.mocked(getActivity).mockImplementation(async (_id, p) => {
    let all = activity.filter((r) => r.seq > (p?.after_seq ?? 0));
    if (p?.phase) all = all.filter((r) => r.phase === p.phase);
    return { records: all.slice(0, p?.limit ?? 200), next_after_seq: null, total: all.length };
  });
  vi.mocked(getSteps).mockImplementation(async () => structuredClone(fx.steps));
  vi.mocked(getAgents).mockImplementation(async () => structuredClone(fx.agents));
  vi.mocked(getFindings).mockImplementation(async () => fx.findings.map(({ cited_events: _c, ...f }) => structuredClone(f)));
  vi.mocked(getEvidence).mockImplementation(async () => structuredClone(evidence));
  vi.mocked(getQuestions).mockImplementation(async () => structuredClone(fx.questions));
  vi.mocked(getCustody).mockImplementation(async () => structuredClone(fx.custody));
  vi.mocked(getTrail).mockResolvedValue({
    entries: [{ index: 1, ts: "2026-12-04T10:00:00Z", step: 1, kind: "thought", text: AGENT_TEXT, tool: null, args: null, is_error: false }],
    next_after: null,
  });
  vi.mocked(getFileText).mockResolvedValue(
    ["# Report", "", "[x](javascript:alert(1))", "", SCRIPT, "", IMG, "", "![t](javascript:alert(1))"].join("\n"),
  );
  vi.mocked(subscribeActivity).mockImplementation((_id, _seq, _onRecord, onState) => {
    onState("connected");
    return vi.fn();
  });
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

async function openPhase(name: RegExp) {
  await screen.findByLabelText("Phase bar");
  await userEvent.click(within(screen.getByLabelText("Phase bar")).getByRole("button", { name }));
  return screen.findByRole("tabpanel");
}

describe("untrusted text renders inert", () => {
  it("shows hostile evidence names as text", async () => {
    render(<App />);
    const panel = await openPhase(/identification/i);
    const table = await within(panel).findByRole("table", { name: /evidence/i });
    expect(table).toHaveTextContent(SCRIPT);
    expect(table).toHaveTextContent(IMG);
    expectInert();
  });

  it("shows hostile log lines as text in the activity log and its drawer", async () => {
    render(<App />);
    const bar = await screen.findByRole("navigation", { name: "Workspace" });
    await userEvent.click(within(bar).getByRole("button", { name: /activity log/i }));
    const table = await screen.findByRole("table", { name: "Activity log" });
    const row = (await within(table).findAllByText((t) => t.includes(IMG)))[0].closest("tr")!;
    expect(row).toHaveTextContent(IMG);
    await userEvent.click(row);
    const drawer = await screen.findByRole("complementary", { name: /details/i });
    expect(drawer).toHaveTextContent(SCRIPT);
    expectInert();
  });

  it("shows agent text with javascript: links as plain text, live feed and reasoning trail", async () => {
    render(<App />);
    const panel = await openPhase(/analysis/i);
    expect(panel).toBeInTheDocument();
    const list = await screen.findByLabelText("Agents");
    await userEvent.click(within(list).getByRole("button", { name: /lead/i }));
    const drawer = await screen.findByRole("complementary", { name: /details/i });
    expect(await within(drawer).findByText(/javascript:alert\(1\)/)).toBeInTheDocument();
    expect(drawer).toHaveTextContent("[x](javascript:alert(1))");
    expectInert();
  });

  it("renders Markdown links, images and raw HTML in the report preview as plain text", async () => {
    render(<App />);
    await openPhase(/reporting/i);
    const preview = await screen.findByLabelText("Report preview");
    expect(await within(preview).findByRole("heading", { level: 1, name: "Report" })).toBeInTheDocument();
    expect(preview).toHaveTextContent("x");
    expect(preview.querySelector("a")).toBeNull();
    expect(preview.innerHTML).not.toMatch(/javascript:/i);
    expectInert();
  });
});

describe("lint guard", () => {
  const lint = async (code: string) => {
    const eslint = new ESLint({ cwd: process.cwd() });
    const [result] = await eslint.lintText(code, { filePath: "src/fixture-security.tsx" });
    return result.messages;
  };

  it("fails on dangerouslySetInnerHTML", async () => {
    const msgs = await lint(
      `export function X({ html }: { html: string }) {\n  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n}\n`,
    );
    expect(msgs.map((m) => m.ruleId)).toContain("react/no-danger");
    expect(msgs.some((m) => m.severity === 2)).toBe(true);
  }, 30_000); // the first lintText loads ESLint and its plugins: slow when the whole suite runs in parallel

  it("fails on javascript: URLs and passes clean code", async () => {
    const bad = await lint(`export const X = () => <a href="javascript:alert(1)">x</a>;\n`);
    expect(bad.map((m) => m.ruleId)).toContain("react/jsx-no-script-url");
    const good = await lint(`export const X = ({ t }: { t: string }) => <p>{t}</p>;\n`);
    expect(good.filter((m) => m.severity === 2)).toEqual([]);
  });
});
