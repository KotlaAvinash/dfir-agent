import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  ApiError,
  createCase,
  fileUrl,
  getActivity,
  getAgents,
  getCase,
  getCustody,
  getEvidence,
  getFinding,
  getFindings,
  getQuestions,
  getSteps,
  getTimeline,
  getTrail,
  listCases,
  stopCase,
} from "./client";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

describe("api client", () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
  });
  afterEach(() => vi.unstubAllGlobals());

  function lastCall(): { url: string; init: RequestInit } {
    const [url, init] = fetchMock.mock.calls[fetchMock.mock.calls.length - 1];
    return { url: String(url), init: (init ?? {}) as RequestInit };
  }

  const cases: [string, () => Promise<unknown>, string][] = [
    ["listCases", () => listCases(), "/api/cases"],
    ["getCase", () => getCase("c1"), "/api/cases/c1"],
    ["getEvidence", () => getEvidence("c1"), "/api/cases/c1/evidence"],
    ["getSteps", () => getSteps("c1"), "/api/cases/c1/steps"],
    ["getAgents", () => getAgents("c1"), "/api/cases/c1/agents"],
    ["getFindings", () => getFindings("c1"), "/api/cases/c1/findings"],
    ["getFinding", () => getFinding("c1", "F5"), "/api/cases/c1/findings/F5"],
    ["getCustody", () => getCustody("c1"), "/api/cases/c1/custody"],
    ["getQuestions", () => getQuestions("c1"), "/api/cases/c1/questions"],
  ];

  it.each(cases)("%s requests the right URL with same-origin credentials", async (_n, call, url) => {
    fetchMock.mockResolvedValue(jsonResponse([]));
    await call();
    const { url: got, init } = lastCall();
    expect(got).toBe(url);
    expect(init.credentials).toBe("same-origin");
    expect(init.method ?? "GET").toBe("GET");
  });

  it("encodes case ids and names", async () => {
    fetchMock.mockImplementation(() => Promise.resolve(jsonResponse({})));
    await getCase("a b/c");
    expect(lastCall().url).toBe("/api/cases/a%20b%2Fc");
    await getTrail("c1", "windows specialist");
    expect(lastCall().url).toBe("/api/cases/c1/agents/windows%20specialist/trail");
  });

  it("getActivity sends only the filters that are set", async () => {
    fetchMock.mockImplementation(() => Promise.resolve(jsonResponse({ records: [], next_after_seq: null, total: 0 })));
    await getActivity("c1", {
      after_seq: 40,
      phase: "examination",
      actor: "tool:hayabusa",
      evidence_id: "E001",
      kind: "step_finished",
      limit: 100,
      status: undefined,
    });
    const u = new URL(lastCall().url, "http://x");
    expect(u.pathname).toBe("/api/cases/c1/activity");
    expect(Object.fromEntries(u.searchParams)).toEqual({
      after_seq: "40",
      phase: "examination",
      actor: "tool:hayabusa",
      evidence_id: "E001",
      kind: "step_finished",
      limit: "100",
    });
    await getActivity("c1");
    expect(lastCall().url).toBe("/api/cases/c1/activity");
  });

  it("getTimeline passes paging and filters", async () => {
    fetchMock.mockResolvedValue(jsonResponse({ rows: [], page: 2, page_size: 50, total: 0 }));
    await getTimeline("c1", { from: "2026-01-01T00:00:00Z", host: "WS01", q: "a&b=c", page: 2, page_size: 50 });
    const u = new URL(lastCall().url, "http://x");
    expect(u.pathname).toBe("/api/cases/c1/timeline");
    expect(u.searchParams.get("q")).toBe("a&b=c");
    expect(u.searchParams.get("page")).toBe("2");
    expect(u.searchParams.get("page_size")).toBe("50");
    expect(u.searchParams.get("host")).toBe("WS01");
    expect(u.searchParams.has("user")).toBe(false);
  });

  it("getTrail passes the after cursor", async () => {
    fetchMock.mockResolvedValue(jsonResponse({ entries: [], next_after: null }));
    await getTrail("c1", "lead", 12);
    expect(lastCall().url).toBe("/api/cases/c1/agents/lead/trail?after=12");
  });

  it("getTrail passes the agent's run", async () => {
    fetchMock.mockImplementation(async () => jsonResponse({ entries: [], next_after: null }));
    await getTrail("c1", "lead", undefined, "R 1");
    expect(lastCall().url).toBe("/api/cases/c1/agents/lead/trail?run_id=R%201");
    await getTrail("c1", "lead", 12, "R1");
    expect(lastCall().url).toBe("/api/cases/c1/agents/lead/trail?after=12&run_id=R1");
    await getTrail("c1", "lead", undefined, null);
    expect(lastCall().url).toBe("/api/cases/c1/agents/lead/trail");
  });

  it("fileUrl builds an encoded download URL without fetching", () => {
    expect(fileUrl("c1", "07_reports/final/report.md")).toBe(
      "/api/cases/c1/files?path=07_reports%2Ffinal%2Freport.md",
    );
    expect(fileUrl("c1", "a b&c.txt")).toBe("/api/cases/c1/files?path=a%20b%26c.txt");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("createCase POSTs JSON", async () => {
    fetchMock.mockResolvedValue(jsonResponse({ id: "new", run_id: null }, 201));
    const res = await createCase({ case: "new", evidence_paths: ["C:/e/a.E01"], brief: "look" });
    const { url, init } = lastCall();
    expect(url).toBe("/api/cases");
    expect(init.method).toBe("POST");
    expect(init.credentials).toBe("same-origin");
    expect(new Headers(init.headers).get("content-type")).toBe("application/json");
    expect(JSON.parse(String(init.body))).toEqual({
      case: "new",
      evidence_paths: ["C:/e/a.E01"],
      brief: "look",
    });
    expect(res.id).toBe("new");
  });

  it("stopCase POSTs to /stop", async () => {
    fetchMock.mockResolvedValue(jsonResponse({ ok: true }));
    await stopCase("c1");
    expect(lastCall().url).toBe("/api/cases/c1/stop");
    expect(lastCall().init.method).toBe("POST");
  });

  it("returns the parsed body", async () => {
    fetchMock.mockResolvedValue(jsonResponse([{ id: "c1" }]));
    expect(await listCases()).toEqual([{ id: "c1" }]);
  });

  it("maps a non-2xx response to ApiError with the server detail", async () => {
    fetchMock.mockResolvedValue(jsonResponse({ detail: "no such case" }, 404));
    const err = await getCase("zz").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).status).toBe(404);
    expect((err as ApiError).message).toBe("no such case");
  });

  it("falls back to the status text when the error body is not JSON", async () => {
    fetchMock.mockResolvedValue(new Response("<html>oops</html>", { status: 500, statusText: "Server Error" }));
    const err = (await getCase("c1").catch((e: unknown) => e)) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(500);
    expect(err.message).toContain("500");
  });

  it("wraps network failures as ApiError status 0", async () => {
    fetchMock.mockRejectedValue(new TypeError("Failed to fetch"));
    const err = (await listCases().catch((e: unknown) => e)) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(0);
  });

  it("rejects non-JSON success bodies as ApiError", async () => {
    fetchMock.mockResolvedValue(new Response("not json", { status: 200 }));
    const err = (await listCases().catch((e: unknown) => e)) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
  });
});
