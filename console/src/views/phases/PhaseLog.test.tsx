import { act, cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { PhaseLogResponse } from "../../api/types";

vi.mock("../../api/client", async (importOriginal) => {
  const orig = await importOriginal<typeof import("../../api/client")>();
  return { ...orig, getPhaseLog: vi.fn() };
});
const ctx = { caseId: "case-1", detail: { status: "done" } as { status: string } | null };
vi.mock("../../shell/CaseContext", () => ({ useCase: () => ctx }));

import { fileUrl, getPhaseLog } from "../../api/client";
import { PhaseLog } from "./PhaseLog";

const HEAD = (action: string, ev: string, status: string) =>
  `[2026-12-04T10:00:00.000Z → 2026-12-04T10:00:01.000Z | 1.0s] examination · tool:EvtxECmd 1.5.0 · ${action} · ${ev} · ${status}`;

function resp(text: string, over: Partial<PhaseLogResponse["log"]> = {}, files: PhaseLogResponse["files"] = []): PhaseLogResponse {
  return {
    phase: "examination",
    files,
    log: { path: "logs/3-examination/phase.log", size: text.length, offset: 0, next_offset: text.length, text, truncated: false, ...over },
  };
}

const TWO_BLOCKS =
  "===== run r1 started 2026-12-04T10:00:00Z =====\n" +
  `${HEAD("parse_evtx", "E001", "done")}\n    command: EvtxECmd.exe -d x\n` +
  `${HEAD("parse_mft", "E002", "failed")}\n    command: MFTECmd.exe\n    error: exit 1\n`;

beforeEach(() => {
  ctx.detail = { status: "done" };
  vi.mocked(getPhaseLog).mockResolvedValue(resp(TWO_BLOCKS));
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.clearAllMocks();
});

const logPre = () => screen.getByLabelText("Phase log text");

describe("PhaseLog", () => {
  it("renders phase log text inert", async () => {
    vi.mocked(getPhaseLog).mockResolvedValue(
      resp(`${HEAD("x", "E001", "done")}\n    message: <script>alert(1)</script> and [link](javascript:x)\n`),
    );
    const { container } = render(<PhaseLog phase="examination" />);
    await screen.findByLabelText("Phase log text");
    expect(logPre()).toHaveTextContent("<script>alert(1)</script> and [link](javascript:x)");
    expect(container.querySelector("script")).toBeNull();
    expect(logPre().querySelector("a, script, *")).toBeNull();
    expect(container.querySelectorAll("a[href^='javascript']")).toHaveLength(0);
  });

  it("problems filter keeps failed blocks only", async () => {
    render(<PhaseLog phase="examination" />);
    await screen.findByLabelText("Phase log text");
    expect(logPre()).toHaveTextContent("parse_evtx");
    await userEvent.selectOptions(screen.getByLabelText("Level"), "Problems");
    expect(logPre()).toHaveTextContent("parse_mft");
    expect(logPre()).not.toHaveTextContent("parse_evtx");
    expect(logPre()).not.toHaveTextContent("===== run");
  });

  it("problems filter also keeps a block with an error line", async () => {
    vi.mocked(getPhaseLog).mockResolvedValue(
      resp(`${HEAD("a_ok", "E001", "done")}\n${HEAD("b_err", "E001", "done")}\n    error: boom\n`),
    );
    render(<PhaseLog phase="examination" />);
    await screen.findByLabelText("Phase log text");
    await userEvent.selectOptions(screen.getByLabelText("Level"), "Problems");
    expect(logPre()).toHaveTextContent("b_err");
    expect(logPre()).not.toHaveTextContent("a_ok");
  });

  it("evidence filter", async () => {
    render(<PhaseLog phase="examination" />);
    await screen.findByLabelText("Phase log text");
    const sel = screen.getByLabelText("Evidence");
    expect(within(sel).getAllByRole("option").map((o) => o.textContent)).toEqual(["All", "E001", "E002"]);
    await userEvent.selectOptions(sel, "E002");
    expect(logPre()).toHaveTextContent("parse_mft");
    expect(logPre()).not.toHaveTextContent("parse_evtx");
  });

  it("lists download links for every file", async () => {
    const files = [
      { path: "logs/3-examination/phase.log", name: "phase.log", size_bytes: 10, kind: "phase_log" as const },
      { path: "logs/3-examination/tools/a b.log", name: "a b.log", size_bytes: 5, kind: "tool_log" as const },
    ];
    vi.mocked(getPhaseLog).mockResolvedValue(resp(TWO_BLOCKS, {}, files));
    render(<PhaseLog phase="examination" />);
    await screen.findByLabelText("Phase log text");
    for (const f of files) {
      const a = screen.getByRole("link", { name: new RegExp(f.name) });
      expect(a).toHaveAttribute("href", fileUrl("case-1", f.path));
      expect(a).toHaveAttribute("download");
    }
  });

  it("polls while running and appends with next_offset", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: false });
    ctx.detail = { status: "running" };
    const first = `${HEAD("first_action", "E001", "done")}\n`;
    const second = `${HEAD("second_action", "E001", "done")}\n`;
    vi.mocked(getPhaseLog)
      .mockResolvedValueOnce(resp(first, { next_offset: 77 }))
      .mockResolvedValue(resp(second, { offset: 77, next_offset: 150 }));
    render(<PhaseLog phase="examination" />);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10);
    });
    expect(vi.mocked(getPhaseLog)).toHaveBeenCalledTimes(1);
    expect(vi.mocked(getPhaseLog).mock.calls[0][2]).toBeUndefined();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2000);
    });
    expect(vi.mocked(getPhaseLog).mock.calls[1][2]).toBe(77);
    expect(logPre()).toHaveTextContent("first_action");
    expect(logPre()).toHaveTextContent("second_action");
  });

  it("does one final load from next_offset when the run ends", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: false });
    ctx.detail = { status: "running" };
    const first = `${HEAD("first_action", "E001", "done")}\n`;
    const closing = `${HEAD("closing_action", "E001", "done")}\n`;
    vi.mocked(getPhaseLog)
      .mockResolvedValueOnce(resp(first, { next_offset: 77 }))
      .mockResolvedValue(resp(closing, { offset: 77, next_offset: 150 }));
    const { rerender } = render(<PhaseLog phase="examination" />);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10);
    });
    expect(vi.mocked(getPhaseLog)).toHaveBeenCalledTimes(1);
    ctx.detail = { status: "done" };
    rerender(<PhaseLog phase="examination" />);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10);
    });
    expect(vi.mocked(getPhaseLog)).toHaveBeenCalledTimes(2);
    expect(vi.mocked(getPhaseLog).mock.calls[1][2]).toBe(77);
    expect(logPre()).toHaveTextContent("closing_action");
    await act(async () => {
      await vi.advanceTimersByTimeAsync(6000);
    });
    expect(vi.mocked(getPhaseLog)).toHaveBeenCalledTimes(2);
  });

  it("does not poll when the case is not running", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: false });
    render(<PhaseLog phase="examination" />);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(7000);
    });
    expect(vi.mocked(getPhaseLog)).toHaveBeenCalledTimes(1);
  });

  it("keeps only the last 2000 lines", async () => {
    const many = Array.from({ length: 2500 }, (_, i) => `line-${i}`).join("\n") + "\n";
    vi.mocked(getPhaseLog).mockResolvedValue(resp(many));
    render(<PhaseLog phase="examination" />);
    await screen.findByLabelText("Phase log text");
    expect(logPre().textContent).not.toContain("line-499\n");
    expect(logPre().textContent).toContain("line-500\n");
    expect(logPre().textContent).toContain("line-2499");
  });

  it("shows an error with the existing hint pattern", async () => {
    vi.mocked(getPhaseLog).mockRejectedValue(new Error("log unreadable"));
    render(<PhaseLog phase="examination" />);
    expect(await screen.findByRole("alert")).toHaveTextContent(/log unreadable/);
  });

  it("explains an empty log", async () => {
    vi.mocked(getPhaseLog).mockResolvedValue(resp(""));
    render(<PhaseLog phase="examination" />);
    expect(await screen.findByText(/no phase log yet/i)).toBeInTheDocument();
  });
});
