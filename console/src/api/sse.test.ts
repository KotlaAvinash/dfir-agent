import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { subscribeActivity } from "./sse";
import type { ActivityRecord, ConnectionState } from "./types";

class FakeEventSource {
  static instances: FakeEventSource[] = [];
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSED = 2;
  readyState = 0;
  onopen: (() => void) | null = null;
  onmessage: ((e: { data: string; lastEventId: string }) => void) | null = null;
  onerror: (() => void) | null = null;
  closed = false;
  constructor(public url: string) {
    FakeEventSource.instances.push(this);
  }
  close() {
    this.closed = true;
    this.readyState = 2;
  }
  // test helpers
  open() {
    this.readyState = 1;
    this.onopen?.();
  }
  send(seq: number, extra: Partial<ActivityRecord> = {}) {
    const rec = { seq, kind: "step_finished", ...extra };
    this.onmessage?.({ data: JSON.stringify(rec), lastEventId: String(seq) });
  }
  /** Network drop: the browser keeps the object and retries itself (CONNECTING). */
  drop() {
    this.readyState = 0;
    this.onerror?.();
  }
  /** Fatal error: the browser gives up (CLOSED). */
  fail() {
    this.readyState = 2;
    this.onerror?.();
  }
}

describe("subscribeActivity", () => {
  beforeEach(() => {
    FakeEventSource.instances = [];
    vi.useFakeTimers();
    vi.stubGlobal("EventSource", FakeEventSource);
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  function setup(lastSeq = 0) {
    const records: number[] = [];
    const states: ConnectionState[] = [];
    const unsub = subscribeActivity(
      "c1",
      lastSeq,
      (r) => records.push(r.seq),
      (s) => states.push(s),
    );
    return { records, states, unsub, es: () => FakeEventSource.instances[FakeEventSource.instances.length - 1] };
  }

  it("connects to the stream endpoint resuming after the last known seq", () => {
    setup(120);
    expect(FakeEventSource.instances).toHaveLength(1);
    const u = new URL(FakeEventSource.instances[0].url, "http://x");
    expect(u.pathname).toBe("/api/cases/c1/stream");
    expect(u.searchParams.get("after_seq")).toBe("120");
  });

  it("delivers records and reports connected", () => {
    const { records, states, es } = setup();
    es().open();
    es().send(1);
    es().send(2);
    expect(records).toEqual([1, 2]);
    expect(states).toContain("connected");
  });

  it("de-duplicates by seq, including records at or before lastSeq", () => {
    const { records, es } = setup(5);
    es().open();
    es().send(5);
    es().send(6);
    es().send(6);
    es().send(7);
    es().send(6);
    expect(records).toEqual([6, 7]);
  });

  it("ignores malformed messages without throwing", () => {
    const { records, es } = setup();
    es().open();
    es().onmessage?.({ data: "{not json", lastEventId: "" });
    es().onmessage?.({ data: JSON.stringify({ nope: 1 }), lastEventId: "" });
    es().send(1);
    expect(records).toEqual([1]);
  });

  it("reports reconnecting on a dropped connection and keeps the same source (native Last-Event-ID retry)", () => {
    const { states, es } = setup();
    const first = es();
    first.open();
    first.send(1);
    first.drop();
    expect(states[states.length - 1]).toBe("reconnecting");
    expect(FakeEventSource.instances).toHaveLength(1);
    first.open();
    expect(states[states.length - 1]).toBe("connected");
  });

  it("when the browser gives up, opens a new source from the last seen seq and does not repeat records", () => {
    const { records, states, es } = setup();
    es().open();
    es().send(1);
    es().send(2);
    es().fail();
    expect(states[states.length - 1]).toBe("reconnecting");
    vi.advanceTimersByTime(60_000);
    expect(FakeEventSource.instances).toHaveLength(2);
    const second = es();
    expect(new URL(second.url, "http://x").searchParams.get("after_seq")).toBe("2");
    second.open();
    second.send(2); // replayed
    second.send(3);
    expect(records).toEqual([1, 2, 3]);
    expect(states[states.length - 1]).toBe("connected");
  });

  it("unsubscribe closes the source, stops retries and reports closed", () => {
    const { states, unsub, es } = setup();
    es().open();
    es().fail();
    unsub();
    vi.advanceTimersByTime(60_000);
    expect(FakeEventSource.instances).toHaveLength(1);
    expect(FakeEventSource.instances[0].closed).toBe(true);
    expect(states[states.length - 1]).toBe("closed");
  });

  it("ignores records arriving after unsubscribe", () => {
    const { records, unsub, es } = setup();
    const first = es();
    first.open();
    unsub();
    first.send(9);
    expect(records).toEqual([]);
  });
});
