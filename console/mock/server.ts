// Vite dev-server plugin that serves the console API from the fixture case.
import type { IncomingMessage, ServerResponse } from "node:http";
import type { Plugin } from "vite";
import { handleApi, streamAfter } from "./api";
import { buildFixtureCases, FIXTURE_CASE_ID, type FixtureCase } from "./fixture-case";
import { liveSnapshot } from "./live";

const REPLAY_PER_SECOND = 20;
const MAX_BODY = 1_000_000;

function readBody(req: IncomingMessage): Promise<unknown> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size <= MAX_BODY) chunks.push(c);
    });
    req.on("end", () => {
      if (size > MAX_BODY || chunks.length === 0) return resolve(undefined);
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        resolve(undefined);
      }
    });
    req.on("error", () => resolve(undefined));
  });
}

function send(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}) {
  const isText = typeof body === "string";
  res.writeHead(status, {
    "Content-Type": isText ? "text/plain; charset=utf-8" : "application/json; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    ...headers,
  });
  res.end(isText ? body : JSON.stringify(body));
}

export function mockApiPlugin(): Plugin {
  return {
    name: "dfir-console-mock-api",
    apply: "serve",
    configureServer(server) {
      // Live mode: the fixture case is served as it was part-way through its run and the rest of
      // its activity streams over SSE (the legacy case stays static).
      const fixtures = buildFixtureCases();
      const cases: Record<string, FixtureCase> = { ...fixtures, [FIXTURE_CASE_ID]: liveSnapshot(fixtures[FIXTURE_CASE_ID]) };
      const streamed = (id: string) => (id === FIXTURE_CASE_ID ? fixtures[id].activity : cases[id].activity);

      server.middlewares.use(async (req, res, next) => {
        const url = req.url ?? "";
        if (!url.startsWith("/api/")) return next();
        const method = req.method ?? "GET";

        // SSE: replay activity records at REPLAY_PER_SECOND from Last-Event-ID / after_seq
        const stream = /^\/api\/cases\/([^/?]+)\/stream(?:\?|$)/.exec(url);
        if (stream && method === "GET") {
          let id: string;
          try {
            id = decodeURIComponent(stream[1]);
          } catch {
            return send(res, 400, { detail: "malformed percent-encoding in the path" });
          }
          const c = Object.prototype.hasOwnProperty.call(cases, id) ? cases[id] : undefined;
          if (!c) return send(res, 404, { detail: "case not found" });
          const header = Number.parseInt(String(req.headers["last-event-id"] ?? ""), 10);
          const param = Number.parseInt(new URL(url, "http://x").searchParams.get("after_seq") ?? "", 10);
          const after = Math.max(Number.isFinite(header) ? header : 0, Number.isFinite(param) ? param : 0);
          res.writeHead(200, {
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            Connection: "keep-alive",
            "X-Content-Type-Options": "nosniff",
          });
          res.write("retry: 1000\n\n");
          const pending = streamAfter(streamed(id), after);
          let i = 0;
          const timer = setInterval(() => {
            if (i < pending.length) {
              const r = pending[i++];
              res.write(`id: ${r.seq}\ndata: ${JSON.stringify(r)}\n\n`);
            } else {
              res.write(": keep-alive\n\n");
            }
          }, 1000 / REPLAY_PER_SECOND);
          req.on("close", () => clearInterval(timer));
          return;
        }

        const body = method === "POST" ? await readBody(req) : undefined;
        const result = handleApi(cases, method, url, body);
        if (!result) return send(res, 404, { detail: "unknown endpoint" });
        send(res, result.status, result.body, result.headers);
      });
    },
  };
}
