// Raft external-ingress Worker: one Cloudflare Worker for everything that reaches Raft agents from outside.
//
//   POST|DELETE /raft/register, POST /raft/push/<agentId>   Raft push relay for external agents (src/relay.js)
//   POST /hooks/sns                                         AWS SNS (CloudWatch alarms) -> wake agents (src/sns.js)
//   POST /hooks/herdr                                       herdr terminal events from local forwarders (src/herdr.js)
//
// Waking an agent (SNS and herdr) goes through the Raft App flow in src/wake.js. Every other path or method answers
// 405 (never 404/410: Raft turns push off after three of those). Unexpected errors answer 500 internal_error.
// Logs are one JSON line per decision with ids and outcomes only.

import { json, errName } from "./util.js";
import { createRelay } from "./relay.js";
import { createWaker } from "./wake.js";
import { createSns } from "./sns.js";
import { createHerdr } from "./herdr.js";

export { deriveSecret, verifySignature } from "./relay.js";
export { sha256Hex } from "./util.js";

// deps: { fetch, now, certFetcher } (tests inject fakes; by default the global fetch is looked up at call time).
export function createWorker(overrides = {}) {
  const deps = { fetch: (...a) => globalThis.fetch(...a), now: () => Date.now(), certFetcher: null, ...overrides };
  const relay = createRelay(deps), waker = createWaker(deps), sns = createSns(deps), herdr = createHerdr(deps);
  return {
    waker, sns,
    async fetch(request, env) {
      const url = new URL(request.url);
      const requestId = crypto.randomUUID();
      const base = { "x-request-id": requestId };
      const log = o => console.log(JSON.stringify({ requestId, ...o }));
      try {
        if (url.pathname === "/raft/register" && (request.method === "POST" || request.method === "DELETE")) {
          return await relay.register(request, env, base, log);
        }
        const m = url.pathname.match(/^\/raft\/push\/([^/]+)$/);
        if (m && request.method === "POST") return await relay.push(request, env, base, log, m[1]);
        if (url.pathname === "/hooks/sns" && request.method === "POST") return await sns.handle(request, env, base, log, waker);
        if (url.pathname === "/hooks/herdr" && request.method === "POST") return await herdr.handle(request, env, base, log, waker);
        return json(405, { error: "method_or_path_not_allowed" }, base); // never 404/410
      } catch (e) {
        log({ action: "internal_error", path: url.pathname.slice(0, 64).replace(/[^A-Za-z0-9/_-]/g, "_"), error: errName(e) });
        return json(500, { error: "internal_error" }, base);
      }
    },
  };
}

const worker = createWorker();
export default { fetch: (request, env) => worker.fetch(request, env) };
