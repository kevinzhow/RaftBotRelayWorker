// Shared wake module: the Raft App flow (mint per-agent token, cache it, refresh once on 401).
import test from "node:test";
import assert from "node:assert/strict";
import { createWorker } from "../src/index.js";
import { APP_ENV, raftApp, captureLogs } from "./helpers.js";

let clock = 1_800_000_000_000;
const setup = opts => {
  const app = raftApp(opts);
  const w = createWorker({ fetch: app.fetch, now: () => clock });
  return { app, waker: w.waker };
};
const ops = { space: "ops", agentId: null, agentName: "OpsAgent" };
const dev = { space: "dev", agentId: "aaaaaaaa-0000-0000-0000-000000000001", agentName: "DevAgent" };
const ev = (id = "e-1") => ({ summary: "build finished", externalEventId: id, objectRef: "herdr:t1" });
const BASIC = "Basic " + Buffer.from("app-client-id-test:app-client-secret-test").toString("base64");

test("wake: mints an agent token with the Raft App grant and posts the event exactly like RaftEventClient", async () => {
  const { app, waker } = setup();
  const r = await waker.wake(APP_ENV, ops, ev());
  assert.deepEqual(r, { ok: true, status: 202, retry: false, delivery: "wake" });
  assert.equal(app.calls.requests.length, 1);
  assert.equal(app.calls.requests[0].headers.authorization, BASIC);
  assert.equal(app.calls.requests[0].headers["content-type"], "application/json");
  assert.equal(app.calls.requests[0].headers.accept, "application/json");
  assert.deepEqual(app.calls.requests[0].body, { serverSlug: "example-server", scopes: ["agent:event:write"], agentName: "OpsAgent" });
  assert.equal(app.calls.tokens[0].headers.authorization, BASIC);
  assert.deepEqual(app.calls.tokens[0].body, { grant_type: "urn:slock:grant-type:agent_request", request_id: "req-1",
    resource: "urn:raft:server:srv-1:agent-inbound" });
  assert.equal(app.calls.events[0].headers.authorization, "Bearer access-token-1");
  assert.deepEqual(app.calls.events[0].body, { kind: "event", summary: "build finished", externalEventId: "e-1", ttlSeconds: 3600, object: { ref: "herdr:t1" } });
  // agent_id wins over agent_name
  await waker.wake(APP_ENV, dev, ev("e-2"));
  assert.deepEqual(app.calls.requests[1].body, { serverSlug: "example-server", scopes: ["agent:event:write"], agentId: dev.agentId });
});

test("wake: tokens are cached per agent until shortly before expiry", async () => {
  const { app, waker } = setup({ expiresIn: 3600 });
  await waker.wake(APP_ENV, ops, ev("c-1"));
  await waker.wake(APP_ENV, ops, ev("c-2"));
  assert.equal(app.calls.tokens.length, 1);
  await waker.wake(APP_ENV, dev, ev("c-3"));
  assert.equal(app.calls.tokens.length, 2); // other agent, own token
  clock += (3600 - 120) * 1000 + 1; // refresh margin reached
  await waker.wake(APP_ENV, ops, ev("c-4"));
  assert.equal(app.calls.tokens.length, 3);
  assert.equal(app.calls.events.at(-1).headers.authorization, "Bearer access-token-3");
  // replacing the app credentials invalidates cached tokens
  await waker.wake({ ...APP_ENV, RAFT_APP_CLIENT_ID: "other-client" }, ops, ev("c-5"));
  assert.equal(app.calls.tokens.length, 4);
});

test("wake: a 401 from agent-events mints a new token once, then succeeds", async () => {
  const { app, waker } = setup({ events: [401, 202] });
  const r = await waker.wake(APP_ENV, ops, ev("r-1"));
  assert.equal(r.ok, true);
  assert.equal(app.calls.tokens.length, 2);
  assert.deepEqual(app.calls.events.map(e => e.headers.authorization), ["Bearer access-token-1", "Bearer access-token-2"]);
  assert.equal(app.calls.events[0].body.externalEventId, app.calls.events[1].body.externalEventId);
});

test("wake: a second 401 gives up (no loop) and is not retryable", async () => {
  const { app, waker } = setup({ events: [401, 401, 202] });
  const r = await waker.wake(APP_ENV, ops, ev("r-2"));
  assert.deepEqual(r, { ok: false, status: 401, retry: false, error: "raft_rejected" });
  assert.equal(app.calls.events.length, 2);
});

test("wake: failure classification (retry for network, 429 and 5xx; not for 4xx or a non-approved request)", async () => {
  let s = setup({ events: [503] });
  assert.deepEqual(await s.waker.wake(APP_ENV, ops, ev()), { ok: false, status: 503, retry: true, error: "raft_rejected" });
  s = setup({ events: [429] });
  assert.equal((await s.waker.wake(APP_ENV, ops, ev())).retry, true);
  s = setup({ events: [new TypeError("fetch failed")] });
  assert.deepEqual(await s.waker.wake(APP_ENV, ops, ev()), { ok: false, status: 0, retry: true, error: "network" });
  s = setup({ events: [400] });
  assert.equal((await s.waker.wake(APP_ENV, ops, ev())).retry, false);
  s = setup({ approved: false });
  assert.deepEqual(await s.waker.wake(APP_ENV, ops, ev()), { ok: false, status: 403, retry: false, error: "token_agent_request" });
  assert.equal(s.app.calls.tokens.length, 0);
  s = setup({ requestStatus: 502 });
  assert.equal((await s.waker.wake(APP_ENV, ops, ev())).retry, true);
  s = setup({ requestStatus: new TypeError("dns") });
  assert.equal((await s.waker.wake(APP_ENV, ops, ev())).retry, true);
  s = setup({ tokenStatus: 400 });
  assert.deepEqual(await s.waker.wake(APP_ENV, ops, ev()), { ok: false, status: 400, retry: false, error: "token_token_exchange" });
});

test("wake: serverId falls back to RAFT_SERVER_ID when the access request does not return one", async () => {
  const { app, waker } = setup({ serverId: null });
  await waker.wake({ ...APP_ENV, RAFT_SERVER_ID: "srv-fallback" }, ops, ev());
  assert.equal(app.calls.tokens[0].body.resource, "urn:raft:server:srv-fallback:agent-inbound");
});

test("wake: nothing secret is logged or returned", async () => {
  const cap = captureLogs();
  let r;
  try { r = await setup({ events: [401, 500] }).waker.wake(APP_ENV, ops, ev()); } finally { cap.restore(); }
  const all = JSON.stringify(r) + cap.lines.join("\n");
  for (const bad of ["access-token", "app-client-secret-test", "build finished"]) assert.ok(!all.includes(bad), bad);
});
