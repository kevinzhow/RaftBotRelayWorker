// /hooks/herdr: forwarder contract v1 (docs/herdr-forwarder-contract.md).
import test from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { createWorker } from "../src/index.js";
import { kv, APP_ENV, raftApp, captureLogs } from "./helpers.js";

// Generated test keys (64 lowercase hex chars, used as ASCII HMAC keys like the real ones).
const KEY = "0123456789abcdef".repeat(4);
const PREV = "fedcba9876543210".repeat(4);
let now = 1_800_000_000_000;
const nowS = () => Math.floor(now / 1000);

function setup({ events, env: extra = {}, kvOpts } = {}) {
  const app = raftApp({ events });
  const w = createWorker({ fetch: app.fetch, now: () => now });
  const env = { ...APP_ENV, RELAY: kv(kvOpts), HERDR_FORWARDER_KEY: KEY, ...extra };
  return { w, env, app };
}
const ev = (id, o = {}) => ({ space: "ops", external_event_id: id, summary: "t1 finished on box-1", object_ref: "herdr:box-1/t1",
  machine: "box-1", transition: "finished", immediate: true, ...o });
function req(body, { key = KEY, ts = String(nowS()), sig, forwarder = "test-fwd" } = {}) {
  const raw = Buffer.from(typeof body === "string" ? body : JSON.stringify(body), "utf8");
  const s = sig ?? "sha256=" + createHmac("sha256", key).update(Buffer.concat([Buffer.from(ts + "."), raw])).digest("hex");
  return new Request("https://ingress.example/hooks/herdr", { method: "POST", body: raw,
    headers: { "content-type": "application/json", "x-herdr-timestamp": ts, "x-herdr-signature-256": s, "x-herdr-forwarder": forwarder } });
}
const batch = (...events) => ({ v: 1, events });

test("herdr: good signature -> 200, event delivered through the wake module, dedup written after Raft accepted", async () => {
  const { w, env, app } = setup();
  const r = await w.fetch(req(batch(ev("h-1"))), env);
  assert.equal(r.status, 200);
  assert.deepEqual(await r.json(), { v: 1, results: [{ external_event_id: "h-1", status: "delivered", retry: false }] });
  assert.deepEqual(app.calls.events[0].body, { kind: "event", summary: "t1 finished on box-1", externalEventId: "h-1", ttlSeconds: 3600, object: { ref: "herdr:box-1/t1" } });
  assert.deepEqual(app.calls.requests[0].body.agentName, "OpsAgent");
  assert.equal(env.RELAY._m.get("herdr:h-1"), "1");
  assert.equal(env.RELAY._m.get("ttl:herdr:h-1"), 7 * 24 * 3600);
});

test("herdr: bad or missing signature -> 401, nothing delivered", async () => {
  const { w, env, app } = setup();
  const cases = [
    req(batch(ev("b-1")), { key: "f".repeat(64) }),
    req(batch(ev("b-1")), { sig: "sha256=" + "0".repeat(64) }),
    req(batch(ev("b-1")), { sig: "" }),
    req(batch(ev("b-1")), { ts: "" }),
    req(batch(ev("b-1")), { ts: "12x" }),
  ];
  // signature over a different body
  const good = req(batch(ev("b-2")));
  cases.push(new Request(good.url, { method: "POST", body: JSON.stringify(batch(ev("b-3"))), headers: good.headers }));
  // signature made for another timestamp
  const r0 = req(batch(ev("b-4")));
  const h = new Headers(r0.headers); h.set("x-herdr-timestamp", String(nowS() + 1));
  cases.push(new Request(r0.url, { method: "POST", body: JSON.stringify(batch(ev("b-4"))), headers: h }));
  for (const c of cases) {
    const r = await w.fetch(c, env);
    assert.equal(r.status, 401);
    assert.equal((await r.json()).error, "bad_signature");
  }
  assert.equal(app.calls.events.length, 0);
});

test("herdr: timestamp more than 300 s away -> 401 stale_timestamp; 300 s is still accepted", async () => {
  const { w, env, app } = setup();
  for (const d of [-301, 301, -100000]) {
    const r = await w.fetch(req(batch(ev("s-" + d)), { ts: String(nowS() + d) }), env);
    assert.equal(r.status, 401); assert.equal((await r.json()).error, "stale_timestamp");
  }
  assert.equal(app.calls.events.length, 0);
  assert.equal((await w.fetch(req(batch(ev("s-ok")), { ts: String(nowS() - 300) }), env)).status, 200);
});

test("herdr: HERDR_FORWARDER_KEY_PREVIOUS is accepted during rotation; keys are trimmed", async () => {
  const { w, env } = setup({ env: { HERDR_FORWARDER_KEY: "  " + KEY + "\n", HERDR_FORWARDER_KEY_PREVIOUS: PREV + "\n" } });
  assert.equal((await w.fetch(req(batch(ev("k-1")), { key: KEY }), env)).status, 200);
  assert.equal((await w.fetch(req(batch(ev("k-2")), { key: PREV }), env)).status, 200);
  assert.equal((await w.fetch(req(batch(ev("k-3")), { key: PREV }), { ...env, HERDR_FORWARDER_KEY_PREVIOUS: "" })).status, 401);
  assert.equal((await w.fetch(req(batch(ev("k-4")), { key: KEY + "\n" }), env)).status, 401); // the key is the trimmed text
});

test("herdr: malformed request -> 400 (bad JSON, no events array, 0 or >50 events, wrong version)", async () => {
  const { w, env, app } = setup();
  const many = Array.from({ length: 51 }, (_, i) => ev("m-" + i));
  for (const b of ["{oops", "[]", JSON.stringify({ v: 1 }), JSON.stringify({ v: 1, events: {} }), JSON.stringify(batch()),
    JSON.stringify(batch(...many)), JSON.stringify({ v: 2, events: [ev("m-x")] })]) {
    const r = await w.fetch(req(b), env);
    assert.equal(r.status, 400, b.slice(0, 40));
  }
  assert.equal(app.calls.events.length, 0);
  assert.equal((await w.fetch(req(batch(...many.slice(0, 50))), env)).status, 200);
});

test("herdr: one bad event in a good batch -> failed retry:false for it, the others processed normally", async () => {
  const { w, env, app } = setup();
  const r = await w.fetch(req(batch(
    ev("g-1"),
    ev("g-2", { summary: "x".repeat(2001) }),
    ev("g-3", { object_ref: "r".repeat(201) }),
    { space: "ops", summary: "no id", object_ref: "r" },
    ev("i".repeat(201)),
    "not an object",
    ev("g-4", { space: "" }),
    ev("g-5", { summary: "é".repeat(2000) }), // 2000 characters (code points) is within the cap
  )), env);
  assert.equal(r.status, 200);
  const res = (await r.json()).results;
  assert.equal(res.length, 8);
  assert.deepEqual(res.map(x => [x.status, x.retry]), [["delivered", false], ["failed", false], ["failed", false], ["failed", false],
    ["failed", false], ["failed", false], ["failed", false], ["delivered", false]]);
  assert.deepEqual(res.map(x => x.external_event_id), ["g-1", "g-2", "g-3", null, "i".repeat(201), null, "g-4", "g-5"]);
  assert.deepEqual(app.calls.events.map(e => e.body.externalEventId), ["g-1", "g-5"]);
});

test("herdr: transition and machine are free text (no fixed list)", async () => {
  const { w, env, app } = setup();
  const vals = [["status:idle", "local"], ["status:done", "relay"], ["status:blocked", "sns"], ["status:error", "build-host.example"],
    ["lost", "eq"], ["something-new", "näme with spaces"], [undefined, undefined]];
  const r = await w.fetch(req(batch(...vals.map(([t, m], i) => ev("ft-" + i, { transition: t, machine: m })))), env);
  assert.equal(r.status, 200);
  assert.ok((await r.json()).results.every(x => x.status === "delivered"));
  assert.equal(app.calls.events.length, vals.length);
});

test("herdr: signature is over the raw bytes (non-ASCII kept as-is, compact JSON)", async () => {
  const { w, env, app } = setup();
  const raw = '{"v":1,"events":[{"space":"ops","external_event_id":"u-1","summary":"构建完成 ✓ — naïve","object_ref":"herdr:t9","machine":"eq","transition":"finished","immediate":false}]}';
  const r = await w.fetch(req(raw), env);
  assert.equal(r.status, 200);
  assert.equal(app.calls.events[0].body.summary, "构建完成 ✓ — naïve");
});

test("herdr: per-event results delivered / duplicate / unknown_space / failed+retry", async () => {
  const { w, env, app } = setup({ events: [202, 503, 400] });
  await w.fetch(req(batch(ev("p-dup"))), env); // 202: delivered earlier
  const r = await w.fetch(req(batch(ev("p-dup"), ev("p-unk", { space: "nobody" }), ev("p-503", { space: "OPS" }), ev("p-400"), ev("p-dup"))), env);
  assert.equal(r.status, 200);
  assert.deepEqual((await r.json()).results, [
    { external_event_id: "p-dup", status: "duplicate", retry: false },
    { external_event_id: "p-unk", status: "unknown_space", retry: false },
    { external_event_id: "p-503", status: "failed", retry: true },
    { external_event_id: "p-400", status: "failed", retry: false },
    { external_event_id: "p-dup", status: "duplicate", retry: false },
  ]);
  assert.equal(app.calls.events.length, 3);
});

test("herdr: dedup is written only after Raft accepted; the forwarder's retry then delivers once", async () => {
  const { w, env, app } = setup({ events: [new TypeError("fetch failed"), 500] });
  let r = await (await w.fetch(req(batch(ev("d-1"))), env)).json();
  assert.deepEqual(r.results[0], { external_event_id: "d-1", status: "failed", retry: true });
  assert.equal(env.RELAY._m.has("herdr:d-1"), false);
  now += 5000;
  r = await (await w.fetch(req(batch(ev("d-1"))), env)).json(); // fresh timestamp + signature
  assert.equal(r.results[0].status, "failed"); assert.equal(env.RELAY._m.has("herdr:d-1"), false);
  r = await (await w.fetch(req(batch(ev("d-1"))), env)).json();
  assert.equal(r.results[0].status, "delivered"); assert.equal(env.RELAY._m.get("herdr:d-1"), "1");
  r = await (await w.fetch(req(batch(ev("d-1"))), env)).json();
  assert.equal(r.results[0].status, "duplicate");
  assert.equal(app.calls.events.length, 3);
  // dedup write failing after delivery still reports delivered; dedup read failing reports failed+retry
  const s = setup({ kvOpts: { failPut: () => true } });
  r = await (await s.w.fetch(req(batch(ev("d-2"))), s.env)).json();
  assert.equal(r.results[0].status, "delivered");
  const s2 = setup({ kvOpts: { failGet: () => true } });
  r = await (await s2.w.fetch(req(batch(ev("d-3"))), s2.env)).json();
  assert.deepEqual(r.results[0], { external_event_id: "d-3", status: "failed", retry: true });
  assert.equal(s2.app.calls.events.length, 0);
});

test("herdr: not configured -> 503 (forwarder retries the batch); GET -> 405", async () => {
  const { w, env } = setup();
  assert.equal((await w.fetch(req(batch(ev("n-1"))), { ...env, HERDR_FORWARDER_KEY: "" })).status, 503);
  assert.equal((await w.fetch(req(batch(ev("n-1"))), { ...env, SPACES: "{bad" })).status, 503);
  assert.equal((await w.fetch(req(batch(ev("n-1"))), { ...env, RAFT_APP_CLIENT_ID: undefined })).status, 503);
  assert.equal((await w.fetch(new Request("https://ingress.example/hooks/herdr"), env)).status, 405);
});

test("herdr: logs hold ids and outcomes only (no summary, keys or tokens)", async () => {
  const cap = captureLogs();
  try {
    const { w, env } = setup({ events: [401, 202, 500] });
    await w.fetch(req(batch(ev("l-1"), ev("l-2"), ev("l-3", { space: "nowhere" }))), env);
    await w.fetch(req(batch(ev("l-4")), { key: PREV }), env);
  } finally { cap.restore(); }
  assert.ok(cap.lines.some(l => l.includes("herdr_woken")) && cap.lines.some(l => l.includes("bad_signature")));
  for (const l of cap.lines) for (const bad of ["t1 finished", KEY, PREV, "access-token", "app-client-secret-test"]) assert.ok(!l.includes(bad), bad);
});
