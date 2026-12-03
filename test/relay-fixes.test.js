// Raft push relay: the fixes made in the Python port, and compatibility with what the first Worker stored in KV.
import test from "node:test";
import assert from "node:assert/strict";
import { createHmac, createHash } from "node:crypto";
import { createWorker, deriveSecret } from "../src/index.js";
import { kv, captureLogs } from "./helpers.js";

const MASTER = "m".repeat(64);
const REG_KEY = "reg-key-for-tests-0123456789abcdef";
const A = "11111111-2222-3333-4444-555555555555";
const ORIGIN = "https://relay.example";
// Test vectors written by the first Worker's own deriveSecret()/saveAgent() (MASTER above, agent A, IV 07..07).
const OLD_DERIVE_1 = "7a11c5904e85007e2cbd3bbe3fa409c788ec7cac6d38b99eba83c228f37875ec";
const OLD_BLOB_A = "070707070707070707070707:7bd2985a5066da83d9577a9a912e3ee86587794bdd46a9dfc0572881a26d721e4c1cbd73fc0" +
  "54fdd4a5052e301546305545ebb977b11232e67d41e76eeeaf704b6bbd91f9a89238b288b5cdda12e6a1b2f342de5ef14727" +
  "3217b24a515a4435d4f77fe50386db5a6d239c8748c747c1c3a8581f787b40e8d152fbcd8ce2902ac2a326b686d66372e2ce071";

const env0 = (o = {}) => ({ MASTER_KEY: MASTER, REGISTRATION_KEY_SHA256: createHash("sha256").update(REG_KEY).digest("hex"),
  RAFT_SERVER: "https://raft.example", RAFT_SERVER_ID: "srv-1", RELAY: kv(), ...o });

// Fake Raft agent API + webhooks. `raft` overrides per call: (method, path) -> Response | Error | undefined.
function net({ raft = () => undefined, hook = [] } = {}) {
  const calls = { raft: [], hook: [] };
  const ok = (o, st = 200) => new Response(JSON.stringify(o), { status: st, headers: { "content-type": "application/json" } });
  const fetch = async (url, init) => {
    if (url.startsWith("https://raft.example/")) {
      const path = url.slice("https://raft.example/internal/agent-api".length);
      calls.raft.push({ path, method: init.method, body: init.body ? JSON.parse(init.body) : null });
      const r = raft(init.method, path);
      if (r instanceof Error) throw r;
      if (r) return r;
      if (path === "/context") return ok({ agent: { id: A, name: "GrokA" }, server: { id: "srv-1" } });
      if (path === "/push-webhook" && init.method === "GET") return ok({ url: "x", enabled: true, lastError: null });
      return ok({});
    }
    calls.hook.push({ url, init });
    const r = hook.length ? hook.shift() : 200;
    if (r instanceof Error) throw r;
    return new Response("{}", { status: r });
  };
  return { fetch, calls };
}

let clock = 1_800_000_000_000;
function setup(netOpts) {
  const n = net(netOpts);
  const w = createWorker({ fetch: n.fetch, now: () => clock });
  return { w, calls: n.calls };
}
const reg = (body, q = "") => new Request(ORIGIN + "/raft/register" + q, { method: "POST", body: JSON.stringify(body),
  headers: { authorization: "Bearer tok-a", "x-relay-registration-key": REG_KEY, "content-type": "application/json" } });
const notice = id => JSON.stringify({ schema: "raft-agent-inbox-notice.v1", noticeId: id, recipientAgentId: A, targets: [{ target: "#general" }] });
const sign = (b, s) => "sha256=" + createHmac("sha256", s).update(b).digest("hex");
const push = (b, sig) => new Request(ORIGIN + "/raft/push/" + A, { method: "POST", body: b, headers: { "x-raft-signature-256": sig } });

test("fix: Raft unreachable during registration -> 502 raft_unreachable; unexpected error -> 500 internal_error", async () => {
  for (const failing of ["/context", "PUT", "DELETE"]) {
    const env = env0();
    const { w } = setup({ raft: (m, p) => (p === failing || m === failing ? new TypeError("connect failed") : undefined) });
    const req = failing === "DELETE"
      ? new Request(ORIGIN + "/raft/register", { method: "DELETE", headers: { authorization: "Bearer tok-a", "x-relay-registration-key": REG_KEY } })
      : reg({ webhookUrl: "https://hook.example/x", webhookToken: "t" });
    const r = await w.fetch(req, env);
    assert.equal(r.status, 502, failing);
    assert.deepEqual(await r.json(), { error: "raft_unreachable" });
  }
  const env = env0({ RELAY: { get: async () => { throw new Error("kv exploded"); }, put: async () => {}, delete: async () => {} } });
  const { w } = setup();
  const r = await w.fetch(reg({ webhookUrl: "https://hook.example/x", webhookToken: "t" }), env);
  assert.equal(r.status, 500);
  assert.deepEqual(await r.json(), { error: "internal_error" });
});

test("fix: an update without ?rotate keeps a running previous-secret grace window", async () => {
  const env = env0(); const { w } = setup();
  assert.equal((await w.fetch(reg({ webhookUrl: "https://hook.example/x", webhookToken: "t1" }), env)).status, 200);
  assert.equal((await (await w.fetch(reg({}, "?rotate=1"), env)).json()).generation, 2);
  const upd = await w.fetch(reg({ webhookToken: "t2" }), env); // token change only, same generation
  assert.equal((await upd.json()).generation, 2);
  clock += 5 * 60 * 1000; // inside the 10-minute window
  const b = notice("grace-1");
  assert.equal((await w.fetch(push(b, sign(b, await deriveSecret(MASTER, A, 1))), env)).status, 200);
  clock += 6 * 60 * 1000; // window over
  const b2 = notice("grace-2");
  assert.equal((await w.fetch(push(b2, sign(b2, await deriveSecret(MASTER, A, 1))), env)).status, 401);
});

test("fix: unreadable stored config (MASTER_KEY replaced) -> unknown agent 401, and the agent can register again", async () => {
  const env = env0(); const { w } = setup();
  await w.fetch(reg({ webhookUrl: "https://hook.example/x", webhookToken: "t1" }), env);
  const env2 = { ...env, MASTER_KEY: "n".repeat(64) };
  const b = notice("mk-1");
  const r = await w.fetch(push(b, sign(b, await deriveSecret("n".repeat(64), A, 1))), env2);
  assert.equal(r.status, 401);
  assert.deepEqual(await r.json(), { error: "unknown_agent" });
  env2.RELAY._m.set("agent:" + A, "zz:not-hex"); // garbage too
  assert.equal((await w.fetch(push(b, sign(b, await deriveSecret("n".repeat(64), A, 1))), env2)).status, 401);
  const again = await w.fetch(reg({ webhookUrl: "https://hook.example/x", webhookToken: "t1" }), env2);
  assert.equal(again.status, 200);
  assert.equal((await again.json()).generation, 1);
});

test("fix: Raft accepted the secret but the final status read fails -> registration still succeeds", async () => {
  for (const failure of [new TypeError("reset"), new Response("not json", { status: 500 })]) {
    const env = env0();
    const { w } = setup({ raft: (m, p) => (m === "GET" && p === "/push-webhook" ? failure : undefined) });
    const r = await w.fetch(reg({ webhookUrl: "https://hook.example/x", webhookToken: "t1" }), env);
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.ok, true); assert.equal(j.enabled, null); assert.equal(j.url, ORIGIN + "/raft/push/" + A);
    assert.ok(env.RELAY._m.has("agent:" + A));
  }
});

test("fix: storing the dedup record fails after a successful forward -> still 200", async () => {
  const env = env0({ RELAY: kv({ failPut: k => k.startsWith("seen:") }) });
  const { w, calls } = setup();
  await w.fetch(reg({ webhookUrl: "https://hook.example/x", webhookToken: "t1" }), env);
  const b = notice("dd-1");
  const r = await w.fetch(push(b, sign(b, await deriveSecret(MASTER, A, 1))), env);
  assert.equal(r.status, 200);
  assert.deepEqual(await r.json(), { ok: true, forwarded: true });
  assert.equal(calls.hook.length, 1);
});

test("fix: push URL from PUBLIC_BASE_URL when set, else the request origin; non-https PUBLIC_BASE_URL refused", async () => {
  let env = env0({ PUBLIC_BASE_URL: "https://ingress.example/" });
  let { w, calls } = setup();
  let r = await w.fetch(reg({ webhookUrl: "https://hook.example/x", webhookToken: "t1" }), env);
  assert.equal(r.status, 200);
  assert.equal(calls.raft.find(c => c.method === "PUT").body.url, "https://ingress.example/raft/push/" + A);
  env = env0();
  ({ w, calls } = setup());
  await w.fetch(reg({ webhookUrl: "https://hook.example/x", webhookToken: "t1" }), env);
  assert.equal(calls.raft.find(c => c.method === "PUT").body.url, ORIGIN + "/raft/push/" + A);
  r = await w.fetch(reg({ webhookUrl: "https://hook.example/x", webhookToken: "t1" }), env0({ PUBLIC_BASE_URL: "http://ingress.example" }));
  assert.equal(r.status, 503);
});

test("compat: secrets and KV records written by the first Worker keep working", async () => {
  assert.equal(await deriveSecret(MASTER, A, 1), OLD_DERIVE_1);
  const env = env0(); env.RELAY._m.set("agent:" + A, OLD_BLOB_A);
  const { w, calls } = setup();
  const b = notice("compat-1");
  assert.equal((await w.fetch(push(b, sign(b, OLD_DERIVE_1)), env)).status, 200);
  assert.equal(calls.hook[0].url, "https://hook-a.example/x");
  assert.equal(calls.hook[0].init.headers.authorization, "Bearer hook-token-a");
  // the record is bound to agent A
  const B = "99999999-8888-7777-6666-555555555555";
  env.RELAY._m.set("agent:" + B, OLD_BLOB_A);
  const nb = JSON.stringify({ noticeId: "x", recipientAgentId: B, targets: [{}] });
  const rb = await w.fetch(new Request(ORIGIN + "/raft/push/" + B, { method: "POST", body: nb, headers: { "x-raft-signature-256": sign(nb, await deriveSecret(MASTER, B, 1)) } }), env);
  assert.equal(rb.status, 401);
});

test("relay logs stay free of credentials and secrets on the new error paths", async () => {
  const cap = captureLogs();
  try {
    const { w } = setup({ raft: (m, p) => (m === "PUT" ? new TypeError("down") : undefined) });
    await w.fetch(reg({ webhookUrl: "https://hook.example/x", webhookToken: "hook-secret-token" }), env0());
  } finally { cap.restore(); }
  assert.ok(cap.lines.some(l => l.includes("raft_unreachable")));
  for (const l of cap.lines) for (const bad of ["tok-a", "hook-secret-token", REG_KEY, MASTER]) assert.ok(!l.includes(bad), bad);
});
