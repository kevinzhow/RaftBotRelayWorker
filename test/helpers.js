// Test helpers: in-memory KV, a fake Raft App (OAuth + agent-events) and a self-signed X.509 certificate builder.
// No network: every outbound call goes to an injected fake.
import { generateKeyPairSync, sign as nodeSign } from "node:crypto";

export function kv({ failPut = () => false, failGet = () => false } = {}) {
  const m = new Map();
  return {
    get: async k => { if (failGet(k)) throw new Error("kv get down"); return m.get(k) ?? null; },
    put: async (k, v, o) => { if (failPut(k)) throw new Error("kv put down"); m.set(k, v); m.set("ttl:" + k, o && o.expirationTtl); },
    delete: async k => { m.delete(k); },
    _m: m,
  };
}

export const APP_ENV = {
  RAFT_SERVER: "https://raft.example",
  RAFT_SERVER_ID: "srv-1",
  RAFT_SERVER_SLUG: "example-server",
  RAFT_APP_CLIENT_ID: "app-client-id-test",
  RAFT_APP_CLIENT_SECRET: "app-client-secret-test",
  SPACES: JSON.stringify({ spaces: { ops: { agent_name: "OpsAgent" }, dev: { agent_id: "aaaaaaaa-0000-0000-0000-000000000001", agent_name: "DevAgent" }, qa: "QaAgent" } }),
};

// Fake Raft App server. `events` is a queue of statuses (or Errors) for POST /api/oauth/agent-events (default 202).
export function raftApp({ events = [], approved = true, requestStatus = 200, tokenStatus = 200, expiresIn = 3600, serverId = "srv-1", other } = {}) {
  const calls = { requests: [], tokens: [], events: [], other: [] };
  let n = 0;
  const res = (o, st = 200) => new Response(JSON.stringify(o), { status: st, headers: { "content-type": "application/json" } });
  const fetch = async (url, init = {}) => {
    const u = String(url);
    const h = init.headers || {};
    const body = init.body ? JSON.parse(init.body) : null;
    if (u === "https://raft.example/api/oauth/requests/agent") {
      calls.requests.push({ headers: h, body });
      if (requestStatus instanceof Error) throw requestStatus;
      if (requestStatus !== 200) return res({ error: "nope" }, requestStatus);
      return res({ status: approved ? "approved" : "pending", requestId: "req-" + calls.requests.length,
        agent: { id: body.agentId || "agent-of-" + body.agentName, serverId } });
    }
    if (u === "https://raft.example/api/oauth/token") {
      calls.tokens.push({ headers: h, body });
      if (tokenStatus !== 200) return res({ error: "bad" }, tokenStatus);
      return res({ access_token: "access-token-" + ++n, token_type: "Bearer", expires_in: expiresIn });
    }
    if (u === "https://raft.example/api/oauth/agent-events") {
      calls.events.push({ headers: h, body });
      const st = events.length ? events.shift() : 202;
      if (st instanceof Error) throw st;
      return res(st < 300 ? { status: "queued", delivery: "wake", id: "evt-" + calls.events.length } : { error: "x" }, st);
    }
    calls.other.push({ url: u, init });
    if (other) return other(u, init);
    return res({}, 500);
  };
  return { fetch, calls };
}

// --- minimal DER encoder for a self-signed certificate ---
function len(n) {
  if (n < 0x80) return [n];
  const b = [];
  while (n) { b.unshift(n & 0xff); n >>= 8; }
  return [0x80 | b.length, ...b];
}
const tlv = (tag, bytes) => Buffer.from([tag, ...len(bytes.length), ...bytes]);
const seq = (...parts) => tlv(0x30, Buffer.concat(parts));
const set = (...parts) => tlv(0x31, Buffer.concat(parts));
function oid(s) {
  const p = s.split(".").map(Number);
  const out = [40 * p[0] + p[1]];
  for (const v of p.slice(2)) {
    const b = [v & 0x7f];
    for (let x = v >> 7; x; x >>= 7) b.unshift(0x80 | (x & 0x7f));
    out.push(...b);
  }
  return tlv(0x06, Buffer.from(out));
}
const utc = d => tlv(0x17, Buffer.from(d.toISOString().replace(/[-:T]/g, "").slice(2, 14) + "Z"));
const gen = d => tlv(0x18, Buffer.from(d.toISOString().replace(/[-:T]/g, "").slice(0, 14) + "Z"));
const name = cn => seq(set(seq(oid("2.5.4.3"), tlv(0x0c, Buffer.from(cn)))));

export function makeCert({ notBefore = new Date(Date.now() - 86400e3), notAfter = new Date(Date.now() + 30 * 86400e3), generalized = false } = {}) {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const spki = publicKey.export({ type: "spki", format: "der" });
  const alg = seq(oid("1.2.840.113549.1.1.11"), Buffer.from([0x05, 0x00]));
  const t = generalized ? gen : utc;
  const tbs = seq(tlv(0xa0, tlv(0x02, Buffer.from([2]))), tlv(0x02, Buffer.from([0x01, 0x23])), alg, name("sns.example"),
    seq(t(notBefore), t(notAfter)), name("sns.example"), spki);
  const sig = nodeSign("sha256", tbs, privateKey);
  const der = seq(tbs, alg, tlv(0x03, Buffer.concat([Buffer.from([0]), sig])));
  const pem = "-----BEGIN CERTIFICATE-----\n" + der.toString("base64").match(/.{1,64}/g).join("\n") + "\n-----END CERTIFICATE-----\n";
  return { pem, der, spki, privateKey };
}

export function captureLogs() {
  const lines = [], orig = console.log;
  console.log = s => lines.push(String(s));
  return { lines, restore: () => { console.log = orig; } };
}
