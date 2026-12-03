// Shared "wake a Raft agent" module (features 2 and 3): the Raft App flow of the herdr-bridge RaftEventClient.
//
//   1. POST {RAFT_SERVER}/api/oauth/requests/agent   Authorization: Basic base64(client_id:client_secret)
//        {"serverSlug": RAFT_SERVER_SLUG, "scopes": ["agent:event:write"], "agentId"|"agentName": ...}
//      -> 200/201 {"status": "approved", "requestId": ..., "agent": {"id", "serverId"}}
//   2. POST {RAFT_SERVER}/api/oauth/token            Authorization: Basic (same)
//        {"grant_type": "urn:slock:grant-type:agent_request", "request_id": ..., "resource": "urn:raft:server:<serverId>:agent-inbound"}
//      -> 200 {"access_token": ..., "expires_in": ...}
//   3. POST {RAFT_SERVER}/api/oauth/agent-events     Authorization: Bearer <access_token>
//        {"kind": "event", "summary", "externalEventId", "ttlSeconds", "object": {"ref"}}
//      -> 200/202 {"status": "queued", "delivery": "wake", "id": ...}
//
// Tokens are cached in memory per agent (expires_in - 120 s, at least 60 s) and minted again once on a 401.
// Nothing here logs or returns a token, the app secret or the summary.

import { enc, errName, parseJsonVar } from "./util.js";

const HTTP_TIMEOUT_MS = 20000;
const TOKEN_REFRESH_MARGIN_S = 120;
const DEFAULT_TTL_S = 3600;
const USER_AGENT = "raft-ingress-worker/1";

// Raft or the network may recover: the caller (SNS / the herdr forwarder) should retry.
export const transient = status => status === 0 || status === 408 || status === 425 || status === 429 || status >= 500;

export class WakeConfigError extends Error {}

// SPACES: same shape as herdr-bridge spaces.json: {"spaces": {"<space>": "<agent name>" | {"agent_id", "agent_name"}}}
// (the outer "spaces" key is optional). Space names are case-insensitive.
let spacesMemo = { raw: undefined, map: null };
export function loadSpaces(env) {
  const raw = env.SPACES;
  if (spacesMemo.raw === raw && spacesMemo.map) return spacesMemo.map;
  let parsed;
  try { parsed = parseJsonVar(raw); } catch { throw new WakeConfigError("SPACES is not valid JSON"); }
  if (!parsed || typeof parsed !== "object") throw new WakeConfigError("SPACES is missing");
  const spaces = parsed.spaces && typeof parsed.spaces === "object" ? parsed.spaces : parsed;
  const map = new Map();
  for (const [space, spec] of Object.entries(spaces)) {
    const key = String(space).trim().toLowerCase();
    if (!key) continue;
    if (typeof spec === "string" && spec.trim()) map.set(key, { space: key, agentId: null, agentName: spec.trim() });
    else if (spec && typeof spec === "object" && (spec.agent_id || spec.agent_name)) {
      map.set(key, { space: key, agentId: spec.agent_id ? String(spec.agent_id) : null, agentName: spec.agent_name ? String(spec.agent_name) : null });
    }
  }
  spacesMemo = { raw, map };
  return map;
}
export function resolveSpace(env, space) {
  return typeof space === "string" ? loadSpaces(env).get(space.trim().toLowerCase()) || null : null;
}

export function wakeConfig(env) {
  const server = typeof env.RAFT_SERVER === "string" ? env.RAFT_SERVER.replace(/\/+$/, "") : "";
  if (!/^https:\/\//.test(server)) throw new WakeConfigError("RAFT_SERVER must be https");
  if (!env.RAFT_SERVER_SLUG) throw new WakeConfigError("RAFT_SERVER_SLUG missing");
  if (!env.RAFT_APP_CLIENT_ID || !env.RAFT_APP_CLIENT_SECRET) throw new WakeConfigError("Raft App credentials missing");
  const ttl = Number(env.WAKE_TTL_SECONDS || DEFAULT_TTL_S);
  return { server, slug: String(env.RAFT_SERVER_SLUG), serverId: env.RAFT_SERVER_ID ? String(env.RAFT_SERVER_ID) : "",
    clientId: String(env.RAFT_APP_CLIENT_ID), clientSecret: String(env.RAFT_APP_CLIENT_SECRET),
    ttl: Number.isFinite(ttl) && ttl > 0 ? Math.floor(ttl) : DEFAULT_TTL_S };
}

class MintError extends Error {
  constructor(step, status) { super(step); this.step = step; this.status = status; }
}

export function createWaker(deps) {
  const cache = new Map(); // targetKey -> { token, expiresAt (ms), clientId }

  async function postJson(cfg, path, auth, payload) {
    let res;
    try {
      res = await deps.fetch(cfg.server + path, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json", "user-agent": USER_AGENT, authorization: auth },
        body: JSON.stringify(payload),
        redirect: "manual",
        signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
      });
    } catch (e) {
      return { status: 0, data: {}, error: errName(e) };
    }
    let data = {};
    try { data = await res.json(); } catch {}
    return { status: res.status, data: data && typeof data === "object" ? data : {} };
  }

  const basic = cfg => "Basic " + btoa(String.fromCharCode(...enc.encode(`${cfg.clientId}:${cfg.clientSecret}`)));
  const targetKey = t => t.agentId || t.agentName || t.space;

  async function mint(cfg, target) {
    const req = { serverSlug: cfg.slug, scopes: ["agent:event:write"] };
    if (target.agentId) req.agentId = target.agentId;
    else if (target.agentName) req.agentName = target.agentName;
    else throw new MintError("no_agent", 0);
    const r1 = await postJson(cfg, "/api/oauth/requests/agent", basic(cfg), req);
    if (!(r1.status === 200 || r1.status === 201) || r1.data.status !== "approved" || !r1.data.requestId) {
      // A non-approved request is not retried: every retry would file one more access request.
      throw new MintError("agent_request", r1.status === 200 || r1.status === 201 ? 403 : r1.status);
    }
    const agent = (r1.data.agent && typeof r1.data.agent === "object") ? r1.data.agent : {};
    const serverId = String(agent.serverId || cfg.serverId || "");
    const r2 = await postJson(cfg, "/api/oauth/token", basic(cfg), {
      grant_type: "urn:slock:grant-type:agent_request",
      request_id: String(r1.data.requestId),
      resource: `urn:raft:server:${serverId}:agent-inbound`,
    });
    if (r2.status !== 200 || typeof r2.data.access_token !== "string") throw new MintError("token_exchange", r2.status === 200 ? 502 : r2.status);
    const expiresIn = Number(r2.data.expires_in) || 3600;
    return { token: r2.data.access_token, expiresAt: deps.now() + Math.max(60, expiresIn - TOKEN_REFRESH_MARGIN_S) * 1000, clientId: cfg.clientId };
  }

  async function getToken(cfg, target, force) {
    const k = targetKey(target);
    const c = cache.get(k);
    if (!force && c && c.clientId === cfg.clientId && deps.now() < c.expiresAt) return c.token;
    const fresh = await mint(cfg, target);
    cache.set(k, fresh);
    return fresh.token;
  }

  // Returns { ok, status, retry, error?, delivery? }. Never throws for Raft/network problems.
  async function wake(env, target, { summary, externalEventId, objectRef }) {
    const cfg = wakeConfig(env);
    const payload = { kind: "event", summary, externalEventId, ttlSeconds: cfg.ttl, object: { ref: objectRef } };
    let refreshed = false;
    for (;;) {
      let token;
      try { token = await getToken(cfg, target, refreshed); }
      catch (e) {
        if (!(e instanceof MintError)) throw e;
        return { ok: false, status: e.status, retry: transient(e.status), error: "token_" + e.step };
      }
      const r = await postJson(cfg, "/api/oauth/agent-events", "Bearer " + token, payload);
      if (r.status >= 200 && r.status < 300) {
        return { ok: true, status: r.status, retry: false, delivery: typeof r.data.delivery === "string" ? r.data.delivery : null };
      }
      if (r.status === 401 && !refreshed) { refreshed = true; continue; } // token revoked or expired early: mint once more
      if (r.status === 401) cache.delete(targetKey(target));
      return { ok: false, status: r.status, retry: transient(r.status), error: r.error ? "network" : "raft_rejected" };
    }
  }

  return { wake, _cache: cache };
}
