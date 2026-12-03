// Feature 1: Raft push relay for external agents (POST /raft/register, DELETE /raft/register,
// POST /raft/push/<agentId>). External contract unchanged since the first Worker; see AGENTS.md.
//
// Raft can push an external agent's inbox notices (schema raft-agent-inbox-notice.v1) to an HTTPS
// URL, signed with X-Raft-Signature-256: sha256=<hex HMAC-SHA256(raw body, push secret)>.
// This Worker receives them and forwards the raw JSON to each agent's own webhook with a Bearer key.
//
// Registration (POST /raft/register) is done by the agent itself:
//   - X-Relay-Registration-Key: the relay's registration key. The Worker stores only its SHA-256
//     (REGISTRATION_KEY_SHA256), so the Worker's configuration never reveals the key.
//   - Authorization: Bearer <the agent's own Raft agent credential>. The Worker asks the fixed
//     RAFT_SERVER who it belongs to (must be an agent on RAFT_SERVER_ID), registers the push webhook
//     for that agent itself, and does not keep the credential.
//   - body {webhookUrl, webhookToken}: where to forward and with which Bearer key. The token is kept
//     in KV encrypted (AES-GCM, key derived from MASTER_KEY) and never returned.
// The push secret is never stored or shown to anyone: it is derived as
// HMAC-SHA256(MASTER_KEY, "raft-push:<agentId>:<generation>").
// Retries are Raft's: forwarding failures answer 503. Never 404/410 (three in a row disable push).

import { enc, dec, hex, hexToBytes, json, timingSafeEqualHex, hmacKey, sha256Hex, verifyHmacHeader, logId, errName, DEDUP_TTL_S } from "./util.js";

const MAX_BODY = 256 * 1024;
const FORWARD_TIMEOUT_MS = 15000;
const PREV_GRACE_S = 600;
const AGENT_ID_RE = /^[A-Za-z0-9-]{8,64}$/;

export async function deriveSecret(masterKey, agentId, gen) {
  return hex(await crypto.subtle.sign("HMAC", await hmacKey(masterKey, "sign"), enc.encode(`raft-push:${agentId}:${gen}`)));
}
export async function verifySignature(secret, raw, header) {
  return verifyHmacHeader(secret, raw, header);
}

// --- encrypted per-agent config in KV (byte-compatible with the first Worker) ---
async function aesKey(env) {
  const raw = await crypto.subtle.sign("HMAC", await hmacKey(env.MASTER_KEY, "sign"), enc.encode("relay-config-encryption"));
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}
async function saveAgent(env, agentId, cfg) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(agentId) }, await aesKey(env), enc.encode(JSON.stringify(cfg)));
  await env.RELAY.put("agent:" + agentId, hex(iv) + ":" + hex(ct));
}
// null when absent or unreadable (e.g. MASTER_KEY replaced): the agent is then unknown and must register again.
async function loadAgent(env, agentId, log) {
  const v = await env.RELAY.get("agent:" + agentId);
  if (!v) return null;
  try {
    const [iv, ct] = v.split(":");
    const ivb = hexToBytes(iv), ctb = hexToBytes(ct);
    if (!ivb || !ctb) throw new TypeError("format");
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: ivb, additionalData: enc.encode(agentId) }, await aesKey(env), ctb);
    const cfg = JSON.parse(dec.decode(pt));
    return cfg && typeof cfg === "object" ? cfg : null;
  } catch (e) {
    log({ action: "agent_config_unreadable", agentId, error: errName(e) });
    return null;
  }
}

function configured(env) {
  return env.MASTER_KEY && env.REGISTRATION_KEY_SHA256 && env.RAFT_SERVER_ID && env.RELAY &&
    env.RAFT_SERVER && /^https:\/\//.test(env.RAFT_SERVER) && (!env.PUBLIC_BASE_URL || /^https:\/\//.test(env.PUBLIC_BASE_URL));
}

class RaftUnreachable extends Error {}

export function createRelay(deps) {
  async function raftCall(env, token, method, path, body, agentId) {
    let res;
    try {
      res = await deps.fetch(env.RAFT_SERVER.replace(/\/$/, "") + "/internal/agent-api" + path, {
        method,
        headers: { authorization: "Bearer " + token, ...(agentId ? { "x-agent-id": agentId } : {}), "x-raft-client": "raft-push-relay",
          ...(body ? { "content-type": "application/json" } : {}) },
        body: body ? JSON.stringify(body) : undefined,
        redirect: "manual",
        signal: AbortSignal.timeout(FORWARD_TIMEOUT_MS),
      });
    } catch (e) {
      throw new RaftUnreachable(errName(e));
    }
    let data = null;
    try { data = await res.json(); } catch {}
    if (data && typeof data === "object" && "ok" in data && "data" in data) data = data.data;
    return { status: res.status, data };
  }

  async function register(request, env, base, log) {
    if (!configured(env)) return json(503, { error: "relay_not_configured" }, base);
    const key = request.headers.get("x-relay-registration-key") || "";
    if (!key || !timingSafeEqualHex(await sha256Hex(key), env.REGISTRATION_KEY_SHA256.toLowerCase())) {
      log({ action: "register_refused", reason: "registration_key" });
      return json(401, { error: "bad_registration_key" }, base);
    }
    const auth = request.headers.get("authorization") || "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    if (!token) return json(401, { error: "missing_agent_credential" }, base);
    try {
      return await registerAuthed(request, env, base, log, token);
    } catch (e) {
      if (!(e instanceof RaftUnreachable)) throw e;
      log({ action: "register_failed", reason: "raft_unreachable", error: e.message });
      return json(502, { error: "raft_unreachable" }, base);
    }
  }

  async function registerAuthed(request, env, base, log, token) {
    const who = await raftCall(env, token, "GET", "/context");
    const agent = (who.data && who.data.agent) || {}, server = (who.data && who.data.server) || {};
    if (who.status !== 200 || typeof agent.id !== "string" || !AGENT_ID_RE.test(agent.id) || server.id !== env.RAFT_SERVER_ID) {
      log({ action: "register_refused", reason: "identity", raftStatus: who.status });
      return json(403, { error: "not_an_agent_of_this_server" }, base);
    }
    const agentId = agent.id;
    const name = typeof agent.name === "string" ? agent.name : null;
    const existing = await loadAgent(env, agentId, log);
    const origin = env.PUBLIC_BASE_URL ? env.PUBLIC_BASE_URL.replace(/\/+$/, "") : new URL(request.url).origin;
    const pushUrl = origin + "/raft/push/" + agentId;

    if (request.method === "DELETE") {
      const del = await raftCall(env, token, "DELETE", "/push-webhook", null, agentId);
      if (del.status >= 300 && del.status !== 404) {
        log({ action: "unregister_failed", agentId, raftStatus: del.status });
        return json(502, { error: "raft_unregister_failed", raftStatus: del.status }, base);
      }
      await env.RELAY.delete("agent:" + agentId);
      log({ action: "unregistered", agentId });
      return json(200, { ok: true, agentId, unregistered: true }, base);
    }

    let body = {};
    try { body = await request.json(); } catch {}
    if (!body || typeof body !== "object") body = {};
    const webhookUrl = body.webhookUrl || (existing && existing.webhookUrl);
    const webhookToken = body.webhookToken || (existing && existing.webhookToken);
    if (typeof webhookUrl !== "string" || !/^https:\/\//.test(webhookUrl) || typeof webhookToken !== "string" || !webhookToken) {
      return json(400, { error: "webhookUrl_https_and_webhookToken_required" }, base);
    }
    const rotate = new URL(request.url).searchParams.get("rotate") === "1";
    const cur = existing ? Number(existing.gen) || 0 : 0;
    const gen = rotate || !existing ? cur + 1 : cur;
    const secret = await deriveSecret(env.MASTER_KEY, agentId, gen);
    const put = await raftCall(env, token, "PUT", "/push-webhook", { url: pushUrl, secret }, agentId);
    if (put.status < 200 || put.status >= 300) {
      log({ action: "register_failed", agentId, raftStatus: put.status });
      return json(502, { error: "raft_register_failed", raftStatus: put.status, raftError: (put.data && (put.data.error || put.data.code)) || null }, base);
    }
    let prevGen = null, prevUntil = 0;
    if (gen !== cur && cur) { prevGen = cur; prevUntil = deps.now() + PREV_GRACE_S * 1000; }
    else if (existing) { prevGen = existing.prevGen ?? null; prevUntil = existing.prevUntil || 0; } // keep a running grace window
    await saveAgent(env, agentId, { name, webhookUrl, webhookToken, gen, prevGen, prevUntil });
    // Raft already holds the new secret: a failing status read must not turn this into an error.
    let d = {};
    try {
      const st = await raftCall(env, token, "GET", "/push-webhook", null, agentId);
      if (st.data && typeof st.data === "object") d = st.data;
    } catch {}
    log({ action: "registered", agentId, name: logId(name), generation: gen, enabled: d.enabled ?? null });
    return json(200, { ok: true, agentId, name, generation: gen, url: d.url ?? pushUrl,
      enabled: d.enabled ?? null, disabledReason: d.disabledReason ?? null, lastError: d.lastError ?? null }, base);
  }

  async function push(request, env, base, log, agentId) {
    if (!configured(env)) return json(503, { error: "relay_not_configured" }, base);
    const raw = new Uint8Array(await request.arrayBuffer());
    if (raw.length > MAX_BODY) return json(413, { error: "too_large" }, base);
    const cfg = agentId && AGENT_ID_RE.test(agentId) ? await loadAgent(env, agentId, log) : null;
    if (!cfg) {
      log({ action: "push_refused", reason: "unknown_agent", agentId: logId(agentId) });
      return json(401, { error: "unknown_agent" }, base);
    }
    const gens = [cfg.gen];
    if (cfg.prevGen && deps.now() < cfg.prevUntil) gens.push(cfg.prevGen);
    let valid = false;
    for (const g of gens) {
      if (await verifySignature(await deriveSecret(env.MASTER_KEY, agentId, g), raw, request.headers.get("x-raft-signature-256"))) { valid = true; break; }
    }
    if (!valid) {
      log({ action: "push_refused", reason: "bad_signature", agentId });
      return json(401, { error: "bad_signature" }, base);
    }

    let notice;
    try { notice = JSON.parse(dec.decode(raw)); } catch { notice = null; }
    if (!notice || typeof notice !== "object" || Array.isArray(notice)) return json(400, { error: "bad_json" }, base);
    if (notice.recipientAgentId && notice.recipientAgentId !== agentId) return json(401, { error: "wrong_recipient" }, base);
    const noticeId = String(notice.noticeId || request.headers.get("x-raft-delivery-id") || "");
    const l = { agentId, noticeId: logId(noticeId), traceId: logId(request.headers.get("x-raft-trace-id")),
      targets: Array.isArray(notice.targets) ? notice.targets.length : null };

    // Nothing pending (e.g. Raft's probe while push is off): acknowledge, do not start a paid run.
    if (!Array.isArray(notice.targets) || notice.targets.length === 0) {
      log({ ...l, action: "skip_empty" });
      return json(200, { ok: true, forwarded: false, reason: "no_targets" }, base);
    }
    const dedupKey = noticeId ? `seen:${agentId}:${noticeId}` : null;
    if (dedupKey && (await env.RELAY.get(dedupKey))) {
      log({ ...l, action: "skip_duplicate" });
      return json(200, { ok: true, forwarded: false, reason: "duplicate" }, base);
    }
    let status = 0, err = null;
    try {
      const res = await deps.fetch(cfg.webhookUrl, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: "Bearer " + cfg.webhookToken,
          "x-raft-delivery-id": noticeId, "x-relay-request-id": base["x-request-id"] },
        body: raw,
        redirect: "manual",
        signal: AbortSignal.timeout(FORWARD_TIMEOUT_MS),
      });
      status = res.status;
    } catch (e) {
      err = errName(e);
    }
    if (status >= 200 && status < 300) {
      // Forwarded already: a failing dedup write must not ask Raft to retry (that would start another paid run).
      if (dedupKey) {
        try { await env.RELAY.put(dedupKey, "1", { expirationTtl: DEDUP_TTL_S }); }
        catch (e) { log({ ...l, action: "dedup_write_failed", error: errName(e) }); }
      }
      log({ ...l, action: "forwarded", status });
      return json(200, { ok: true, forwarded: true }, base);
    }
    // Target failed: ask Raft to retry. Never pass 401/404/410 back (they count against the registration).
    log({ ...l, action: "forward_failed", status, error: err });
    const retryAfter = status === 401 || status === 403 ? "300" : "30";
    return json(503, { ok: false, error: "forward_failed", targetStatus: status || null }, { ...base, "retry-after": retryAfter });
  }

  return { register, push };
}
