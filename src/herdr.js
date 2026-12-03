// Feature 3: herdr terminal events from local forwarders (POST /hooks/herdr). Contract version 1: docs/herdr-forwarder-contract.md.
//
// Authentication: X-Herdr-Signature-256 = sha256=<hex HMAC-SHA256(HERDR_FORWARDER_KEY, timestamp + "." + raw body)>,
// X-Herdr-Timestamp within 300 s of now. HERDR_FORWARDER_KEY_PREVIOUS (optional) is accepted too, for rotation.
// Each event is resolved through SPACES, de-duplicated on external_event_id (7 days, written only after Raft
// accepted the event) and delivered with the shared wake module. The answer is 200 with one result per event
// whenever the request is authentic and well-formed.

import { json, dec, enc, errName, logId, readBody, verifyHmacHeader, DEDUP_TTL_S } from "./util.js";
import { resolveSpace, wakeConfig, loadSpaces, WakeConfigError } from "./wake.js";

const MAX_BODY = 512 * 1024;
const MAX_EVENTS = 50;
const WINDOW_S = 300;
const cp = s => Array.from(s).length; // the forwarder counts characters (code points), not UTF-16 units

function checkEvent(e) {
  if (!e || typeof e !== "object" || Array.isArray(e)) return "not_an_object";
  const id = e.external_event_id;
  if (typeof id !== "string" || !id || cp(id) > 200) return "bad_external_event_id";
  if (typeof e.space !== "string" || !e.space.trim()) return "bad_space";
  if (typeof e.summary !== "string" || !e.summary.trim() || cp(e.summary) > 2000) return "bad_summary";
  if (typeof e.object_ref !== "string" || !e.object_ref || cp(e.object_ref) > 200) return "bad_object_ref";
  return null;
}

export function createHerdr(deps) {
  async function handle(request, env, base, log, waker) {
    const keys = [env.HERDR_FORWARDER_KEY, env.HERDR_FORWARDER_KEY_PREVIOUS].map(k => (typeof k === "string" ? k.trim() : "")).filter(Boolean);
    try { if (!keys.length || !env.RELAY) throw new WakeConfigError("herdr"); loadSpaces(env); wakeConfig(env); }
    catch (e) {
      if (!(e instanceof WakeConfigError)) throw e;
      log({ action: "herdr_not_configured" });
      return json(503, { error: "herdr_not_configured" }, base); // the forwarder retries the batch
    }
    const raw = await readBody(request, MAX_BODY);
    if (!raw) return json(413, { error: "too_large" }, base);
    const forwarder = logId(request.headers.get("x-herdr-forwarder"));
    const ts = (request.headers.get("x-herdr-timestamp") || "").trim();
    const sig = request.headers.get("x-herdr-signature-256");
    let valid = false;
    if (/^\d{1,12}$/.test(ts)) {
      const prefix = enc.encode(ts + ".");
      const msg = new Uint8Array(prefix.length + raw.length);
      msg.set(prefix); msg.set(raw, prefix.length);
      for (const k of keys) if (await verifyHmacHeader(k, msg, sig)) { valid = true; break; }
    }
    if (!valid) {
      log({ action: "herdr_refused", reason: "bad_signature", forwarder });
      return json(401, { error: "bad_signature" }, base);
    }
    if (Math.abs(deps.now() / 1000 - Number(ts)) > WINDOW_S) {
      log({ action: "herdr_refused", reason: "stale_timestamp", forwarder });
      return json(401, { error: "stale_timestamp" }, base);
    }
    let body;
    try { body = JSON.parse(dec.decode(raw)); } catch { body = null; }
    if (!body || typeof body !== "object" || Array.isArray(body) || body.v !== 1 || !Array.isArray(body.events) ||
        body.events.length < 1 || body.events.length > MAX_EVENTS) {
      log({ action: "herdr_refused", reason: "malformed", forwarder });
      return json(400, { error: "malformed" }, base);
    }

    const results = [];
    const inBatch = new Map(); // external_event_id -> status already reached in this batch
    for (const e of body.events) {
      const id = e && typeof e === "object" && typeof e.external_event_id === "string" ? e.external_event_id : null;
      const out = s => { results.push(s); if (id !== null && !inBatch.has(id)) inBatch.set(id, s.status); };
      const l = { forwarder, eventId: logId(id), machine: logId(e && e.machine), transition: logId(e && e.transition) };
      const bad = checkEvent(e);
      if (bad) {
        log({ ...l, action: "herdr_event_invalid", reason: bad });
        out({ external_event_id: id, status: "failed", retry: false, error: bad });
        continue;
      }
      if (inBatch.get(id) === "delivered" || inBatch.get(id) === "duplicate") {
        out({ external_event_id: id, status: "duplicate", retry: false });
        continue;
      }
      const target = resolveSpace(env, e.space);
      if (!target) {
        log({ ...l, action: "herdr_unknown_space", space: logId(e.space) });
        out({ external_event_id: id, status: "unknown_space", retry: false });
        continue;
      }
      const dedupKey = "herdr:" + id;
      let seen;
      try { seen = await env.RELAY.get(dedupKey); }
      catch (err) {
        log({ ...l, action: "herdr_dedup_read_failed", error: errName(err) });
        out({ external_event_id: id, status: "failed", retry: true });
        continue;
      }
      if (seen) {
        log({ ...l, action: "herdr_duplicate", space: target.space });
        out({ external_event_id: id, status: "duplicate", retry: false });
        continue;
      }
      const r = await waker.wake(env, target, { summary: e.summary, externalEventId: id, objectRef: e.object_ref });
      if (r.ok) {
        try { await env.RELAY.put(dedupKey, "1", { expirationTtl: DEDUP_TTL_S }); }
        catch (err) { log({ ...l, action: "dedup_write_failed", error: errName(err) }); }
        log({ ...l, action: "herdr_woken", space: target.space, status: r.status });
        out({ external_event_id: id, status: "delivered", retry: false });
      } else {
        log({ ...l, action: "herdr_wake_failed", space: target.space, status: r.status, error: r.error || null });
        out({ external_event_id: id, status: "failed", retry: r.retry });
      }
    }
    return json(200, { v: 1, results }, base);
  }
  return { handle };
}
