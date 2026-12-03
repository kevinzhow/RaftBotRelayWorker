// Feature 2: AWS SNS -> wake Raft agents (POST /hooks/sns).
//
// Every message must carry a valid AWS signature (SignatureVersion 1 = SHA1, 2 = SHA256, RSASSA-PKCS1-v1_5) made
// with the certificate at SigningCertURL, which must be https://sns.<region>.amazonaws.com/....pem. The public key
// is taken from the X.509 certificate with a minimal DER walker and verified with WebCrypto. Only TopicArns in
// SNS_ROUTES are accepted; each route names the SPACES to wake. MessageId is remembered for 7 days only after at
// least one agent was woken; when no agent could be woken the answer is 503 so that SNS retries.

import { json, dec, enc, errName, logId, parseJsonVar, readBody, DEDUP_TTL_S } from "./util.js";
import { resolveSpace, wakeConfig, loadSpaces, WakeConfigError } from "./wake.js";

const MAX_BODY = 256 * 1024;
const MAX_SUMMARY = 1900;
const HTTP_TIMEOUT_MS = 10000;
const CERT_CACHE_MAX = 32;
const SNS_HOST_RE = /^sns\.[a-z0-9-]+\.amazonaws\.com$/;
const TYPES = new Set(["Notification", "SubscriptionConfirmation", "UnsubscribeConfirmation"]);

// --- SNS_ROUTES: {"<TopicArn>": {"targets": ["<space>", ...], "label": "<short name for logs/summaries>"}} ---
let routesMemo = { raw: undefined, map: null };
export function loadRoutes(env) {
  const raw = env.SNS_ROUTES;
  if (routesMemo.raw === raw && routesMemo.map) return routesMemo.map;
  let parsed;
  try { parsed = parseJsonVar(raw); } catch { throw new WakeConfigError("SNS_ROUTES is not valid JSON"); }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new WakeConfigError("SNS_ROUTES is missing");
  const map = new Map();
  for (const [arn0, spec] of Object.entries(parsed)) {
    const arn = String(arn0).trim();
    const targets = spec && Array.isArray(spec.targets) ? spec.targets : null;
    if (!arn || !targets || !targets.every(t => typeof t === "string" && t.trim())) throw new WakeConfigError("SNS_ROUTES entry invalid");
    map.set(arn, { arn, targets: targets.map(t => t.trim().toLowerCase()), label: String(spec.label || arn.split(":").pop()).trim() });
  }
  routesMemo = { raw, map };
  return map;
}

// --- URL checks (same rules as the Python sns_hook.validate_sns_url) ---
export function validSnsUrl(u, requirePem) {
  if (typeof u !== "string" || !u.trim()) return null;
  // Reject userinfo / explicit port / non-https before URL normalisation can hide them.
  const m = u.match(/^https:\/\/([^/?#]*)/i);
  if (!m || m[1].includes("@") || m[1].includes(":")) return null;
  let url;
  try { url = new URL(u); } catch { return null; }
  if (url.protocol !== "https:" || url.username || url.password || url.port) return null;
  if (!SNS_HOST_RE.test(url.hostname) || m[1].toLowerCase() !== url.hostname) return null;
  if (u.slice(m[0].length).split(/[?#]/)[0].includes("..")) return null; // path traversal (before normalisation)
  if (requirePem && !url.pathname.endsWith(".pem")) return null;
  return url;
}

// --- canonical string to sign (AWS; identical to aws-sns-message-validator) ---
export function stringToSign(msg) {
  let keys;
  if (msg.Type === "Notification") keys = msg.Subject ? ["Message", "MessageId", "Subject", "Timestamp", "TopicArn", "Type"] : ["Message", "MessageId", "Timestamp", "TopicArn", "Type"];
  else keys = ["Message", "MessageId", "SubscribeURL", "Timestamp", "Token", "TopicArn", "Type"];
  let s = "";
  for (const k of keys) {
    if (typeof msg[k] !== "string") return null;
    s += `${k}\n${msg[k]}\n`;
  }
  return s;
}

// --- minimal DER walker: SubjectPublicKeyInfo and validity of an X.509 certificate ---
function tlv(b, off) {
  if (off + 2 > b.length) throw new Error("der");
  const tag = b[off];
  let len = b[off + 1], hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 4 || off + 2 + n > b.length) throw new Error("der");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[off + 2 + i];
    hdr += n;
  }
  const start = off + hdr, end = start + len;
  if (end > b.length) throw new Error("der");
  return { tag, start, end, off };
}
function children(b, node) {
  const out = [];
  for (let p = node.start; p < node.end;) { const c = tlv(b, p); out.push(c); p = c.end; }
  return out;
}
function derTime(b, node) {
  const s = String.fromCharCode(...b.subarray(node.start, node.end));
  let m;
  if (node.tag === 0x17 && (m = s.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/))) {
    const y = Number(m[1]); m = [null, String(y >= 50 ? 1900 + y : 2000 + y), ...m.slice(2)];
  } else if (node.tag === 0x18 && (m = s.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/))) {
    // fine
  } else throw new Error("der time");
  return Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
}
export function parseCertificate(der) {
  const cert = tlv(der, 0);
  if (cert.tag !== 0x30 || cert.end !== der.length) throw new Error("der");
  const tbs = children(der, cert)[0];
  if (!tbs || tbs.tag !== 0x30) throw new Error("der");
  const f = children(der, tbs);
  let i = f[0] && f[0].tag === 0xa0 ? 1 : 0; // optional [0] version
  const [serial, , , validity, , spki] = f.slice(i, i + 6);
  if (!serial || serial.tag !== 0x02 || !validity || validity.tag !== 0x30 || !spki || spki.tag !== 0x30) throw new Error("der");
  const [nb, na] = children(der, validity);
  if (!nb || !na) throw new Error("der");
  return { spki: der.slice(spki.off, spki.end), notBefore: derTime(der, nb), notAfter: derTime(der, na) };
}
export function pemToDer(pem) {
  const m = String(pem).match(/-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----/);
  if (!m) throw new Error("pem");
  const bin = atob(m[1].replace(/\s+/g, ""));
  const out = new Uint8Array(bin.length);
  for (let k = 0; k < bin.length; k++) out[k] = bin.charCodeAt(k);
  return out;
}
function b64ToBytes(s) {
  if (typeof s !== "string" || !s || !/^[A-Za-z0-9+/]+={0,2}$/.test(s) || s.length % 4) return null;
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let k = 0; k < bin.length; k++) out[k] = bin.charCodeAt(k);
  return out;
}

// --- CloudWatch alarm summary (same text as the Python parse_cloudwatch_alarm / format_sns_wakeup) ---
const cleanLine = t => t.replace(/[\r\n]/g, " ").split(/\s+/).filter(Boolean).join(" ");
const str = v => (v === undefined || v === null || v === "" || v === false || v === 0 ? "" : String(v));
export function parseCloudwatchAlarm(text) {
  let d;
  try { d = JSON.parse(text); } catch { return null; }
  if (!d || typeof d !== "object" || Array.isArray(d)) return null;
  if (typeof d.AlarmName !== "string" || !d.AlarmName.trim()) return null;
  if (typeof d.NewStateValue !== "string" || !d.NewStateValue.trim()) return null;
  return { alarmName: d.AlarmName.trim(), newState: d.NewStateValue.trim(), oldState: (str(d.OldStateValue) || "UNKNOWN").trim(),
    reason: str(d.NewStateReason).trim(), time: str(d.StateChangeTime).trim(), region: str(d.Region).trim() };
}
export function formatSnsWakeup(route, payload) {
  const text = str(payload.Message);
  const alarm = parseCloudwatchAlarm(text);
  let parts, ref;
  if (alarm) {
    parts = [`[SNS:${route.label}] ${alarm.newState} alarm=${alarm.alarmName}`, `prev=${alarm.oldState}`];
    if (alarm.reason) parts.push(`reason=${alarm.reason}`);
    if (alarm.time) parts.push(`time=${alarm.time}`);
    if (alarm.region) parts.push(`region=${alarm.region}`);
    ref = `sns:${alarm.alarmName}`;
  } else {
    const subject = str(payload.Subject).trim(), ts = str(payload.Timestamp).trim();
    parts = [`[SNS:${route.label}]`];
    if (subject) parts.push(`subject=${subject}`);
    if (text) parts.push(text);
    if (ts) parts.push(`time=${ts}`);
    ref = `sns:${route.label}`;
  }
  let summary = cleanLine(parts.join(" | "));
  const cps = Array.from(summary);
  if (cps.length > MAX_SUMMARY) summary = cps.slice(0, MAX_SUMMARY - 3).join("") + "...";
  return { summary, objectRef: ref };
}

class CertUnavailable extends Error {}

export function createSns(deps) {
  const certCache = new Map(); // url -> { spki, notBefore, notAfter }

  async function defaultCertFetcher(url) {
    let res;
    try { res = await deps.fetch(url, { redirect: "manual", signal: AbortSignal.timeout(HTTP_TIMEOUT_MS) }); }
    catch (e) { throw new CertUnavailable(errName(e)); }
    if (res.status !== 200) throw new CertUnavailable("http_" + res.status);
    return res.text();
  }

  async function certFor(url) {
    let c = certCache.get(url);
    if (c) { certCache.delete(url); certCache.set(url, c); return c; }
    const pem = await (deps.certFetcher || defaultCertFetcher)(url);
    c = parseCertificate(pemToDer(pem)); // a malformed certificate is not cached
    certCache.set(url, c);
    while (certCache.size > CERT_CACHE_MAX) certCache.delete(certCache.keys().next().value);
    return c;
  }

  // "ok" | "invalid" | "cert_unavailable"
  async function verify(msg) {
    if (!TYPES.has(msg.Type)) return "invalid";
    const hash = msg.SignatureVersion === "1" ? "SHA-1" : msg.SignatureVersion === "2" ? "SHA-256" : null;
    if (!hash) return "invalid";
    const plain = stringToSign(msg);
    const sig = b64ToBytes(msg.Signature);
    if (plain === null || !sig) return "invalid";
    let cert;
    try { cert = await certFor(msg.SigningCertURL); }
    catch (e) { return e instanceof CertUnavailable ? "cert_unavailable" : "invalid"; }
    const now = deps.now();
    if (now < cert.notBefore || now > cert.notAfter) return "invalid";
    try {
      const key = await crypto.subtle.importKey("spki", cert.spki, { name: "RSASSA-PKCS1-v1_5", hash }, false, ["verify"]);
      return (await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sig, enc.encode(plain))) ? "ok" : "invalid";
    } catch {
      return "invalid"; // not an RSA key
    }
  }

  async function confirm(url) {
    try {
      const res = await deps.fetch(url, { method: "GET", redirect: "manual", signal: AbortSignal.timeout(HTTP_TIMEOUT_MS) });
      return res.status;
    } catch { return 0; }
  }

  async function handle(request, env, base, log, waker) {
    let routes;
    try { routes = loadRoutes(env); loadSpaces(env); wakeConfig(env); if (!env.RELAY) throw new WakeConfigError("KV"); }
    catch (e) {
      if (!(e instanceof WakeConfigError)) throw e;
      log({ action: "sns_not_configured" });
      return json(503, { ok: false, error: "sns_not_configured" }, base);
    }
    const raw = await readBody(request, MAX_BODY);
    if (!raw) return json(413, { ok: false, error: "body_too_large" }, base);
    let msg;
    try { msg = JSON.parse(dec.decode(raw)); } catch {
      log({ action: "sns_refused", reason: "invalid_json" });
      return json(400, { ok: false, error: "invalid_json" }, base);
    }
    if (!msg || typeof msg !== "object" || Array.isArray(msg)) return json(400, { ok: false, error: "invalid_payload" }, base);
    const certUrl = validSnsUrl(msg.SigningCertURL, true);
    if (!certUrl) {
      log({ action: "sns_refused", reason: "invalid_cert_url" });
      return json(403, { ok: false, error: "invalid_cert_url" }, base);
    }
    const v = await verify(msg);
    if (v === "cert_unavailable") {
      log({ action: "sns_cert_unavailable" });
      return json(503, { ok: false, error: "cert_unavailable" }, base); // AWS hiccup: let SNS retry
    }
    if (v !== "ok") {
      log({ action: "sns_refused", reason: "signature_invalid", messageId: logId(msg.MessageId) });
      return json(403, { ok: false, error: "signature_invalid" }, base);
    }
    const route = routes.get(String(msg.TopicArn || "").trim());
    const messageId = String(msg.MessageId || "").trim();
    const l = { messageId: logId(messageId) };
    if (!route) {
      log({ ...l, action: "sns_refused", reason: "topic_not_allowlisted" });
      return json(403, { ok: false, error: "topic_not_allowlisted" }, base);
    }
    l.topic = logId(route.label);

    if (msg.Type === "SubscriptionConfirmation") {
      const sub = validSnsUrl(msg.SubscribeURL, false);
      if (!sub || sub.hostname !== certUrl.hostname) {
        log({ ...l, action: "sns_refused", reason: "invalid_subscribe_url" });
        return json(403, { ok: false, error: "invalid_subscribe_url" }, base);
      }
      const st = await confirm(msg.SubscribeURL); // the exact URL AWS signed
      if (st < 200 || st >= 300) {
        log({ ...l, action: "sns_subscribe_failed", status: st });
        return json(502, { ok: false, error: "subscribe_confirm_failed" }, base);
      }
      log({ ...l, action: "sns_subscription_confirmed", status: st });
      return json(200, { ok: true, action: "subscription_confirmed", topic: route.label }, base);
    }
    if (msg.Type === "UnsubscribeConfirmation") {
      log({ ...l, action: "sns_unsubscribe_ignored" });
      return json(200, { ok: true, action: "unsubscribe_ignored", topic: route.label }, base);
    }

    const dedupKey = messageId ? "sns:" + messageId : null;
    if (dedupKey && (await env.RELAY.get(dedupKey))) {
      log({ ...l, action: "sns_duplicate" });
      return json(200, { ok: true, action: "duplicate_skipped", message_id: messageId }, base);
    }
    const { summary, objectRef } = formatSnsWakeup(route, msg);
    const delivered = [];
    for (const space of route.targets) {
      const target = resolveSpace(env, space);
      if (!target) { log({ ...l, action: "sns_unknown_space", space: logId(space) }); continue; }
      const externalEventId = `sns:${messageId || "noid"}:${target.space}`.slice(0, 200);
      const r = await waker.wake(env, target, { summary, externalEventId, objectRef });
      log({ ...l, action: r.ok ? "sns_woken" : "sns_wake_failed", space: target.space, eventId: logId(externalEventId), status: r.status, error: r.error || null });
      if (r.ok) delivered.push(target.space);
    }
    if (!delivered.length) return json(503, { ok: false, error: "delivery_failed" }, base);
    if (dedupKey) {
      try { await env.RELAY.put(dedupKey, "1", { expirationTtl: DEDUP_TTL_S }); }
      catch (e) { log({ ...l, action: "dedup_write_failed", error: errName(e) }); }
    }
    return json(200, { ok: true, action: "notified", topic: route.label, message_id: messageId, targets: delivered }, base);
  }

  return { handle, _certCache: certCache };
}
