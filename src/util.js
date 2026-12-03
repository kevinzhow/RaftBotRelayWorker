// Small helpers shared by the three features. WebCrypto only (runs on Workers and Node 20+).

export const enc = new TextEncoder();
export const dec = new TextDecoder();
export const DEDUP_TTL_S = 7 * 24 * 3600;

export function json(status, obj, extra = {}) {
  return new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json", ...extra } });
}
export const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
export function hexToBytes(h) {
  if (typeof h !== "string" || !/^[0-9a-f]*$/i.test(h) || h.length % 2) return null;
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
}
export function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
export async function hmacKey(secret, usage) {
  return crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, [usage]);
}
export async function sha256Hex(s) {
  return hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
}
// Verifies "sha256=<64 hex>" over `msg` (bytes) with an HMAC-SHA256 key given as text. Constant time (WebCrypto).
export async function verifyHmacHeader(secret, msg, header) {
  if (!secret || typeof header !== "string" || !header.startsWith("sha256=")) return false;
  const sig = hexToBytes(header.slice(7).trim());
  if (!sig || sig.length !== 32) return false;
  return crypto.subtle.verify("HMAC", await hmacKey(secret, "verify"), sig, msg);
}

// Ids that come from requests are logged sanitised and bounded (no log injection, no content).
export function logId(v) {
  if (v === null || v === undefined || v === "") return null;
  return String(v).replace(/[^A-Za-z0-9._:-]/g, "_").slice(0, 128);
}

// Reads at most `max` bytes; null when larger.
export async function readBody(request, max) {
  const len = Number(request.headers.get("content-length") || "0");
  if (len > max) return null;
  const raw = new Uint8Array(await request.arrayBuffer());
  return raw.length > max ? null : raw;
}

export function errName(e) {
  return String((e && e.name) || "Error").slice(0, 64);
}

// JSON vars may be given as text (wrangler [vars] string) or already parsed (wrangler [vars] table).
export function parseJsonVar(v) {
  if (v === undefined || v === null || v === "") return null;
  if (typeof v === "object") return v;
  return JSON.parse(String(v));
}
