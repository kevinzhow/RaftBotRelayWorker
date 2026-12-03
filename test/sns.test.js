// /hooks/sns: AWS signature verification (v1 SHA1, v2 SHA256), topic allow-list, subscription confirmation,
// CloudWatch alarm -> wake, dedup after delivery, 503 when nobody could be woken.
import test from "node:test";
import assert from "node:assert/strict";
import { sign as nodeSign, X509Certificate } from "node:crypto";
import { createWorker } from "../src/index.js";
import { parseCertificate, pemToDer, stringToSign, formatSnsWakeup } from "../src/sns.js";
import { kv, APP_ENV, raftApp, makeCert, captureLogs } from "./helpers.js";

// Placeholder topic (123456789012 is AWS's documentation account id).
const TOPIC = "arn:aws:sns:us-east-1:123456789012:example-alerts";
const OTHER_TOPIC = "arn:aws:sns:us-east-1:123456789012:not-routed";
const CERT_URL = "https://sns.us-east-1.amazonaws.com/SimpleNotificationService-0123456789abcdef.pem";
const SUB_URL = "https://sns.us-east-1.amazonaws.com/?Action=ConfirmSubscription&TopicArn=" + TOPIC + "&Token=tok";
const ROUTES = { [TOPIC]: { targets: ["ops", "QA"], label: "example-alerts" } };
const CERT = makeCert();

function setup({ events, certs = { [CERT_URL]: CERT.pem }, routes = ROUTES, subscribeStatus = 200, env: extra = {} } = {}) {
  const fetched = [], confirmed = [];
  const app = raftApp({ events, other: async (url, init) => { confirmed.push({ url, init }); return new Response("<ok/>", { status: subscribeStatus }); } });
  const w = createWorker({
    fetch: app.fetch,
    certFetcher: async url => { fetched.push(url); if (certs[url] instanceof Error) throw certs[url]; if (!certs[url]) throw new Error("unexpected cert url"); return certs[url]; },
  });
  const env = { ...APP_ENV, RELAY: kv(), SNS_ROUTES: JSON.stringify(routes), ...extra };
  return { w, env, app, fetched, confirmed };
}
function signMsg(m, version = "2", key = CERT.privateKey) {
  const msg = { SigningCertURL: CERT_URL, ...m, SignatureVersion: version };
  msg.Signature = nodeSign(version === "1" ? "sha1" : "sha256", Buffer.from(stringToSign(msg)), key).toString("base64");
  return msg;
}
const alarm = (id, { state = "ALARM", version = "2", topic = TOPIC } = {}) => signMsg({
  Type: "Notification", MessageId: id, TopicArn: topic, Subject: `${state}: "example-low-success" in US East`,
  Message: JSON.stringify({ AlarmName: "example-low-success", AWSAccountId: "123456789012", NewStateValue: state,
    NewStateReason: "Threshold crossed:\n1 datapoint [0.5] < 0.9", StateChangeTime: "2026-12-01T09:00:00.000+0000",
    Region: "US East (N. Virginia)", OldStateValue: state === "OK" ? "ALARM" : "OK" }),
  Timestamp: "2026-12-01T09:00:01.000Z", UnsubscribeURL: "https://sns.us-east-1.amazonaws.com/?Action=Unsubscribe",
}, version);
const post = (body, ct = "text/plain; charset=UTF-8") => new Request("https://ingress.example/hooks/sns",
  { method: "POST", body: typeof body === "string" ? body : JSON.stringify(body), headers: { "content-type": ct } });

test("sns: the test certificate is a real X.509 and the DER walker extracts its key and validity", () => {
  const x = new X509Certificate(CERT.pem);
  const c = parseCertificate(pemToDer(CERT.pem));
  assert.deepEqual(Buffer.from(c.spki), CERT.spki);
  assert.equal(c.notAfter, Date.parse(x.validTo));
  const g = makeCert({ generalized: true, notAfter: new Date("2060-01-01T00:00:00Z") });
  assert.equal(parseCertificate(pemToDer(g.pem)).notAfter, Date.parse("2060-01-01T00:00:00Z"));
  assert.throws(() => parseCertificate(new Uint8Array([0x30, 0x05, 0x02])));
});

for (const version of ["1", "2"]) {
  test(`sns: valid SignatureVersion ${version} CloudWatch alarm -> wakes every routed agent -> 200, dedup written`, async () => {
    const { w, env, app } = setup();
    const r = await w.fetch(post(alarm("mid-v" + version, { version })), env);
    assert.equal(r.status, 200);
    assert.deepEqual(await r.json(), { ok: true, action: "notified", topic: "example-alerts", message_id: "mid-v" + version, targets: ["ops", "qa"] });
    assert.equal(app.calls.events.length, 2);
    assert.deepEqual(app.calls.events[0].body, { kind: "event",
      summary: "[SNS:example-alerts] ALARM alarm=example-low-success | prev=OK | reason=Threshold crossed: 1 datapoint [0.5] < 0.9 | time=2026-12-01T09:00:00.000+0000 | region=US East (N. Virginia)",
      externalEventId: `sns:mid-v${version}:ops`, ttlSeconds: 3600, object: { ref: "sns:example-low-success" } });
    assert.equal(app.calls.events[1].body.externalEventId, `sns:mid-v${version}:qa`);
    assert.equal(env.RELAY._m.get("sns:mid-v" + version), "1");
    assert.equal(env.RELAY._m.get("ttl:sns:mid-v" + version), 7 * 24 * 3600);
  });
}

test("sns: tampered message, wrong key, bad base64, unknown version or type -> 403, nobody woken", async () => {
  const { w, env, app } = setup();
  const tampered = alarm("t-1"); tampered.Message = tampered.Message.replace("ALARM", "OK");
  const other = makeCert();
  const cases = [
    tampered,
    signMsg({ ...alarm("t-2"), Signature: undefined }, "2", other.privateKey),
    { ...alarm("t-3"), Signature: "***" },
    { ...alarm("t-4"), SignatureVersion: "3" },
    { ...alarm("t-5"), Type: "Bogus" },
    { ...alarm("t-6"), Signature: undefined },
  ];
  for (const c of cases) {
    const r = await w.fetch(post(c), env);
    assert.equal(r.status, 403);
    assert.equal((await r.json()).error, "signature_invalid");
  }
  assert.equal(app.calls.events.length, 0);
});

test("sns: SigningCertURL not https://sns.<region>.amazonaws.com/...pem -> 403 before any certificate fetch", async () => {
  const { w, env, fetched, app } = setup();
  for (const u of ["https://sns.us-east-1.amazonaws.com.evil.example/x.pem", "http://sns.us-east-1.amazonaws.com/x.pem",
    "https://user@sns.us-east-1.amazonaws.com/x.pem", "https://sns.us-east-1.amazonaws.com:8443/x.pem",
    "https://sns.us-east-1.amazonaws.com/x.txt", "https://evil.example/sns.us-east-1.amazonaws.com/x.pem",
    "https://sns.us-east-1.amazonaws.com/a/../x.pem", "https://s3.amazonaws.com/x.pem", "", null]) {
    const r = await w.fetch(post(signMsg({ ...alarm("u-1"), SigningCertURL: u })), env);
    assert.equal(r.status, 403, String(u));
    assert.equal((await r.json()).error, "invalid_cert_url");
  }
  assert.equal(fetched.length, 0); assert.equal(app.calls.events.length, 0);
});

test("sns: expired certificate -> 403; certificate fetch failure -> 503 (SNS retries); PEM cached per URL", async () => {
  const old = makeCert({ notBefore: new Date("2020-01-01T00:00:00Z"), notAfter: new Date("2021-01-01T00:00:00Z") });
  let s = setup({ certs: { [CERT_URL]: old.pem } });
  assert.equal((await s.w.fetch(post(signMsg(alarm("x-1"), "2", old.privateKey)), s.env)).status, 403);
  s = setup({ certs: { [CERT_URL]: new Error("boom") } });
  // an injected fetcher throwing a plain Error means "not a certificate": 403
  assert.equal((await s.w.fetch(post(alarm("x-2")), s.env)).status, 403);
  // the default fetcher (no injection): network failure -> 503, then a good fetch, then the cache
  let certCalls = 0, mode = "down";
  const app = raftApp({ other: async url => {
    certCalls++;
    if (mode === "down") throw new TypeError("fetch failed");
    return new Response(CERT.pem, { status: 200 });
  } });
  const w = createWorker({ fetch: app.fetch });
  const env = { ...APP_ENV, RELAY: kv(), SNS_ROUTES: JSON.stringify(ROUTES) };
  const r = await w.fetch(post(alarm("x-3")), env);
  assert.equal(r.status, 503); assert.equal((await r.json()).error, "cert_unavailable");
  mode = "up";
  assert.equal((await w.fetch(post(alarm("x-3")), env)).status, 200);
  assert.equal((await w.fetch(post(alarm("x-4")), env)).status, 200);
  assert.equal(certCalls, 2);
});

test("sns: signed message for a topic not in SNS_ROUTES -> 403, nothing confirmed or woken", async () => {
  const { w, env, app, confirmed } = setup();
  let r = await w.fetch(post(alarm("o-1", { topic: OTHER_TOPIC })), env);
  assert.equal(r.status, 403); assert.equal((await r.json()).error, "topic_not_allowlisted");
  r = await w.fetch(post(signMsg({ Type: "SubscriptionConfirmation", MessageId: "o-2", TopicArn: OTHER_TOPIC, Token: "tok",
    Message: "confirm", SubscribeURL: SUB_URL, Timestamp: "2026-12-01T09:00:00Z" })), env);
  assert.equal(r.status, 403);
  assert.equal(confirmed.length, 0); assert.equal(app.calls.events.length, 0);
});

test("sns: SubscriptionConfirmation for an allowed topic -> GET SubscribeURL on the same SNS host -> 200", async () => {
  const sub = (url, id) => signMsg({ Type: "SubscriptionConfirmation", MessageId: id, TopicArn: TOPIC, Token: "tok",
    Message: "You have chosen to subscribe", SubscribeURL: url, Timestamp: "2026-12-01T09:00:00Z" }, "1");
  let { w, env, confirmed, app } = setup();
  let r = await w.fetch(post(sub(SUB_URL, "s-1")), env);
  assert.equal(r.status, 200);
  assert.deepEqual(await r.json(), { ok: true, action: "subscription_confirmed", topic: "example-alerts" });
  assert.equal(confirmed.length, 1);
  assert.equal(confirmed[0].url, SUB_URL);
  assert.equal(confirmed[0].init.method, "GET"); assert.equal(confirmed[0].init.redirect, "manual");
  for (const bad of ["https://sns.eu-west-1.amazonaws.com/?Action=ConfirmSubscription", "https://evil.example/?Action=ConfirmSubscription", "http://sns.us-east-1.amazonaws.com/?x"]) {
    r = await w.fetch(post(sub(bad, "s-2")), env);
    assert.equal(r.status, 403); assert.equal((await r.json()).error, "invalid_subscribe_url");
  }
  assert.equal(confirmed.length, 1);
  ({ w, env, confirmed } = setup({ subscribeStatus: 302 }));
  assert.equal((await w.fetch(post(sub(SUB_URL, "s-3")), env)).status, 502);
  // unsubscribe confirmations are acknowledged and ignored
  r = await w.fetch(post(signMsg({ Type: "UnsubscribeConfirmation", MessageId: "s-4", TopicArn: TOPIC, Token: "tok",
    Message: "bye", SubscribeURL: SUB_URL, Timestamp: "2026-12-01T09:00:00Z" })), env);
  assert.equal(r.status, 200);
  assert.equal(app.calls.events.length, 0);
});

test("sns: duplicate MessageId -> 200 duplicate_skipped, no second wake", async () => {
  const { w, env, app } = setup();
  const m = alarm("dup-1");
  assert.equal((await w.fetch(post(m), env)).status, 200);
  const r = await w.fetch(post(m), env);
  assert.equal(r.status, 200);
  assert.deepEqual(await r.json(), { ok: true, action: "duplicate_skipped", message_id: "dup-1" });
  assert.equal(app.calls.events.length, 2); // ops + qa, once
});

test("sns: every target fails -> 503 and no dedup; the SNS retry then wakes once; one target suffices for 200", async () => {
  const { w, env, app } = setup({ events: [500, 500, 500, 500] }); // ops+qa, each 500 (no in-request retry)
  const m = alarm("fail-1");
  let r = await w.fetch(post(m), env);
  assert.equal(r.status, 503); assert.deepEqual(await r.json(), { ok: false, error: "delivery_failed" });
  assert.equal(env.RELAY._m.has("sns:fail-1"), false);
  r = await w.fetch(post(m), env); // second attempt also fails
  assert.equal(r.status, 503);
  r = await w.fetch(post(m), env); // Raft back
  assert.equal(r.status, 200);
  assert.equal(env.RELAY._m.get("sns:fail-1"), "1");
  const s = setup({ events: [503, 202] });
  r = await s.w.fetch(post(alarm("partial-1")), s.env);
  assert.equal(r.status, 200); assert.deepEqual((await r.json()).targets, ["qa"]);
  // routes naming only unknown spaces: nobody woken -> 503
  const u = setup({ routes: { [TOPIC]: { targets: ["nobody"] } } });
  assert.equal((await u.w.fetch(post(alarm("u-9")), u.env)).status, 503);
  assert.equal(app.calls.events.length, 6);
});

test("sns: malformed body -> 400, oversized -> 413, GET -> 405, missing config -> 503", async () => {
  const { w, env, app } = setup();
  assert.equal((await w.fetch(post("{not json"), env)).status, 400);
  assert.equal((await w.fetch(post("[1,2]"), env)).status, 400);
  assert.equal((await w.fetch(post("x".repeat(256 * 1024 + 1)), env)).status, 413);
  assert.equal((await w.fetch(new Request("https://ingress.example/hooks/sns"), env)).status, 405);
  assert.equal((await w.fetch(post(alarm("c-1")), { ...env, SNS_ROUTES: "{broken" })).status, 503);
  assert.equal((await w.fetch(post(alarm("c-2")), { ...env, RAFT_APP_CLIENT_SECRET: "" })).status, 503);
  assert.equal(app.calls.events.length, 0);
});

test("sns: summaries for non-alarm messages and truncation match the Python formatter", () => {
  const route = { label: "example-alerts" };
  assert.deepEqual(formatSnsWakeup(route, { Subject: " Hello ", Message: "line one\nline  two", Timestamp: "2026-12-01T00:00:00Z" }),
    { summary: "[SNS:example-alerts] | subject=Hello | line one line two | time=2026-12-01T00:00:00Z", objectRef: "sns:example-alerts" });
  const long = formatSnsWakeup(route, { Message: "é".repeat(3000) }).summary;
  assert.equal(Array.from(long).length, 1900); assert.ok(long.endsWith("..."));
  const minimal = formatSnsWakeup(route, { Message: JSON.stringify({ AlarmName: "a", NewStateValue: "OK" }) });
  assert.deepEqual(minimal, { summary: "[SNS:example-alerts] OK alarm=a | prev=UNKNOWN", objectRef: "sns:a" });
});

test("sns: logs hold ids and outcomes only (no summary, alarm text, token or app secret)", async () => {
  const cap = captureLogs();
  try {
    const { w, env } = setup({ events: [401, 202] });
    await w.fetch(post(alarm("log-1")), env);
  } finally { cap.restore(); }
  assert.ok(cap.lines.some(l => l.includes("sns_woken")));
  for (const l of cap.lines) for (const bad of ["Threshold", "example-low-success", "access-token", "app-client-secret-test", "123456789012"]) assert.ok(!l.includes(bad), bad + " in " + l);
});
