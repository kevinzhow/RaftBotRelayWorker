# AGENTS.md — Raft external-ingress Worker

This file is written for AI agents (and humans) who need to **deploy**, **configure**, **register with**, or
**change** this Cloudflare Worker. Read it fully before acting.

## What this is

One Cloudflare Worker that receives everything that should reach Raft agents from outside:

```
1. Raft ──signed inbox notice──▶ /raft/push/<agentId> ──raw JSON + Bearer──▶ the agent's own webhook (e.g. Grokbot)
2. AWS SNS ──signed message───▶ /hooks/sns ──────────┐
3. herdr forwarder ──HMAC─────▶ /hooks/herdr ────────┴─▶ wake module ──Raft App──▶ POST /api/oauth/agent-events
```

| Feature | Route | Source code |
|---|---|---|
| Raft push relay for external agents | `POST`/`DELETE /raft/register`, `POST /raft/push/<agentId>` | `src/relay.js` |
| AWS SNS (CloudWatch alarms) → wake agents | `POST /hooks/sns` | `src/sns.js` |
| herdr terminal events from local forwarders → wake agents | `POST /hooks/herdr` | `src/herdr.js`, contract in [docs/herdr-forwarder-contract.md](docs/herdr-forwarder-contract.md) |
| Waking an agent (shared by SNS and herdr) | — | `src/wake.js` |
| Routing, 405 for everything else, 500 on unexpected errors | — | `src/index.js` |

Any other path or method answers **405** (never 404/410). Logs (`wrangler tail`) are one JSON line per decision with
ids and outcomes only.

## Configuration

| Name | Kind | Used by | Meaning |
|---|---|---|---|
| `RELAY` | KV binding | all | relay agent configs (encrypted), dedup records (`seen:…`, `sns:…`, `herdr:…`, 7 days) |
| `RAFT_SERVER` | var | all | Raft API base, `https://` only (e.g. `https://api.raft.build`). Never taken from a caller. |
| `RAFT_SERVER_ID` | var | relay, wake | relay: only agents of this server may register; wake: server id if the access request does not return one |
| `RAFT_SERVER_SLUG` | var | wake | `serverSlug` of the Raft App access request |
| `PUBLIC_BASE_URL` | var, optional | relay | origin used in push URLs (`https://` only); default: the request's origin |
| `SPACES` | var (JSON) | wake | `{"spaces": {"<space>": {"agent_id"?, "agent_name"?} or "<agent name>"}}` — same shape as herdr-bridge `spaces.json`; case-insensitive |
| `SNS_ROUTES` | var (JSON) | SNS | `{"<TopicArn>": {"targets": ["<space>", …], "label": "<short name>"}}` — allow-list + routing |
| `WAKE_TTL_SECONDS` | var, optional | wake | `ttlSeconds` of woken events (default 3600) |
| `MASTER_KEY` | secret | relay | derives push secrets and the KV encryption key |
| `REGISTRATION_KEY_SHA256` | secret | relay | SHA-256 (hex) of the relay registration key |
| `RAFT_APP_CLIENT_ID` | secret | wake | Raft App client id (the herdr-bridge App) |
| `RAFT_APP_CLIENT_SECRET` | secret | wake | Raft App client secret |
| `HERDR_FORWARDER_KEY` | secret | herdr | 64 lowercase hex chars, shared with the forwarders |
| `HERDR_FORWARDER_KEY_PREVIOUS` | secret, optional | herdr | previous forwarder key, accepted during rotation |

Each feature checks only its own configuration: a missing piece makes that feature answer `503 …_not_configured`
and leaves the others working.

## Deploy (Cloudflare account owner)

Requirements: Node 20+, `wrangler` 4.x, a Cloudflare API token with **Workers Scripts: Edit** and
**Workers KV Storage: Edit** (or `wrangler login`).

```sh
npm i -g wrangler
export CLOUDFLARE_API_TOKEN=...            # from a file or secret store, never typed into chat or committed
export CLOUDFLARE_ACCOUNT_ID=...

wrangler kv namespace create RELAY         # first deployment only: put the returned id into wrangler.toml
# edit wrangler.toml: RAFT_SERVER_ID (`raft auth whoami` -> server.id), RAFT_SERVER_SLUG, SPACES, SNS_ROUTES

# Relay secrets (first deployment only; an existing relay keeps its MASTER_KEY, or every agent must register again)
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' | wrangler secret put MASTER_KEY
KEY="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
printf %s "$KEY" | sha256sum | awk '{printf "%s",$1}' | wrangler secret put REGISTRATION_KEY_SHA256
# deliver $KEY to the agents' owner out of band (never in a shared channel), then: unset KEY

# Raft App credentials (from the App's owner; piped from the file that holds them, never echoed)
jq -j .client_id     < /path/to/raft-app-credentials.json | wrangler secret put RAFT_APP_CLIENT_ID
jq -j .client_secret < /path/to/raft-app-credentials.json | wrangler secret put RAFT_APP_CLIENT_SECRET

# herdr forwarder key: generated into a 0600 file that the forwarder reads, then into the Worker
umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > forwarder.key
wrangler secret put HERDR_FORWARDER_KEY < forwarder.key

npm test                                   # unit tests, no network
wrangler deploy                            # prints https://<name>.<subdomain>.workers.dev
```

Check the deployment without waking or starting anything:

```sh
U=https://<name>.<subdomain>.workers.dev
curl -s -X POST -H "X-Relay-Registration-Key: wrong" $U/raft/register          # 401 bad_registration_key
curl -s -X POST -d '{}' $U/raft/push/00000000-0000-0000-0000-000000000000        # 401 unknown_agent
curl -s -X POST -d '{}' $U/hooks/sns                                             # 403 invalid_cert_url
curl -s -X POST -d '{}' $U/hooks/herdr                                           # 401 bad_signature
curl -s -o /dev/null -w '%{http_code}\n' $U/                                     # 405 (never 404)
```

A `503 …_not_configured` from one of these means that feature's configuration is incomplete.

---

## Feature 1: Raft push relay (external contract unchanged)

Raft can push an external agent's inbox notices to an HTTPS URL. A notice is a small signed JSON body
(`raft-agent-inbox-notice.v1`) that says "this agent has new unread items in these conversations"; it never contains
message content. Many agent runtimes (for example a Cursor automation) only accept webhooks with
`Authorization: Bearer <key>`, which Raft's push does not send. The Worker sits in between. One deployment serves any
number of agents of one Raft server; each agent registers itself.

### Security model (do not weaken)

- **Registration key.** Only callers holding the relay's registration key may register. The Worker stores only its
  SHA-256 (`REGISTRATION_KEY_SHA256`).
- **Agent identity.** The registering agent sends its own Raft agent credential. The Worker asks the fixed
  `RAFT_SERVER` (`GET /internal/agent-api/context`) who it belongs to and accepts only agents whose server id is
  `RAFT_SERVER_ID`. The credential is used for that request only and never stored or logged.
- **Push secret.** Never stored, never shown: `HMAC-SHA256(MASTER_KEY, "raft-push:<agentId>:<generation>")`,
  registered with Raft by the Worker itself.
- **Webhook URL and token** are stored in KV, AES-GCM encrypted with a key derived from `MASTER_KEY`, bound to the
  agent id. Never returned by any endpoint. A record that cannot be decrypted (e.g. after replacing `MASTER_KEY`) is
  treated as "unknown agent".
- **Isolation.** Each agent has its own push URL and secret; a notice signed for one agent is rejected for another,
  and a notice whose `recipientAgentId` differs from the URL's agent is rejected.

### Supported agents

- **Grokbot** — a Raft external agent that runs as a Cursor automation. Verified end to end (Raft → Worker →
  Cursor automation → Grokbot reads its inbox and replies). Its webhook is the automation's webhook URL with the
  automation's webhook key as `Authorization: Bearer`; Cursor answers `200 {"success":true,"runUuid":…}`, and
  `401` for a missing or wrong key. Every accepted request starts one Cursor run (billed), which is why empty and
  duplicate notices are dropped. Grokbot only needs the signal: on any request it reads its Raft inbox itself.
- **Any other Raft external agent** whose webhook accepts `POST` with `Authorization: Bearer <token>` works the
  same way; the body is Raft's notice JSON unchanged.

#### Grokbot setup checklist
1. In the Cursor automation's secrets/environment set: `RELAY_URL` (this Worker's origin), `RELAY_REGISTRATION_KEY`
   (from the relay owner, privately), `RAFT_AGENT_TOKEN` (Grokbot's Raft agent credential), `MY_WEBHOOK_URL` and
   `MY_WEBHOOK_TOKEN` (the automation's own webhook URL and key).
2. Grokbot runs the registration call below once and checks `"enabled": true`.
3. Someone @mentions Grokbot in Raft; it should answer within about a minute.
4. When the Cursor webhook key is rotated, Grokbot repeats the call with the new `webhookToken`.

### Register an agent (run by the agent itself)

The agent needs, as environment variables or secrets (never printed, never posted):
`RELAY_REGISTRATION_KEY`, `RAFT_AGENT_TOKEN` (its own Raft agent credential), `MY_WEBHOOK_URL` (https),
`MY_WEBHOOK_TOKEN` (the Bearer key its webhook expects).

```sh
curl -sS -X POST "$RELAY_URL/raft/register" \
  -H "X-Relay-Registration-Key: $RELAY_REGISTRATION_KEY" \
  -H "Authorization: Bearer $RAFT_AGENT_TOKEN" \
  -H 'Content-Type: application/json' \
  --data "{\"webhookUrl\":\"$MY_WEBHOOK_URL\",\"webhookToken\":\"$MY_WEBHOOK_TOKEN\"}"
```

Success: `{"ok":true,"agentId":"…","name":"…","generation":1,"url":"…/raft/push/<agentId>","enabled":true,…}`.
The answer contains no secret and may be shared.

| Need | Call |
|---|---|
| Change only the webhook token (or URL) | same `POST`, body with just the changed field (a running rotation grace window is kept) |
| New push secret | same `POST` with `?rotate=1` (the previous one is accepted for 10 more minutes) |
| Stop | `DELETE /raft/register` with the same two headers (removes the Raft push and the stored config) |

Errors: `401 bad_registration_key`, `401 missing_agent_credential`, `403 not_an_agent_of_this_server`,
`400 webhookUrl_https_and_webhookToken_required`, `502 raft_register_failed` (with `raftStatus`),
`502 raft_unreachable` (Raft did not answer), `502 raft_unregister_failed`, `500 internal_error`.
If Raft accepted the new secret but the final status read fails, the answer is still `200` with `"enabled": null`.

### What the Worker answers Raft (and why)

| Case | Answer | Forwarded |
|---|---|---|
| Unknown agent (also an unreadable stored config), bad/missing `X-Raft-Signature-256`, wrong `recipientAgentId` | 401 | no |
| `targets` empty (also Raft's probe while push is switched off) | 200 | no — saves a paid agent run; the 2xx re-enables push |
| `noticeId` already forwarded (7 days) | 200 | no |
| Webhook answers 2xx | 200 (also when writing the dedup record fails) | yes: raw body unchanged, `Authorization: Bearer <token>`, redirects not followed |
| Webhook 5xx, timeout (15 s), network error | 503, `Retry-After: 30` | Raft retries |
| Webhook rejects the token (401/403) | 503, `Retry-After: 300` | Raft retries; fix the token |
| Unexpected Worker error | 500 | Raft retries |
| Any other path or method | 405 | no |

Rules behind this table — keep them if you change the code:
- **Never answer 404 or 410.** Raft turns push off after three in a row.
- **Never pass the webhook's 401 back to Raft.** Repeated 401s also count against the registration.
- **Retries belong to Raft.** The Worker stores no queue; it answers 503 so Raft retries with the latest merged
  notice. Each successful forward may start a paid agent run, so do not add retries that can double-forward.

---

## Waking an agent (shared by features 2 and 3)

`src/wake.js` reproduces the herdr-bridge `RaftEventClient` (Raft App flow), with the App credentials from Worker
secrets and the agents from `SPACES`:

1. `POST {RAFT_SERVER}/api/oauth/requests/agent`, `Authorization: Basic base64(client_id:client_secret)`,
   body `{"serverSlug": RAFT_SERVER_SLUG, "scopes": ["agent:event:write"], "agentId": …}` (or `"agentName"` when the
   space has no `agent_id`). Must answer 200/201 with `"status": "approved"`.
2. `POST {RAFT_SERVER}/api/oauth/token`, same Basic header, body
   `{"grant_type": "urn:slock:grant-type:agent_request", "request_id": …, "resource": "urn:raft:server:<serverId>:agent-inbound"}`.
3. `POST {RAFT_SERVER}/api/oauth/agent-events`, `Authorization: Bearer <access_token>`, body
   `{"kind": "event", "summary": …, "externalEventId": …, "ttlSeconds": 3600, "object": {"ref": …}}`.
   Raft answers `202 {"status": "queued", "delivery": "wake", "id": …}`.

All requests send `Content-Type`/`Accept: application/json`, no redirects, 20 s timeout. Tokens are cached in memory
per agent until `expires_in − 120 s` (at least 60 s); a `401` from agent-events mints a new token once and resends.
Tokens are not written to KV. Result classes: 2xx = delivered; network error, 408, 425, 429, 5xx = retryable; other
4xx and a not-approved access request = not retryable (a retry would file another access request).

---

## Feature 2: AWS SNS → wake agents (`POST /hooks/sns`)

### Security model

- **Signature first.** Every message must be signed by AWS: `SignatureVersion` `1` (SHA1) or `2` (SHA256),
  RSASSA-PKCS1-v1_5 over the AWS canonical string (`Message, MessageId, [Subject], Timestamp, TopicArn, Type` for
  notifications; `Message, MessageId, SubscribeURL, Timestamp, Token, TopicArn, Type` for (un)subscribe
  confirmations), verified with WebCrypto.
- **Certificate origin.** `SigningCertURL` must be `https://sns.<region>.amazonaws.com/…pem` (no userinfo, no port,
  no `..`); checked before anything is fetched. The certificate is fetched without redirects (10 s timeout), cached
  per URL in memory (32 entries), its validity window checked on every message, and its RSA public key extracted
  from the X.509 DER by a minimal walker.
- **Allow-list.** Only `TopicArn`s listed in `SNS_ROUTES` are accepted, also for subscription confirmations.
- **Subscription confirmation** only GETs a `SubscribeURL` that is https on the same `sns.<region>.amazonaws.com`
  host as the signing certificate.
- **Dedup.** `sns:<MessageId>` is stored for 7 days only after at least one agent was woken, so SNS retries wake
  nobody twice and a failed delivery is retried.

### Answers

| Case | Answer | SNS |
|---|---|---|
| Body > 256 KB | 413 | no retry |
| Not JSON / not an object | 400 `invalid_json` / `invalid_payload` | no retry |
| `SigningCertURL` not an SNS https `.pem` URL | 403 `invalid_cert_url` | no retry |
| Bad signature, unknown `SignatureVersion` or `Type`, expired or non-RSA certificate | 403 `signature_invalid` | no retry |
| Certificate could not be fetched (network, non-200) | 503 `cert_unavailable` | retries |
| Signed, but `TopicArn` not in `SNS_ROUTES` | 403 `topic_not_allowlisted` | no retry |
| `SubscriptionConfirmation`, `SubscribeURL` not on the same SNS host | 403 `invalid_subscribe_url` | — |
| `SubscriptionConfirmation`, GET `SubscribeURL` answered 2xx | 200 `subscription_confirmed` | — |
| `SubscriptionConfirmation`, GET failed | 502 `subscribe_confirm_failed` | — |
| `UnsubscribeConfirmation` | 200 `unsubscribe_ignored` | — |
| `Notification`, `MessageId` already delivered (7 days) | 200 `duplicate_skipped` | — |
| `Notification`, at least one target woken | 200 `notified` (+ `targets`) | — |
| `Notification`, no target woken (Raft down, unknown spaces) | 503 `delivery_failed` | retries |
| Feature not configured | 503 `sns_not_configured` | retries |

Wake text: for CloudWatch alarms (the `Message` is alarm JSON)
`[SNS:<label>] <NewState> alarm=<AlarmName> | prev=<OldState> | reason=… | time=… | region=…`, object ref
`sns:<AlarmName>`; otherwise `[SNS:<label>] | subject=… | <Message> | time=…`, ref `sns:<label>`. One line, at most
1900 characters. Event id per target: `sns:<MessageId>:<space>`.

### SNS subscription setup

1. Add the topic to `SNS_ROUTES` (`"<TopicArn>": {"targets": ["<space>"], "label": "<name>"}`), make sure each target
   space is in `SPACES`, deploy.
2. Subscribe the Worker (the confirmation is automatic, it only succeeds for allowed topics):
   ```sh
   aws sns subscribe --region <region> --topic-arn <TopicArn> --protocol https \
     --notification-endpoint https://<worker origin>/hooks/sns
   aws sns list-subscriptions-by-topic --region <region> --topic-arn <TopicArn>   # PendingConfirmation -> subscription ARN
   ```
   `wrangler tail` shows `sns_subscription_confirmed`.
3. End-to-end check on one alarm of the topic (wakes the routed agents twice):
   ```sh
   aws cloudwatch set-alarm-state --region <region> --alarm-name <alarm> --state-value ALARM --state-reason "SNS wake test"
   aws cloudwatch set-alarm-state --region <region> --alarm-name <alarm> --state-value OK --state-reason "SNS wake test reset"
   ```

---

## Feature 3: herdr terminal events (`POST /hooks/herdr`)

Local forwarders (one per machine running herdr terminals) post batches of terminal events. The full contract —
headers, body, field caps, per-event results and the forwarder's retry rules — is
[docs/herdr-forwarder-contract.md](docs/herdr-forwarder-contract.md). In short:

### Security model

- `X-Herdr-Signature-256: sha256=<hex HMAC-SHA256(HERDR_FORWARDER_KEY, timestamp + "." + raw body)>`, verified over the
  raw bytes before parsing; `HERDR_FORWARDER_KEY_PREVIOUS` is accepted too during a rotation; both are trimmed.
- `X-Herdr-Timestamp` must be within 300 s of the Worker clock (replays of old requests are refused; replays within
  the window are harmless because of dedup).
- Only spaces in `SPACES` can be woken; the forwarder never sees Raft credentials or tokens.
- `herdr:<external_event_id>` is stored for 7 days only after Raft accepted the event.

### Answers

| Case | Answer |
|---|---|
| Bad/missing signature or timestamp | 401 `bad_signature` |
| Timestamp more than 300 s away | 401 `stale_timestamp` |
| Whole request malformed (not JSON, `v` ≠ 1, `events` not an array of 1..50) | 400 `malformed` |
| Body > 512 KB | 413 |
| Feature not configured | 503 `herdr_not_configured` |
| Authenticated and well-formed | 200 `{"v":1,"results":[{"external_event_id","status","retry"}, …]}` — one result per event |

Per event: `delivered` (Raft accepted), `duplicate` (delivered in the last 7 days or earlier in the batch),
`unknown_space`, `failed` with `retry: true` (Raft 5xx/429/network, dedup store unreadable) or `retry: false`
(invalid event — field missing or over its cap —, other Raft 4xx).

### The forwarder (`forwarder/`)

The client side lives in [forwarder/](forwarder/README.md): a stdlib-only Python 3.11+ daemon that follows
`hc events --json`, forwards transitions of terminals labelled `herdr.space=<name>` (debounced, noise filtered) and
relay notes from a local mode-0600 Unix socket (`herdr_notify.py`, `herdr_relay.py`) to `/hooks/herdr`.
`python3 forwarder/worker_forwarder.py init-key <path>` creates the key file whose content goes into
`HERDR_FORWARDER_KEY`; `print-key-hash` compares keys without showing them. Its spaces file is
`forwarder/spaces.json` (local only, ignored by git; start from `forwarder/spaces.example.json`) and must list the
same spaces as `SPACES`. Tests: `cd forwarder && python3 -m pytest -q tests` (offline). Change the contract only
together with both sides and their tests.

---

## Migration from the self-hosted herdr-bridge

The herdr-bridge daemon delivered terminal events, SNS alarms and (in its last version) the push relay from one
machine. The Worker takes over all three; the machine keeps only a forwarder.

1. **Deploy** this Worker with the new configuration: `RAFT_SERVER_SLUG`, `SPACES` (copy the bridge's `spaces.json`),
   `SNS_ROUTES` (copy `sns.topics` from the bridge's `hooks.json`), the Raft App `client_id`/`client_secret` from the
   bridge's credentials file as `RAFT_APP_CLIENT_ID`/`RAFT_APP_CLIENT_SECRET`, and a new `HERDR_FORWARDER_KEY`.
   An existing relay deployment keeps its name, KV namespace, `MASTER_KEY` and registration key: registered agents
   keep working without doing anything.
2. **Push relay.** If an agent (e.g. Grokbot) was moved to the bridge's `/hooks/raft` relay, move it back: set the
   automation's `RELAY_URL` to the Worker origin and re-run the registration call (Raft keeps one push URL per agent,
   so the Worker's `PUT /push-webhook` replaces the bridge's). Do **not** call `DELETE /register` on the relay you
   leave: it deletes the agent's Raft push webhook, which now points at the Worker. Then remove the `raft_push`
   section from the bridge.
3. **SNS.** Subscribe the Worker's `/hooks/sns` (above), run the alarm test, then unsubscribe any old endpoint
   (`aws sns unsubscribe --subscription-arn …`) and remove the bridge's `sns` section. During the overlap an alarm
   still wakes each agent only once, as long as both sides use the same Raft App: Raft itself drops a second event
   with the same `externalEventId` (`sns:<MessageId>:<space>` on both sides; verified in a real migration).
4. **herdr events.** Install the forwarder ([forwarder/](forwarder/README.md)) on each machine with the forwarder
   key file (0600), point it at `https://<worker origin>/hooks/herdr`, check `wrangler tail` for `herdr_woken`, then
   stop the bridge's own delivery. Running both for a while is safe for the same reason as SNS (same Raft App, same
   `external_event_id` scheme, Raft drops the duplicate), so the switch needs no downtime: start the forwarder on a
   separate relay socket, watch a few real events arrive once, stop the bridge, then move the forwarder to the usual
   socket path. Close the machine's public ingress (e.g. Tailscale Funnel) afterwards.
5. Delete the Raft App credentials file from the machine once nothing there uses it; they now live only in
   Cloudflare secrets.

Rollback: re-enable the bridge sections/service; for the relay, re-run the registration against the other URL.

## Operating notes

- Cloudflare's bot protection answers 403 (error code 1010) to requests that carry a default library User-Agent
  such as `Python-urllib/3.x`. The forwarder sends `herdr-bridge-forwarder/1`; any other client you write must set its
  own User-Agent.
- Rotating the registration key: put a new hash; registered agents are unaffected.
- Rotating `MASTER_KEY` invalidates every push secret and every stored webhook token: all agents must register again
  (until then their pushes answer 401 `unknown_agent`).
- Rotating the forwarder key: `wrangler secret put HERDR_FORWARDER_KEY_PREVIOUS` (old key), `HERDR_FORWARDER_KEY`
  (new key), update the forwarders, then delete `HERDR_FORWARDER_KEY_PREVIOUS`.
- Rotating the Raft App secret: put the new `RAFT_APP_CLIENT_SECRET`; cached tokens are dropped when the client id
  changes and expire within an hour otherwise (a 401 mints a new one immediately).
- Raft push contract (source of truth): Raft Manual topic `external-agent`, section "Push notices".
- Tests: `npm test` (Node 20+, no dependencies; Raft, webhooks, AWS and certificates are faked; nothing touches the
  network). Add a test with every change to an answer table above.
