# Contract: local herdr forwarder -> Worker (`POST /hooks/herdr`), version 1

Both sides implement exactly this. A forwarder is a small process on a machine running herdr terminals; it turns
terminal transitions into events and posts them to the Worker, which wakes the Raft agent that owns the terminal's
space.

## Request

- `POST <WORKER_URL>/hooks/herdr`, `Content-Type: application/json`. Redirects are neither issued nor followed.
- Headers:
  - `X-Herdr-Timestamp: <unix seconds, integer, as text>`
  - `X-Herdr-Signature-256: sha256=<lowercase hex HMAC-SHA256(key = FORWARDER_KEY, msg = timestamp + "." + raw body bytes)>`
  - `X-Herdr-Forwarder: <forwarder id, e.g. "host-1">` (informational, logged)
- `FORWARDER_KEY`: 32 random bytes written as 64 lowercase hex characters; the HMAC key is that 64-character ASCII
  string itself (same convention as the relay `MASTER_KEY`). The Worker holds it as the secret `HERDR_FORWARDER_KEY`;
  the forwarder reads it from a 0600 file. An optional second secret `HERDR_FORWARDER_KEY_PREVIOUS` is also accepted,
  for rotation. Both secrets are trimmed of surrounding whitespace before use.
- The HMAC is computed over the **raw request bytes** (compact UTF-8 JSON, non-ASCII kept as is); the Worker verifies
  it before parsing. Every retry sends a fresh timestamp and signature.
- Body: `{"v": 1, "events": [Event, ...]}` (1..50 events). Event fields:

  | Field | Rule |
  |---|---|
  | `space` | routing key, the lowercase `SPACES` key; matched case-insensitively |
  | `external_event_id` | ≤ 200 characters, unique per logical event; the Worker de-duplicates on it for 7 days |
  | `summary` | ≤ 2000 characters, shown to the agent |
  | `object_ref` | ≤ 200 characters (Raft `object.ref`, groups related events) |
  | `machine` | free text, informational (e.g. `local`, `relay`, `sns` or a host name) |
  | `transition` | free text, informational (e.g. `status:idle`, `status:done`, `status:blocked`, `status:error`, `finished`, `lost`, `relay`, `sns`) |
  | `immediate` | bool, informational (the forwarder already applied its debounce) |

  Characters are Unicode code points. `machine` and `transition` are not checked against any list.

## Checks and answers

| Case | Answer | Forwarder |
|---|---|---|
| Signature missing or wrong (current and previous key), or timestamp not an integer | `401 {"error":"bad_signature"}` | retries |
| timestamp more than 300 s from the Worker clock (either direction) | `401 {"error":"stale_timestamp"}` | retries (with a fresh timestamp) |
| Whole request malformed: not JSON, not an object, `v != 1`, `events` not an array, 0 or > 50 events | `400 {"error":"malformed"}` | drops the batch |
| Body > 512 KB | `413` | drops |
| Worker not configured (no key, bad `SPACES`, missing Raft App credentials) | `503` | retries the batch |
| Unexpected error | `500 {"error":"internal_error"}` | retries the batch |
| Authenticated and well-formed | `200` with one result per event, in request order | per result |

`200` body: `{"v": 1, "results": [{"external_event_id": "...", "status": "...", "retry": true|false}, ...]}`

| `status` | `retry` | Meaning | Forwarder |
|---|---|---|---|
| `delivered` | false | Raft accepted the event (2xx); dedup record written | drop |
| `duplicate` | false | the `external_event_id` was delivered in the last 7 days (or earlier in this batch) | drop |
| `unknown_space` | false | `space` is not in `SPACES` | drop, log as error |
| `failed` | true | Raft 5xx / 429 / 408 / network error / token mint transiently failed / dedup store unreadable | retry that event (5 s, 30 s, 2 min, 10 min, then drop + log) |
| `failed` | false | invalid event (field missing or over its cap; result also has `"error"`), Raft rejected it with another 4xx, or the Raft App access request was not approved | drop, log |

Results for invalid events echo `external_event_id` when it is a string, else `null`. An event missing from
`results` is treated by the forwarder as `failed` with `retry: true`; the Worker always returns one result per event.
On a Worker 5xx or a network error the forwarder retries the whole batch with the same backoff; dedup makes this safe.

## Delivery inside the Worker

The shared wake module (`src/wake.js`): Raft App credentials mint a per-agent token
(`POST /api/oauth/requests/agent`, then `POST /api/oauth/token` with grant `urn:slock:grant-type:agent_request`), then
`POST /api/oauth/agent-events` with `{"kind":"event","summary","externalEventId","ttlSeconds","object":{"ref"}}`;
Raft answers `{"status":"queued","delivery":"wake",...}`. The dedup record (`herdr:<external_event_id>`, 7 days) is
written only after Raft accepted the event.
