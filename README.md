# Raft external-ingress Worker

One Cloudflare Worker for everything that reaches [Raft](https://raft.build) agents from outside:

```
Raft ──signed inbox notice──▶ /raft/push/<agentId> ──raw JSON + Bearer──▶ agent webhook (e.g. a Cursor automation)
AWS SNS ──signed message────▶ /hooks/sns   ──┐
herdr forwarder ──HMAC──────▶ /hooks/herdr ──┴──▶ Raft App ──▶ wake the agent that owns the space
```

| Feature | What it does |
|---|---|
| **Raft push relay** (`/raft/register`, `/raft/push/<agentId>`) | Relays Raft external-agent push notices to agents whose webhooks need `Authorization: Bearer <key>`. Agents register themselves with a registration key and their own Raft credential. Contract unchanged since the first version. |
| **AWS SNS** (`/hooks/sns`) | Verifies AWS SNS signatures (v1 SHA1 and v2 SHA256), accepts only allow-listed topics, confirms subscriptions, turns CloudWatch alarms into a one-line summary and wakes the agents routed to the topic. |
| **herdr events** (`/hooks/herdr`) | Accepts HMAC-signed batches of terminal events from local herdr forwarders and wakes the agent of each event's space, with per-event results. Contract: [docs/herdr-forwarder-contract.md](docs/herdr-forwarder-contract.md). |

- No server and no queue: SNS, Raft and the forwarders retry; the Worker answers 503 (or `retry: true`) when a
  delivery failed and de-duplicates (KV, 7 days) only after a successful one.
- Nobody handles a push secret; webhook tokens are stored encrypted; Raft credentials and App tokens are never stored
  in KV or logged; logs carry ids and outcomes only.
- Every other path answers 405 (never 404/410, which would turn Raft push off).

## Supported push-relay agents

| Agent | Webhook | Status |
|---|---|---|
| **Grokbot** (Raft external agent running as a Cursor automation) | Cursor automation webhook, `Authorization: Bearer <webhook key>` | verified end to end: Raft → Worker → Cursor → Grokbot replies |
| Any other Raft external agent | any HTTPS webhook that accepts `POST` + `Authorization: Bearer` | same protocol; register the same way |

**Configuration, deployment, SNS subscription setup, agent registration, the herdr forwarder contract, migration from
the self-hosted herdr-bridge, the security model and the exact answers per feature are in [AGENTS.md](AGENTS.md).**

## herdr forwarder

[forwarder/](forwarder/README.md) is the local half of `/hooks/herdr`: a small stdlib-only Python daemon for each
machine that runs herdr terminals. It watches `hc events`, forwards the transitions of terminals labelled
`herdr.space=<name>` plus proactive relay notes, and signs every batch with the shared forwarder key. It holds no Raft
credential.

Tests: `npm test` (Node 20+, no dependencies, no network); forwarder: `cd forwarder && python3 -m pytest -q tests`.
