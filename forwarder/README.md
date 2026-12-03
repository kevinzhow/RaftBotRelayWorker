# herdr forwarder

A small local process for a machine that runs herdr terminals (the `hc` CLI). It watches the terminals,
turns notable transitions (an agent went idle, got blocked, finished, was lost) into events and posts them, signed,
to this repository's Worker (`POST /hooks/herdr`). The Worker wakes the Raft agent that owns the terminal's space.
The forwarder never holds a Raft credential: it only has a shared HMAC key.

```
hc events --json ──▶ herdr_forwarder.py ──HMAC-signed batches──▶ Worker /hooks/herdr ──Raft App──▶ wake the agent
                        ▲
herdr_notify.py ────────┤  (Unix socket, mode 0600: proactive relay notes)
herdr_relay.py ─────────┘
```

The wire contract with the Worker is [docs/herdr-forwarder-contract.md](../docs/herdr-forwarder-contract.md).

## Files

| File | What |
|---|---|
| `herdr_forwarder.py` | the daemon: subscribes to `hc events --json`, tracks terminals, debounces, serves the relay socket |
| `worker_forwarder.py` | delivery to the Worker (queue, batches, signatures, retries) and the key commands `init-key`, `print-key-hash` |
| `herdr_notify.py` | one-shot CLI: send one relay note to the socket |
| `herdr_relay.py` | relay terminal: forward every stdin line as a relay note |
| `spaces.example.json` | example space list; copy it to `spaces.json` (local only, ignored by git) |
| `tests/` | offline tests (`pytest`) |

## Requirements

- Python 3.11 or newer. Runtime: standard library only (`argparse`, `collections`, `dataclasses`, `hashlib`, `hmac`,
  `json`, `logging`, `os`, `pathlib`, `re`, `secrets`, `signal`, `socket`, `socketserver`, `stat`, `subprocess`,
  `threading`, `time`, `urllib`, `uuid`). Nothing to install.
- Tests: `pytest`.
- The herdr CLI `hc` on `PATH` (or `--hc-bin /path/to/hc`, or `HC_BIN`), able to run `hc events --json`. It covers
  local terminals and every remote machine `hc` is connected to.
- Linux or macOS (Unix domain socket).
- The Worker deployed with `/hooks/herdr` configured (`HERDR_FORWARDER_KEY`, `SPACES`, Raft App credentials; see
  [AGENTS.md](../AGENTS.md)).

## What gets forwarded

Only terminals labelled `herdr.space=<name>` whose `<name>` is listed in `spaces.json` (case-insensitive, and also in
`--allow-spaces` when that is given). Unlabelled terminals are never forwarded.

| Transition | When | Sent |
|---|---|---|
| `status:idle` | after `working` or `error` only | after the debounce (2 s, `--debounce-seconds`) |
| `status:done` | state change to `done` | after the debounce |
| `status:blocked`, `status:error` | state change | immediately |
| `status:blocked` at turn 0 (startup prompt such as "Trust this folder?", or first status) | state change | after 8 s (`--startup-blocked-debounce-seconds`), cancelled if the prompt is resolved first |
| `finished` (with exit code / signal), `lost` | terminal ended | immediately |

- A newer event for the same terminal replaces a pending one; a transition to `working`, a turn-0 `blocked → idle`
  or the terminal's removal cancels the pending one. Title updates, heartbeats and repeated states are ignored.
- Event fields: `external_event_id` = `herdr:<address>:seq:<seq>:<transition>`, `object_ref` = `herdr:<address>`,
  `machine` = the part of the address before `/` (`local` for local terminals), summary e.g.
  `Herdr terminal example/t9 (machine=example space=example name=build tab=ci app=codex) transitioned working->idle turn=4`.
- Delivery (per the contract): batches of at most 50 events, re-signed on every attempt; `delivered` / `duplicate`
  are done, `unknown_space` is logged as an error and dropped, `failed` with `retry: true`, a Worker 5xx or a network
  error is retried after 5 s, 30 s, 2 min and 10 min and then dropped with an error; a 400 drops the batch. The queue
  holds 1000 events (oldest dropped first, logged). On SIGTERM pending debounces fire and every queued event is tried
  once more (10 s limit). Logs carry ids, spaces and outcomes only: never summaries, the key or signatures.

## Setup

Placeholders below: the forwarder is installed in `/opt/herdr-forwarder`, the key lives in
`~/.config/herdr-forwarder/forwarder.key`, the Worker is `https://<worker-name>.<subdomain>.workers.dev`, and the
machine is called `example`.

### 1. Spaces

```sh
cp /opt/herdr-forwarder/spaces.example.json /opt/herdr-forwarder/spaces.json
```

`spaces.json` has the same shape as the Worker's `SPACES` variable:
`{"spaces": {"<space>": {"agent_id"?, "agent_name"?} or "<agent name>"}}`. The forwarder only uses the keys (which
spaces to forward); the Worker decides which agent each space wakes, so list the same spaces on both sides. Without
`--config` the forwarder reads `spaces.json` next to `herdr_forwarder.py` and refuses to start if it is missing.

### 2. Key (once)

The same 64-hex-character key goes into the forwarder's key file and into the Worker secret `HERDR_FORWARDER_KEY`.
It is never printed.

```sh
KEYFILE=~/.config/herdr-forwarder/forwarder.key
# create it: 0700 directory, 0600 file, 64 lowercase hex characters, no newline; refuses to overwrite
python3 /opt/herdr-forwarder/worker_forwarder.py init-key "$KEYFILE"
# put the same value into the Worker through stdin (not an argument), from the Worker's checkout
tr -d '[:space:]' < "$KEYFILE" | npx wrangler secret put HERDR_FORWARDER_KEY
# fingerprint for comparisons: SHA-256 of the key, never the key itself
python3 /opt/herdr-forwarder/worker_forwarder.py print-key-hash "$KEYFILE"
```

The forwarder refuses a key file that is wider than 0600, in a directory wider than 0700, owned by someone else, a
symlink or malformed (`Worker forwarder NOT started: ...`, exit code 2).

If `wrangler` runs on another machine, copy the file there over ssh into a 0600 file (never paste it into a chat or
a command line), check that `tr -d '[:space:]' < copy | sha256sum` equals `print-key-hash`, run the `wrangler` line,
delete the copy. Cloudflare secrets cannot be read back, so the hash is how two people confirm they hold the same key.

Rotation: `init-key` a new path; set the Worker's `HERDR_FORWARDER_KEY_PREVIOUS` to the old key and
`HERDR_FORWARDER_KEY` to the new one; restart the forwarder with the new `--forwarder-key-file`; then delete
`HERDR_FORWARDER_KEY_PREVIOUS` and the old file.

### 3. Run

Try it first without sending anything:

```sh
python3 /opt/herdr-forwarder/herdr_forwarder.py --dry-run --socket ""
```

Then as a systemd user service:

```sh
systemd-run --user --unit=herdr-forwarder \
  -p Restart=always -p RestartSec=3 -p MemoryMax=256M \
  -p Environment=HC_BIN=/usr/local/bin/hc \
  python3 /opt/herdr-forwarder/herdr_forwarder.py \
  --config /opt/herdr-forwarder/spaces.json \
  --socket /tmp/herdr-bridge.sock \
  --worker-url https://<worker-name>.<subdomain>.workers.dev \
  --forwarder-key-file %h/.config/herdr-forwarder/forwarder.key \
  --forwarder-id example
```

(`%h` is not expanded by `systemd-run`; write the absolute path of the key file there.)

| Option | Meaning |
|---|---|
| `--worker-url` | Worker origin, `https://` (plain `http://` only for a loopback test server); `/hooks/herdr` is appended. Required. |
| `--forwarder-key-file` | the key file; default `$HERDR_FORWARDER_KEY_FILE`. Required. |
| `--forwarder-id` | `X-Herdr-Forwarder` header, informational (logged by the Worker); default the host name |
| `--config` | `spaces.json`; default `spaces.json` next to the script |
| `--socket` | relay socket path (default `/tmp/herdr-bridge.sock`; `""` disables the socket) |
| `--allow-spaces` | comma-separated subset of the spaces to forward |
| `--hc-bin` | path to `hc` (default `$HC_BIN` or `hc`) |
| `--debounce-seconds`, `--startup-blocked-debounce-seconds` | debounce windows (2 s, 8 s) |
| `--dry-run` | log the events instead of sending them; no Worker URL or key needed |

Check: `journalctl --user -u herdr-forwarder -n 50 --no-pager` shows
`Forwarder delivering to https://<worker-name>.<subdomain>.workers.dev/hooks/herdr as forwarder=example` and no
`NOT started` line; after a test note (below) it shows `Worker delivered id=...`, and `wrangler tail` on the Worker
shows `herdr_woken`.

## Labelling terminals (agents)

An agent that wants to be woken by its terminals starts them with its space label (and optionally a tab label, which
appears in the summary):

```sh
hc run --bg --label herdr.space=example --label herdr.tab=pr-review -- <command>
hc label t7 herdr.space=example          # label a terminal that is already running
```

Labels changed later are picked up too; terminals on other machines (`hc run --on example ...`) are covered as long as
`hc events` on the forwarder's machine sees them.

## Relay notes

A process on the same machine (as the same user: the socket is mode 0600) can wake an agent directly:

```sh
python3 /opt/herdr-forwarder/herdr_notify.py --space example --ref herdr:t3 "build finished on example"
echo "long note from stdin" | python3 /opt/herdr-forwarder/herdr_notify.py --space example
```

It prints one JSON line, e.g. `{"ok": true, "http_status": 202, "status": "queued", "delivery": "worker", "id": "..."}`.
`queued` means queued for the Worker, not yet delivered. `--event-id` sets the idempotency key (default: a random
`herdr:relay:<space>:<hex>`); `--ref` sets the object ref (default `herdr:relay:<space>`). An unknown space answers
`{"ok": false, "error": "unknown_or_disallowed_space", ...}`.

Socket protocol (for other clients): connect, send one JSON line
`{"space": "<space>", "summary": "<text>", "ref"?: "<object ref>", "event_id"?: "<id>"}` (at most 64 KiB), read one
JSON line back.

A relay terminal lets child agents report with `hc send` instead:

```sh
hc run --bg --name example-relay -- python3 /opt/herdr-forwarder/herdr_relay.py --space example
hc send example-relay "worker finished tests"
```

Each non-empty line becomes a relay note; a line `<hc from=ADDR>text</hc>` uses `herdr:ADDR` as the object ref.

## Tests

```sh
cd forwarder && python3 -m pytest -q tests
```

No network: the Worker is an injected sender or a local `127.0.0.1` HTTP server, `hc` is a fake script.

## Rollback

This package delivers only through the Worker. An older self-hosted bridge that delivered directly to Raft (with
its own Raft App secret, SNS and push-relay endpoints) is not part of this repository. To go back to such a setup,
stop this service and start the old one; run only one of the two at a time, or agents are woken twice.
