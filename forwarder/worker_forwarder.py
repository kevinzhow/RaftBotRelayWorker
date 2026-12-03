#!/usr/bin/env python3
"""Worker delivery for the herdr forwarder: signed batches to the Raft ingress Worker, which wakes the agents.

Contract (docs/herdr-forwarder-contract.md, version 1): POST <worker-url>/hooks/herdr with
  X-Herdr-Timestamp: <unix seconds>
  X-Herdr-Signature-256: sha256=<hex HMAC-SHA256(key = 64-hex-char key string, msg = timestamp "." body)>
  X-Herdr-Forwarder: <forwarder id>
and body {"v": 1, "events": [...]} (1..50 events). The Worker answers 200 with one result per event:
delivered / duplicate / unknown_space -> drop (unknown_space logged as an error); failed + retry=true ->
retry with backoff 5 s, 30 s, 2 min, 10 min, then drop + log. 5xx or network error -> the whole batch is
retried on the same schedule (the Worker dedups on external_event_id).

The forwarder never holds a Raft secret. Logs carry ids and outcomes only, never summaries or the key.

Key commands (the key is never printed):
  python worker_forwarder.py init-key <path>          create the 0600 key file (0700 dir), once
  python worker_forwarder.py print-key-hash [<path>]  print SHA-256 of the key, to compare with the Worker's
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import stat
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Iterable

if TYPE_CHECKING:  # pragma: no cover
    from herdr_forwarder import BridgeEvent

LOG = logging.getLogger("herdr_forwarder.worker")

ENV_KEY_FILE = "HERDR_FORWARDER_KEY_FILE"
CONTRACT_VERSION = 1
HOOK_PATH = "/hooks/herdr"
MAX_BATCH = 50
BACKOFF_SECONDS: tuple[float, ...] = (5.0, 30.0, 120.0, 600.0)
DEFAULT_MAX_QUEUE = 1000
DEFAULT_TIMEOUT_SECONDS = 15.0
DEFAULT_FLUSH_SECONDS = 10.0
MAX_SUMMARY = 2000
MAX_ID = 200
MAX_REF = 200
KEY_RE = re.compile(r"[0-9a-f]{64}")
DROP_STATUSES = frozenset({"delivered", "duplicate", "unknown_space"})

# sender(url, body, headers, timeout) -> (http status, response body). Raises OSError (incl. URLError)
# on network errors; any HTTP status (also 4xx/5xx) is returned, not raised.
Sender = Callable[[str, bytes, dict[str, str], float], tuple[int, bytes]]


class ForwarderConfigError(Exception):
    pass


# --- key file ----------------------------------------------------------------------------------


def _check_private(path: Path, *, is_dir: bool, what: str) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError as exc:
        raise ForwarderConfigError(f"{what} {path} does not exist") from exc
    kind_ok = stat.S_ISDIR(st.st_mode) if is_dir else stat.S_ISREG(st.st_mode)
    if stat.S_ISLNK(st.st_mode) or not kind_ok:
        kind = "directory" if is_dir else "regular file"
        raise ForwarderConfigError(f"{what} {path} must be a real {kind} (not a symlink)")
    if st.st_uid != os.getuid():
        raise ForwarderConfigError(f"{what} {path} must be owned by uid {os.getuid()}")
    if st.st_mode & 0o077:
        want = "0700" if is_dir else "0600"
        raise ForwarderConfigError(
            f"{what} {path} has mode {stat.S_IMODE(st.st_mode):04o}; must be {want} (chmod {want[1:]} {path})"
        )


def load_forwarder_key(path: Path) -> bytes:
    """Return the HMAC key: the 64-char lowercase hex string itself, as ASCII bytes. Never logged."""
    _check_private(path.parent, is_dir=True, what="forwarder key directory")
    _check_private(path, is_dir=False, what="forwarder key file")
    value = path.read_text(encoding="ascii", errors="replace").strip()
    if not KEY_RE.fullmatch(value):
        raise ForwarderConfigError(
            f"forwarder key file {path} must hold 64 lowercase hex characters "
            f"(create it with: python worker_forwarder.py init-key {path})"
        )
    return value.encode("ascii")


def key_sha256(key: bytes) -> str:
    """SHA-256 of the key string; equals `printf %s "$KEY" | sha256sum`."""
    return hashlib.sha256(key).hexdigest()


def init_key(path: Path) -> int:
    """Create a new key file (32 random bytes as 64 hex chars). Refuses to overwrite. Never prints the key."""
    parent = path.parent
    if not parent.exists():
        parent.mkdir(mode=0o700, parents=True)
    try:
        _check_private(parent, is_dir=True, what="forwarder key directory")
    except ForwarderConfigError as exc:
        print(f"init-key: {exc}", file=sys.stderr)
        return 1
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        print(f"init-key: {path} already exists; refusing to overwrite (the Worker holds the same key)",
              file=sys.stderr)
        return 1
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, secrets.token_hex(32).encode("ascii"))  # no trailing newline: safe to pipe into wrangler
        os.fsync(fd)
    finally:
        os.close(fd)
    load_forwarder_key(path)
    print(f"init-key: wrote a new herdr forwarder key to {path} (mode 0600); the key is not shown")
    return 0


# --- wire format -------------------------------------------------------------------------------


def sign(key: bytes, timestamp: str, body: bytes) -> str:
    """X-Herdr-Signature-256 value: sha256=<hex HMAC-SHA256(key, timestamp + "." + body)>."""
    mac = hmac.new(key, timestamp.encode("ascii") + b"." + body, hashlib.sha256)
    return "sha256=" + mac.hexdigest()


def event_to_wire(event: "BridgeEvent") -> dict[str, Any]:
    return {
        "space": event.target.space,
        "external_event_id": event.external_event_id[:MAX_ID],
        "summary": event.summary[:MAX_SUMMARY],
        "object_ref": event.object_ref[:MAX_REF],
        "machine": event.machine,
        "transition": event.transition,
        "immediate": bool(event.immediate),
    }


def encode_body(events: Iterable[dict[str, Any]]) -> bytes:
    payload = {"v": CONTRACT_VERSION, "events": list(events)}
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def build_headers(key: bytes, timestamp: str, body: bytes, forwarder_id: str) -> dict[str, str]:
    return {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "herdr-bridge-forwarder/1",
        "X-Herdr-Timestamp": timestamp,
        "X-Herdr-Signature-256": sign(key, timestamp, body),
        "X-Herdr-Forwarder": forwarder_id,
    }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None  # a redirect comes back as an HTTPError with its 3xx status


_OPENER = urllib.request.build_opener(_NoRedirect)


def urllib_sender(url: str, body: bytes, headers: dict[str, str], timeout: float) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read()
        except OSError:
            raw = b""
        return exc.code, raw


def validate_worker_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url.strip())
    loopback = parsed.hostname in ("127.0.0.1", "localhost", "::1")
    if parsed.scheme != "https" and not (parsed.scheme == "http" and loopback):
        raise ForwarderConfigError("worker url must be https:// (plain http only for a loopback test server)")
    if not parsed.hostname or parsed.query or parsed.fragment:
        raise ForwarderConfigError("worker url must be an origin (optionally with a path), no query/fragment")
    return url.strip().rstrip("/")


# --- forwarder ---------------------------------------------------------------------------------


@dataclass
class _Item:
    event_id: str
    wire: dict[str, Any]
    failures: int = 0
    next_at: float = 0.0
    last_reason: str = field(default="")


class WorkerForwarder:
    """Bounded in-memory queue + one sender thread. `deliver` is the relay socket's deliver callable."""

    def __init__(
        self,
        worker_url: str,
        key: bytes,
        forwarder_id: str,
        *,
        sender: Sender | None = None,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        max_queue: int = DEFAULT_MAX_QUEUE,
        batch_size: int = MAX_BATCH,
        backoff: tuple[float, ...] = BACKOFF_SECONDS,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        if not KEY_RE.fullmatch(key.decode("ascii", errors="replace")):
            raise ForwarderConfigError("forwarder key must be 64 lowercase hex characters")
        self._endpoint = validate_worker_url(worker_url) + HOOK_PATH
        self._key = key
        self._forwarder_id = forwarder_id
        self._sender: Sender = sender or urllib_sender
        self._clock = clock
        self._wall_clock = wall_clock
        self._max_queue = max(1, max_queue)
        self._batch_size = max(1, min(batch_size, MAX_BATCH))
        self._backoff = tuple(backoff)
        self._timeout = timeout
        self._queue: collections.OrderedDict[str, _Item] = collections.OrderedDict()
        self._in_flight: set[str] = set()
        self._cond = threading.Condition()
        self._stopping = False
        self._closed = False
        self._thread: threading.Thread | None = None

    def __repr__(self) -> str:  # never show the key
        return f"WorkerForwarder(endpoint={self._endpoint!r}, forwarder_id={self._forwarder_id!r})"

    @property
    def endpoint(self) -> str:
        return self._endpoint

    # -- intake

    def submit(self, event: "BridgeEvent") -> str:
        """Queue one event. Returns "queued", "duplicate" (same id already pending) or "stopped"."""
        wire = event_to_wire(event)
        event_id = wire["external_event_id"]
        with self._cond:
            if self._closed:
                LOG.error("Forwarder stopped; dropping event id=%s", event_id)
                return "stopped"
            if event_id in self._queue or event_id in self._in_flight:
                LOG.info("Forwarder already has event id=%s pending; not queued twice", event_id)
                return "duplicate"
            while len(self._queue) >= self._max_queue:
                old_id, _old = self._queue.popitem(last=False)
                LOG.error("Forwarder queue full (max=%d); dropping oldest event id=%s", self._max_queue, old_id)
            self._queue[event_id] = _Item(event_id=event_id, wire=wire, next_at=self._clock())
            self._cond.notify_all()
        LOG.info("Forwarder queued id=%s space=%s transition=%s", event_id, wire["space"], wire["transition"])
        return "queued"

    def deliver(self, event: "BridgeEvent") -> tuple[int, dict[str, Any]]:
        """Deliver callable for the relay socket: enqueue, answer 202 (queued for the Worker, not yet delivered)."""
        outcome = self.submit(event)
        if outcome == "stopped":
            return 503, {"status": "stopped", "error": "forwarder_stopped", "id": event.external_event_id}
        return 202, {"status": outcome, "delivery": "worker", "id": event.external_event_id[:MAX_ID]}

    def pending_ids(self) -> list[str]:
        with self._cond:
            return list(self._queue.keys())

    # -- sending

    def _take_ready(self, now: float, ignore_schedule: bool = False) -> list[_Item]:
        with self._cond:
            batch: list[_Item] = []
            for item in self._queue.values():
                if ignore_schedule or item.next_at <= now:
                    batch.append(item)
                    if len(batch) >= self._batch_size:
                        break
            for item in batch:
                del self._queue[item.event_id]
                self._in_flight.add(item.event_id)
            return batch

    def _seconds_until_ready(self) -> float | None:
        if not self._queue:
            return None
        return max(0.0, min(i.next_at for i in self._queue.values()) - self._clock())

    def pump(self) -> int:
        """Send every batch that is due now. Returns the number of HTTP requests made."""
        sent = 0
        while True:
            batch = self._take_ready(self._clock())
            if not batch:
                return sent
            self._send_batch(batch, final=False)
            sent += 1

    def _send_batch(self, batch: list[_Item], *, final: bool) -> None:
        body = encode_body(item.wire for item in batch)
        timestamp = str(int(self._wall_clock()))
        headers = build_headers(self._key, timestamp, body, self._forwarder_id)
        ids = [item.event_id for item in batch]
        retry: list[_Item] = []
        try:
            try:
                status, raw = self._sender(self._endpoint, body, headers, self._timeout)
            except Exception as exc:  # noqa: BLE001 - any transport failure retries the batch
                reason = f"network:{type(exc).__name__}"
                LOG.warning("Forwarder batch network error (%s) events=%d ids=%s", reason, len(batch), ids)
                retry = self._mark_failed(batch, reason, final)
                return
            if status == 200:
                retry = self._handle_results(batch, raw, final)
                return
            if status == 400:
                LOG.error("Worker rejected batch as malformed (HTTP 400); dropping events=%d ids=%s",
                          len(batch), ids)
                return
            if status == 401:
                LOG.error("Worker refused batch signature/timestamp (HTTP 401: key mismatch or clock skew); "
                          "will retry events=%d ids=%s", len(batch), ids)
            else:
                LOG.warning("Worker answered HTTP %d; retrying whole batch events=%d ids=%s",
                            status, len(batch), ids)
            retry = self._mark_failed(batch, f"http_{status}", final)
        finally:
            with self._cond:
                for item in batch:
                    self._in_flight.discard(item.event_id)
                for item in reversed(retry):  # back to the front: they are the oldest
                    if item.event_id not in self._queue:
                        self._queue[item.event_id] = item
                        self._queue.move_to_end(item.event_id, last=False)
                self._cond.notify_all()

    def _handle_results(self, batch: list[_Item], raw: bytes, final: bool) -> list[_Item]:
        try:
            data = json.loads(raw.decode("utf-8"))
            results = data["results"]
            if not isinstance(results, list):
                raise TypeError("results is not a list")
        except Exception:  # noqa: BLE001
            LOG.warning("Worker answered 200 with an unreadable body; retrying whole batch ids=%s",
                        [i.event_id for i in batch])
            return self._mark_failed(batch, "bad_response", final)
        by_id: dict[str, dict[str, Any]] = {}
        for r in results:
            if isinstance(r, dict) and isinstance(r.get("external_event_id"), str):
                by_id.setdefault(r["external_event_id"], r)
        retry: list[_Item] = []
        counts: collections.Counter[str] = collections.Counter()
        for item in batch:
            r = by_id.get(item.event_id)
            if r is None:
                counts["missing"] += 1
                LOG.warning("Worker result missing for id=%s; will retry", item.event_id)
                retry += self._mark_failed([item], "missing_result", final)
                continue
            status = str(r.get("status"))
            counts[status] += 1
            if status in ("delivered", "duplicate"):
                LOG.info("Worker %s id=%s", status, item.event_id)
            elif status == "unknown_space":
                LOG.error("Worker reports unknown_space for id=%s space=%s; dropped (add the space to the "
                          "Worker SPACES config)", item.event_id, item.wire["space"])
            elif r.get("retry") is True:
                retry += self._mark_failed([item], f"worker_{status}", final)
            else:
                LOG.error("Worker delivery %s (no retry) id=%s; dropped", status, item.event_id)
        LOG.info("Forwarder batch done events=%d %s", len(batch),
                 " ".join(f"{k}={v}" for k, v in sorted(counts.items())))
        return retry

    def _mark_failed(self, items: list[_Item], reason: str, final: bool) -> list[_Item]:
        """Count one failed attempt per item; return those to retry, drop (and log) the exhausted ones."""
        now = self._clock()
        keep: list[_Item] = []
        for item in items:
            item.failures += 1
            item.last_reason = reason
            if final:
                LOG.error("Forwarder shutting down; dropping undelivered id=%s after %d attempt(s) last=%s",
                          item.event_id, item.failures, reason)
            elif item.failures > len(self._backoff):
                LOG.error("Forwarder giving up on id=%s after %d attempts last=%s",
                          item.event_id, item.failures, reason)
            else:
                delay = self._backoff[item.failures - 1]
                item.next_at = now + delay
                LOG.info("Forwarder will retry id=%s in %.0fs (attempt %d failed: %s)",
                         item.event_id, delay, item.failures, reason)
                keep.append(item)
        return keep

    # -- lifecycle

    def _run(self) -> None:
        while True:
            with self._cond:
                if self._stopping:
                    return
                delay = self._seconds_until_ready()
                if delay is None or delay > 0:
                    self._cond.wait(timeout=60.0 if delay is None else min(delay, 60.0))
                    continue
            try:
                self.pump()
            except Exception:  # noqa: BLE001 - keep the sender alive
                LOG.exception("Forwarder pump crashed; continuing")

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._run, name="herdr-forwarder-sender", daemon=True)
        self._thread.start()
        LOG.info("Forwarder delivering to %s as forwarder=%s (batch<=%d, queue<=%d)",
                 self._endpoint, self._forwarder_id, self._batch_size, self._max_queue)

    def close(self, flush_seconds: float = DEFAULT_FLUSH_SECONDS) -> None:
        """Stop the sender thread, then try every queued event once (ignoring backoff) within the deadline."""
        with self._cond:
            self._stopping = True
            self._closed = True
            self._cond.notify_all()
        if self._thread is not None:
            self._thread.join(timeout=self._timeout + 5.0)
            self._thread = None
        deadline = time.monotonic() + flush_seconds
        while time.monotonic() < deadline:
            batch = self._take_ready(self._clock(), ignore_schedule=True)
            if not batch:
                break
            self._send_batch(batch, final=True)
        left = self.pending_ids()
        if left:
            LOG.error("Forwarder flush deadline passed; dropping %d undelivered event(s) ids=%s", len(left), left)
            with self._cond:
                self._queue.clear()


def forwarder_from_options(
    worker_url: str | None,
    key_file: str | None,
    forwarder_id: str,
    environ: dict[str, str] | None = None,
    **kwargs: Any,
) -> WorkerForwarder:
    env = os.environ if environ is None else environ
    if not worker_url:
        raise ForwarderConfigError("--worker-url is required")
    path = key_file or env.get(ENV_KEY_FILE)
    if not path:
        raise ForwarderConfigError(f"--forwarder-key-file (or {ENV_KEY_FILE}) is required")
    return WorkerForwarder(worker_url, load_forwarder_key(Path(path)), forwarder_id, **kwargs)


# --- CLI ---------------------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="herdr forwarder key utilities")
    sub = parser.add_subparsers(dest="command", required=True)
    p_init = sub.add_parser("init-key", help="create a new forwarder key file (once; refuses to overwrite)")
    p_init.add_argument("path")
    p_hash = sub.add_parser("print-key-hash", help="print SHA-256 of the key (never the key itself)")
    p_hash.add_argument("path", nargs="?", default=None, help=f"key file (default: ${ENV_KEY_FILE})")
    args = parser.parse_args(argv)
    if args.command == "init-key":
        return init_key(Path(args.path))
    if args.command == "print-key-hash":
        path = args.path or os.environ.get(ENV_KEY_FILE)
        if not path:
            print(f"print-key-hash: give a path or set {ENV_KEY_FILE}", file=sys.stderr)
            return 2
        try:
            key = load_forwarder_key(Path(path))
        except ForwarderConfigError as exc:
            print(f"print-key-hash: {exc}", file=sys.stderr)
            return 1
        print(key_sha256(key))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
