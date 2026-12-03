"""Tests for worker_forwarder.py and herdr_forwarder.py (docs/herdr-forwarder-contract.md v1, forwarder side).

No network: the Worker is an injected sender or a local 127.0.0.1 HTTP server; hc is a fake script.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import logging
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

FORWARDER_DIR = Path(__file__).resolve().parent.parent
if str(FORWARDER_DIR) not in sys.path:
    sys.path.insert(0, str(FORWARDER_DIR))

import herdr_forwarder  # noqa: E402
import worker_forwarder  # noqa: E402
from herdr_forwarder import AgentTarget, BridgeEvent, RelaySocketServer, TerminalRouter  # noqa: E402
from herdr_notify import send_relay_note  # noqa: E402
from worker_forwarder import (  # noqa: E402
    ForwarderConfigError,
    WorkerForwarder,
    encode_body,
    load_forwarder_key,
    sign,
)

KEY_HEX = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
KEY = KEY_HEX.encode("ascii")
TS = 1764720000
SECRET_SUMMARY = "SECRET-SUMMARY-TEXT build output with token=abc"


# --- helpers -----------------------------------------------------------------------------------


class FakeClock:
    def __init__(self, t: float = 1000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


class FakeWorker:
    """Injected sender. `plan` decides each answer: callable(events) -> (status, body) or raises."""

    def __init__(self, plan: Any = None) -> None:
        self.calls: list[dict[str, Any]] = []
        self.plan = plan or (lambda events: (200, results(events, "delivered")))

    def __call__(self, url: str, body: bytes, headers: dict[str, str], timeout: float) -> tuple[int, bytes]:
        payload = json.loads(body)
        self.calls.append({"url": url, "body": body, "headers": dict(headers), "payload": payload,
                           "timeout": timeout})
        status, resp = self.plan(payload["events"])
        return status, resp if isinstance(resp, bytes) else json.dumps(resp).encode()

    def ids(self, n: int) -> list[str]:
        return [e["external_event_id"] for e in self.calls[n]["payload"]["events"]]


def results(events: list[dict[str, Any]], status: str, retry: bool = False) -> dict[str, Any]:
    return {"v": 1, "results": [{"external_event_id": e["external_event_id"], "status": status, "retry": retry}
                                for e in events]}


def event(i: int | str, space: str = "example", **kw: Any) -> BridgeEvent:
    fields: dict[str, Any] = dict(
        address=f"example/t{i}", machine="example", space=space,
        target=AgentTarget(space=space, agent_name="ExampleAgent"),
        transition="status:idle", seq=int(i) if isinstance(i, int) else 0, summary=SECRET_SUMMARY,
        external_event_id=f"herdr:example/t{i}:seq:{i}:status:idle", object_ref=f"herdr:example/t{i}",
        immediate=False,
    )
    fields.update(kw)
    return BridgeEvent(**fields)


def make_fwd(sender: FakeWorker, clock: FakeClock | None = None, **kw: Any) -> WorkerForwarder:
    return WorkerForwarder("https://worker.example.test/", KEY, "fwd-test", sender=sender,
                           clock=clock or FakeClock(), wall_clock=lambda: TS + 0.9, **kw)


def write_key(path: Path, value: str = KEY_HEX, mode: int = 0o600, dir_mode: int = 0o700) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, dir_mode)
    path.write_text(value)
    os.chmod(path, mode)
    return path


# --- signature / headers / body ----------------------------------------------------------------


def test_signature_exact_bytes_match_independent_hmac() -> None:
    body = b'{"v":1,"events":[]}'
    # independent: `printf '%s' '1764720000.{"v":1,"events":[]}' | openssl dgst -sha256 -hmac <KEY_HEX>`
    expected = "6e615716d6ed8e0bc6c2b57451d97f7b671133feed80758932c6e64958b35363"
    # and the RFC 2104 construction by hand (key shorter than the block, so zero-padded)
    k = KEY.ljust(64, b"\0")
    inner = hashlib.sha256(bytes(b ^ 0x36 for b in k) + b"1764720000." + body).digest()
    manual = hashlib.sha256(bytes(b ^ 0x5C for b in k) + inner).hexdigest()
    assert manual == expected
    assert sign(KEY, "1764720000", body) == "sha256=" + expected


def test_request_url_headers_and_body_follow_the_contract() -> None:
    w = FakeWorker()
    fwd = make_fwd(w)
    fwd.submit(event(7, immediate=True, summary="x" * 2500))
    assert fwd.pump() == 1
    call = w.calls[0]
    assert call["url"] == "https://worker.example.test/hooks/herdr"
    h = call["headers"]
    assert h["Content-Type"] == "application/json"
    assert h["X-Herdr-Timestamp"] == str(TS)  # integer seconds, as text
    assert h["X-Herdr-Forwarder"] == "fwd-test"
    expected = hmac.new(KEY, f"{TS}.".encode() + call["body"], hashlib.sha256).hexdigest()
    assert h["X-Herdr-Signature-256"] == "sha256=" + expected
    assert call["payload"]["v"] == 1
    (ev,) = call["payload"]["events"]
    assert set(ev) == {"space", "external_event_id", "summary", "object_ref", "machine", "transition", "immediate"}
    assert ev["space"] == "example" and ev["machine"] == "example" and ev["transition"] == "status:idle"
    assert ev["external_event_id"] == "herdr:example/t7:seq:7:status:idle"
    assert ev["object_ref"] == "herdr:example/t7"
    assert ev["immediate"] is True and len(ev["summary"]) == 2000
    assert fwd.pending_ids() == []


def test_body_is_signed_fresh_on_every_attempt() -> None:
    w = FakeWorker(lambda evs: (503, b""))
    clock = FakeClock()
    now = [TS]
    fwd = WorkerForwarder("https://w.test", KEY, "fwd", sender=w, clock=clock, wall_clock=lambda: now[0])
    fwd.submit(event(1))
    fwd.pump()
    clock.t += 5
    now[0] += 5
    fwd.pump()
    assert [c["headers"]["X-Herdr-Timestamp"] for c in w.calls] == [str(TS), str(TS + 5)]


def test_batches_hold_at_most_50_events() -> None:
    w = FakeWorker()
    fwd = make_fwd(w)
    for i in range(120):
        fwd.submit(event(i))
    assert fwd.pump() == 3
    assert [len(c["payload"]["events"]) for c in w.calls] == [50, 50, 20]
    assert w.ids(0)[0] == event(0).external_event_id  # FIFO
    assert fwd.pending_ids() == []
    with pytest.raises(Exception):
        WorkerForwarder("https://w.test", b"short", "fwd")


# --- results -------------------------------------------------------------------------------------


def test_per_event_results(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    outcome = {0: ("delivered", False), 1: ("duplicate", False), 2: ("unknown_space", False),
               3: ("failed", True), 4: ("failed", False)}

    def plan(evs: list[dict[str, Any]]) -> tuple[int, Any]:
        res = []
        for e in evs:
            i = int(e["object_ref"].rsplit("t", 1)[1])
            st, retry = outcome[i]
            res.append({"external_event_id": e["external_event_id"], "status": st, "retry": retry})
        return 200, {"v": 1, "results": res}

    w = FakeWorker(plan)
    fwd = make_fwd(w)
    for i in range(5):
        fwd.submit(event(i, space="nowhere" if i == 2 else "example"))
    fwd.pump()
    assert fwd.pending_ids() == [event(3).external_event_id]  # only failed+retry=true stays
    errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
    unknown = [r.getMessage() for r in errors if "unknown_space" in r.getMessage()]
    assert len(unknown) == 1 and event(2).external_event_id in unknown[0] and "space=nowhere" in unknown[0]
    assert any("no retry" in r.getMessage() and event(4).external_event_id in r.getMessage() for r in errors)
    assert SECRET_SUMMARY not in caplog.text and KEY_HEX not in caplog.text
    assert w.calls[0]["headers"]["X-Herdr-Signature-256"][7:] not in caplog.text


def test_missing_result_and_unreadable_200_are_retried() -> None:
    w = FakeWorker(lambda evs: (200, {"v": 1, "results": [
        {"external_event_id": evs[0]["external_event_id"], "status": "delivered", "retry": False}]}))
    clock = FakeClock()
    fwd = make_fwd(w, clock)
    fwd.submit(event(1))
    fwd.submit(event(2))
    fwd.pump()
    assert fwd.pending_ids() == [event(2).external_event_id]
    w.plan = lambda evs: (200, b"not json")
    clock.t += 5
    fwd.pump()
    assert fwd.pending_ids() == [event(2).external_event_id]


@pytest.mark.parametrize("mode", ["failed_retry", "http_503", "network"])
def test_backoff_schedule_5s_30s_2m_10m_then_drop(mode: str, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)

    def plan(evs: list[dict[str, Any]]) -> tuple[int, Any]:
        if mode == "network":
            raise ConnectionRefusedError("refused")
        if mode == "http_503":
            return 503, b"upstream"
        return 200, results(evs, "failed", retry=True)

    w = FakeWorker(plan)
    clock = FakeClock(0.0)
    fwd = make_fwd(w, clock)
    fwd.submit(event(1))
    sends_at: list[float] = []
    for t in range(0, 1000):
        clock.t = float(t)
        before = len(w.calls)
        fwd.pump()
        if len(w.calls) > before:
            sends_at.append(clock.t)
    assert sends_at == [0.0, 5.0, 35.0, 155.0, 755.0]
    assert fwd.pending_ids() == []
    assert "giving up on id=" + event(1).external_event_id in caplog.text
    assert "after 5 attempts" in caplog.text


def test_whole_batch_retried_on_5xx_then_delivered() -> None:
    answers = iter([(502, b"bad gateway"), None])

    def plan(evs: list[dict[str, Any]]) -> tuple[int, Any]:
        a = next(answers)
        return a if a else (200, results(evs, "delivered"))

    w = FakeWorker(plan)
    clock = FakeClock()
    fwd = make_fwd(w, clock)
    for i in range(3):
        fwd.submit(event(i))
    fwd.pump()
    assert len(fwd.pending_ids()) == 3
    clock.t += 4.9
    assert fwd.pump() == 0
    clock.t += 0.1
    assert fwd.pump() == 1
    assert w.ids(1) == w.ids(0)  # same batch again, same order
    assert fwd.pending_ids() == []


def test_400_drops_batch_and_401_retries(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    w = FakeWorker(lambda evs: (400, b'{"error":"bad"}'))
    fwd = make_fwd(w)
    fwd.submit(event(1))
    fwd.pump()
    assert fwd.pending_ids() == [] and "malformed" in caplog.text
    w.plan = lambda evs: (401, b"")
    fwd.submit(event(2))
    fwd.pump()
    assert fwd.pending_ids() == [event(2).external_event_id] and "key mismatch or clock skew" in caplog.text


def test_queue_is_bounded_and_drops_oldest(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    fwd = make_fwd(FakeWorker(), max_queue=3)
    for i in range(5):
        fwd.submit(event(i))
    assert fwd.pending_ids() == [event(i).external_event_id for i in (2, 3, 4)]
    drops = [r.getMessage() for r in caplog.records if "queue full" in r.getMessage()]
    assert len(drops) == 2 and event(0).external_event_id in drops[0]
    assert fwd.submit(event(4)) == "duplicate"  # same id already pending


def test_close_flushes_queue_once_and_drops_the_rest(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    w = FakeWorker()
    fwd = make_fwd(w)
    fwd.start()
    fwd.close()  # nothing queued
    fwd2 = make_fwd(w)
    for i in range(60):
        fwd2.submit(event(i))  # thread never started: only the shutdown flush sends
    fwd2.close()
    assert [len(c["payload"]["events"]) for c in w.calls] == [50, 10]
    status, resp = fwd2.deliver(event(99))
    assert status == 503 and resp["status"] == "stopped"
    w3 = FakeWorker(lambda evs: (503, b""))
    fwd3 = make_fwd(w3)
    fwd3.submit(event(1))
    fwd3.close()
    assert len(w3.calls) == 1 and fwd3.pending_ids() == []
    assert "shutting down; dropping undelivered id=" + event(1).external_event_id in caplog.text


def test_sender_thread_delivers_without_pump() -> None:
    got = threading.Event()
    w = FakeWorker()
    orig = w.plan

    def plan(evs: list[dict[str, Any]]) -> tuple[int, Any]:
        got.set()
        return orig(evs)

    w.plan = plan
    fwd = WorkerForwarder("https://w.test", KEY, "fwd", sender=w)
    fwd.start()
    try:
        assert fwd.deliver(event(1))[0] == 202
        assert got.wait(5)
    finally:
        fwd.close()
    assert len(w.calls) == 1


def test_default_sender_against_local_server_no_redirects() -> None:
    srv, seen = _local_worker()
    try:
        url = f"http://127.0.0.1:{srv.server_address[1]}"
        body = encode_body([])
        status, _ = worker_forwarder.urllib_sender(url + "/hooks/herdr", body, {"X-A": "1"}, 5)
        assert status == 401  # unsigned: HTTP error statuses come back, not raised
        ts = str(int(time.time()))
        headers = worker_forwarder.build_headers(KEY, ts, body, "fwd")
        status, raw = worker_forwarder.urllib_sender(url + "/hooks/herdr", body, headers, 5)
        assert status == 200 and json.loads(raw)["v"] == 1
        status, _ = worker_forwarder.urllib_sender(url + "/redirect", b"{}", {}, 5)
        assert status == 302
        status, _ = worker_forwarder.urllib_sender(url + "/boom", b"{}", {}, 5)
        assert status == 500
    finally:
        srv.shutdown()
        srv.server_close()
    with pytest.raises(ForwarderConfigError):
        WorkerForwarder("http://worker.example.test", KEY, "fwd")  # plain http only on loopback


# --- key file ------------------------------------------------------------------------------------


def test_key_file_must_be_private(tmp_path: Path) -> None:
    good = write_key(tmp_path / "s1" / "k.key")
    assert load_forwarder_key(good) == KEY
    with pytest.raises(ForwarderConfigError, match="0600"):
        load_forwarder_key(write_key(tmp_path / "s2" / "k.key", mode=0o644))
    with pytest.raises(ForwarderConfigError, match="0600"):
        load_forwarder_key(write_key(tmp_path / "s3" / "k.key", mode=0o640))
    with pytest.raises(ForwarderConfigError, match="0700"):
        load_forwarder_key(write_key(tmp_path / "s4" / "k.key", dir_mode=0o755))
    with pytest.raises(ForwarderConfigError, match="64 lowercase hex"):
        load_forwarder_key(write_key(tmp_path / "s5" / "k.key", value=KEY_HEX.upper()))
    link_dir = tmp_path / "s6"
    link_dir.mkdir(mode=0o700)
    (link_dir / "k.key").symlink_to(good)
    with pytest.raises(ForwarderConfigError, match="symlink"):
        load_forwarder_key(link_dir / "k.key")
    with pytest.raises(ForwarderConfigError, match="does not exist"):
        load_forwarder_key(tmp_path / "s1" / "missing.key")


def test_init_key_and_print_key_hash_cli(tmp_path: Path) -> None:
    key = tmp_path / "newsecrets" / "herdr_forwarder.key"
    script = str(FORWARDER_DIR / "worker_forwarder.py")
    first = subprocess.run([sys.executable, script, "init-key", str(key)], capture_output=True, text=True,
                           timeout=30)
    assert first.returncode == 0, first.stderr
    value = key.read_text()
    assert len(value) == 64 and value == value.strip() and int(value, 16) >= 0
    assert (os.stat(key).st_mode & 0o777) == 0o600 and (os.stat(key.parent).st_mode & 0o777) == 0o700
    assert value not in first.stdout + first.stderr
    second = subprocess.run([sys.executable, script, "init-key", str(key)], capture_output=True, text=True,
                            timeout=30)
    assert second.returncode != 0 and "refusing to overwrite" in second.stderr and key.read_text() == value
    h = subprocess.run([sys.executable, script, "print-key-hash", str(key)], capture_output=True, text=True,
                       timeout=30)
    assert h.returncode == 0 and h.stdout.strip() == hashlib.sha256(value.encode()).hexdigest()
    assert value not in h.stdout + h.stderr
    env = {**os.environ, "HERDR_FORWARDER_KEY_FILE": str(key)}
    h2 = subprocess.run([sys.executable, script, "print-key-hash"], capture_output=True, text=True, timeout=30,
                        env=env)
    assert h2.stdout == h.stdout
    os.chmod(key, 0o644)
    h3 = subprocess.run([sys.executable, script, "print-key-hash", str(key)], capture_output=True, text=True,
                        timeout=30)
    assert h3.returncode != 0 and h3.stdout == "" and value not in h3.stderr


# --- herdr_forwarder integration -----------------------------------------------------------------


def _args(*argv: str) -> argparse.Namespace:
    return herdr_forwarder.build_parser().parse_args(list(argv))


def _run_forwarder_in_thread(args: argparse.Namespace,
                             stop: threading.Event) -> tuple[threading.Thread, list[int]]:
    rc: list[int] = []
    t = threading.Thread(target=lambda: rc.append(herdr_forwarder.run_forwarder(args, stop_flag=stop)),
                         daemon=True)
    t.start()
    return t, rc


def _spaces(tmp_path: Path) -> Path:
    spaces = tmp_path / "cfg" / "spaces.json"
    spaces.parent.mkdir(exist_ok=True)
    spaces.write_text(json.dumps({"spaces": {"example": {"agent_name": "ExampleAgent"},
                                             "build": {"agent_name": "BuildAgent"}}}))
    return spaces


def test_cli_has_only_worker_delivery() -> None:
    a = _args()
    assert a.worker_url is None and a.forwarder_key_file is None and a.forwarder_id is None
    assert a.config is None and a.socket == herdr_forwarder.DEFAULT_SOCKET_PATH and a.dry_run is False
    for legacy in ("deliver", "secrets", "hooks", "no_hooks", "server_slug", "server_id", "ttl_seconds"):
        assert not hasattr(a, legacy), legacy
    assert not hasattr(herdr_forwarder, "RaftEventClient")


def test_refuses_bad_key_or_missing_url(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("HERDR_FORWARDER_KEY_FILE", raising=False)
    loose = write_key(tmp_path / "sec" / "k.key", mode=0o644)
    spaces = _spaces(tmp_path)
    for argv in (["--worker-url", "https://w.test", "--forwarder-key-file", str(loose)],
                 ["--forwarder-key-file", str(loose)],
                 ["--worker-url", "https://w.test"]):
        stop = threading.Event()
        t, rc = _run_forwarder_in_thread(_args("--config", str(spaces), "--socket", "", *argv), stop)
        t.join(10)
        assert rc == [2], argv


def test_refuses_missing_spaces_config(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    stop = threading.Event()
    t, rc = _run_forwarder_in_thread(_args("--config", str(tmp_path / "missing.json"), "--socket", "",
                                           "--dry-run"), stop)
    t.join(10)
    assert rc == [2]
    assert "spaces.example.json" in caplog.text


def _local_worker(key: bytes = KEY) -> tuple[ThreadingHTTPServer, list[dict[str, Any]]]:
    seen: list[dict[str, Any]] = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            pass

        def do_POST(self) -> None:  # noqa: N802
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/hooks/herdr")
                self.end_headers()
                return
            if self.path != "/hooks/herdr":
                self.send_response(500)
                self.end_headers()
                return
            ts = self.headers.get("X-Herdr-Timestamp") or ""
            want = "sha256=" + hmac.new(key, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
            ok = hmac.compare_digest(want, self.headers.get("X-Herdr-Signature-256") or "")
            fresh = ts.isdigit() and abs(time.time() - int(ts)) <= 300
            payload = json.loads(body) if body else {}
            seen.append({"ok": ok and fresh, "forwarder": self.headers.get("X-Herdr-Forwarder"),
                         "payload": payload})
            out = json.dumps(results(payload.get("events", []), "delivered") if ok and fresh else {"error": "x"})
            self.send_response(200 if ok and fresh else 401)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(out.encode())

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, seen


def test_relay_socket_events_go_through_forwarder(tmp_path: Path) -> None:
    w = FakeWorker()
    fwd = make_fwd(w)
    router = TerminalRouter({"example": AgentTarget(space="example", agent_name="ExampleAgent")})
    sock = str(tmp_path / "r.sock")
    server = RelaySocketServer(socket_path=sock, resolve_target=router.resolve_target, deliver=fwd.deliver)
    server.start()
    try:
        resp = send_relay_note(socket_path=sock, space="Example", summary="review done", ref="herdr:t3",
                               event_id="relay-1")
    finally:
        server.stop()
    assert resp["ok"] is True and resp["http_status"] == 202 and resp["status"] == "queued"
    assert resp["id"] == "relay-1"
    fwd.pump()
    (ev,) = w.calls[0]["payload"]["events"]
    assert ev == {"space": "example", "external_event_id": "relay-1", "summary": "review done",
                  "object_ref": "herdr:t3", "machine": "relay", "transition": "relay", "immediate": True}


FAKE_HC = r'''#!{python}
import json, os, sys
marker = {marker!r}
if os.path.exists(marker):
    sys.exit(0)
open(marker, "w").close()
def ev(seq, term, typ, data):
    return {{"jsonrpc": "2.0", "method": "event", "params": {{"seq": seq, "terminal": term, "type": typ, "data": data}}}}
lines = [
    {{"seq": 100, "terminals": [
        {{"address": "example/t9", "name": "b", "labels": {{"herdr.space": "Example"}}, "state": "live",
          "status": {{"app": "codex", "state": "working"}}, "turn": 3}},
        {{"address": "t2", "name": "w", "labels": {{"herdr.space": "build"}}, "state": "live",
          "status": {{"app": "codex", "state": "working"}}, "turn": 2}}]}},
    ev(101, "example/t9", "status", {{"status": {{"app": "codex", "state": "idle"}}}}),
    ev(102, "t2", "finished", {{"exit_code": 0}}),
]
for line in lines:
    print(json.dumps(line), flush=True)
'''


def test_end_to_end_hc_and_relay_socket_to_local_worker(tmp_path: Path) -> None:
    srv, seen = _local_worker()
    key = write_key(tmp_path / "sec" / "fwd.key")
    spaces = _spaces(tmp_path)
    hc = tmp_path / "fake-hc"
    hc.write_text(FAKE_HC.format(python=sys.executable, marker=str(tmp_path / "hc-ran")))
    hc.chmod(0o755)
    sock = str(tmp_path / "b.sock")
    args = _args("--worker-url", f"http://127.0.0.1:{srv.server_address[1]}",
                 "--forwarder-key-file", str(key), "--forwarder-id", "fwd-test", "--config", str(spaces),
                 "--socket", sock, "--hc-bin", str(hc), "--debounce-seconds", "0.05")
    stop = threading.Event()
    t, rc = _run_forwarder_in_thread(args, stop)
    try:
        deadline = time.time() + 10
        while not os.path.exists(sock) and time.time() < deadline:
            time.sleep(0.02)
        resp = send_relay_note(socket_path=sock, space="example", summary="relay note", event_id="relay-e2e")
        assert resp["ok"] is True and resp["status"] == "queued"
        want = {"herdr:example/t9:seq:101:status:idle", "herdr:t2:seq:102:finished", "relay-e2e"}
        while time.time() < deadline:
            got = {e["external_event_id"] for s in seen for e in s["payload"]["events"]}
            if want <= got:
                break
            time.sleep(0.05)
    finally:
        stop.set()
        t.join(15)
        srv.shutdown()
        srv.server_close()
    assert rc == [0]
    assert all(s["ok"] and s["forwarder"] == "fwd-test" for s in seen)
    events = {e["external_event_id"]: e for s in seen for e in s["payload"]["events"]}
    assert set(events) == want
    assert events["herdr:example/t9:seq:101:status:idle"]["space"] == "example"
    assert events["herdr:example/t9:seq:101:status:idle"]["machine"] == "example"
    assert events["herdr:example/t9:seq:101:status:idle"]["immediate"] is False
    assert events["herdr:t2:seq:102:finished"]["space"] == "build"
    assert events["herdr:t2:seq:102:finished"]["machine"] == "local"
    assert events["relay-e2e"]["transition"] == "relay"
