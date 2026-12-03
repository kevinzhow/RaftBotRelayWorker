#!/usr/bin/env python3
"""herdr forwarder: watch herdr terminals and forward notable transitions to the Raft ingress Worker.

Subscribes to `hc events --json` (local terminals and every connected remote machine), turns terminal
transitions of terminals labelled `herdr.space=<name>` into events (with debounce and noise filtering),
accepts proactive relay notes on a mode-0600 Unix socket, and hands everything to `worker_forwarder`,
which POSTs HMAC-signed batches to `<worker-url>/hooks/herdr`. The Worker wakes the Raft agent that owns
the space. This process never holds a Raft credential.

Contract: docs/herdr-forwarder-contract.md (version 1).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from worker_forwarder import ForwarderConfigError, WorkerForwarder, forwarder_from_options

DEFAULT_SOCKET_PATH = "/tmp/herdr-bridge.sock"
DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "spaces.json"
DEFAULT_DEBOUNCE_SECONDS = 2.0
DEFAULT_STARTUP_BLOCKED_DEBOUNCE_SECONDS = 8.0
MAX_SUMMARY_LEN = 1900
MAX_SOCKET_LINE_BYTES = 65536

NOTIFY_STATUS_STATES = frozenset({"idle", "done", "blocked", "error"})
IMMEDIATE_TRANSITIONS = frozenset({"finished", "lost", "status:blocked", "status:error"})

SENSITIVE_KEYS = frozenset(
    {
        "access_token",
        "refresh_token",
        "id_token",
        "token",
        "client_secret",
        "secret",
        "authorization",
    }
)

LOG = logging.getLogger("herdr_forwarder")


@dataclass(frozen=True)
class AgentTarget:
    """A configured space. agent_id / agent_name are optional and informational here: the Worker's
    SPACES config decides which agent a space wakes."""

    space: str
    agent_id: str | None = None
    agent_name: str | None = None

    def key(self) -> str:
        return self.agent_id or self.agent_name or self.space


@dataclass
class TerminalRecord:
    address: str
    name: str = ""
    space: str = ""
    tab: str = ""
    state: str = "live"
    status_state: str | None = None
    status_app: str | None = None
    status_kind: str | None = None
    status_msg: str | None = None
    turn: int = 0
    exit_code: int | None = None
    signal_name: str | None = None
    has_worked: bool = False


@dataclass(frozen=True)
class BridgeEvent:
    address: str
    machine: str
    space: str
    target: AgentTarget
    transition: str
    seq: int
    summary: str
    external_event_id: str
    object_ref: str
    immediate: bool = False
    delay_seconds: float | None = None


def redact_dict(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: ("<REDACTED>" if k.lower() in SENSITIVE_KEYS else redact_dict(v))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [redact_dict(v) for v in obj]
    return obj


def parse_machine(address: str) -> str:
    if "/" in address:
        return address.split("/", 1)[0]
    return "local"


def _clean_line(text: str) -> str:
    return " ".join(text.replace("\r", " ").replace("\n", " ").split())


def format_summary(rec: TerminalRecord, transition: str, detail: str = "") -> str:
    machine = parse_machine(rec.address)
    label_part = f" name={rec.name}" if rec.name else ""
    tab_part = f" tab={rec.tab}" if rec.tab else ""
    app_part = f" app={rec.status_app}" if rec.status_app else ""
    detail_part = f" detail={_clean_line(detail)}" if detail else ""
    raw = (
        f"Herdr terminal {rec.address} (machine={machine} space={rec.space}"
        f"{label_part}{tab_part}{app_part}) {transition} turn={rec.turn}{detail_part}"
    )
    cleaned = _clean_line(raw)
    if len(cleaned) > MAX_SUMMARY_LEN:
        return cleaned[: MAX_SUMMARY_LEN - 3] + "..."
    return cleaned


def terminal_from_snapshot(raw: dict[str, Any]) -> TerminalRecord:
    labels = raw.get("labels") or {}
    status = raw.get("status") or {}
    status_state = status.get("state") if isinstance(status, dict) else None
    turn = int(raw.get("turn") or 0)
    return TerminalRecord(
        address=str(raw.get("address") or ""),
        name=str(raw.get("name") or ""),
        space=str(labels.get("herdr.space") or "").strip().lower(),
        tab=str(labels.get("herdr.tab") or "").strip(),
        state=str(raw.get("state") or "live"),
        status_state=status_state,
        status_app=status.get("app") if isinstance(status, dict) else None,
        status_kind=status.get("kind") if isinstance(status, dict) else None,
        status_msg=status.get("msg") if isinstance(status, dict) else None,
        turn=turn,
        exit_code=raw.get("exit_code"),
        signal_name=raw.get("signal"),
        has_worked=(status_state == "working" or turn > 0),
    )


class TerminalRouter:
    """Pure stateful tracker turning hc events JSON lines into BridgeEvents."""

    def __init__(
        self,
        space_map: dict[str, AgentTarget],
        allow_spaces: frozenset[str] | None = None,
        startup_blocked_debounce_seconds: float = DEFAULT_STARTUP_BLOCKED_DEBOUNCE_SECONDS,
        on_cancel: Callable[[str], None] | None = None,
    ) -> None:
        self._space_map = {k.lower(): v for k, v in space_map.items()}
        self._allow_spaces = (
            frozenset(s.lower() for s in allow_spaces) if allow_spaces is not None else None
        )
        self._startup_blocked_debounce_seconds = startup_blocked_debounce_seconds
        self._on_cancel = on_cancel
        self._terminals: dict[str, TerminalRecord] = {}
        self.last_seq: int = 0

    def _cancel(self, address: str) -> None:
        if self._on_cancel is not None:
            self._on_cancel(address)

    def resolve_target(self, space: str) -> AgentTarget | None:
        key = space.strip().lower()
        if not key:
            return None
        if self._allow_spaces is not None and key not in self._allow_spaces:
            return None
        if key in self._space_map:
            return self._space_map[key]
        return None

    def apply_snapshot(self, seq: int, terminals: list[dict[str, Any]]) -> None:
        self.last_seq = seq
        self._terminals.clear()
        for item in terminals:
            rec = terminal_from_snapshot(item)
            if rec.address:
                self._terminals[rec.address] = rec

    def process_line(self, line: str) -> BridgeEvent | None:
        line = line.strip()
        if not line:
            return None
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            LOG.warning("Ignoring non-JSON line from hc events (len=%d)", len(line))
            return None
        if not isinstance(msg, dict):
            return None

        # Initial snapshot (SubscribeResult) has "terminals" and "seq" without "jsonrpc"
        if "terminals" in msg and "seq" in msg and "method" not in msg:
            self.apply_snapshot(int(msg["seq"]), list(msg.get("terminals") or []))
            return None

        method = msg.get("method")
        params = msg.get("params") or {}

        if method == "heartbeat":
            return None

        if method == "missed":
            snap_seq = int(params.get("seq") or 0)
            self.apply_snapshot(snap_seq, list(params.get("terminals") or []))
            return None

        if method != "event":
            return None

        seq = int(params.get("seq") or 0)
        if seq and seq <= self.last_seq:
            return None
        if seq:
            self.last_seq = seq

        address = str(params.get("terminal") or "")
        ev_type = str(params.get("type") or "")
        data = params.get("data") or {}
        if not address:
            return None

        if ev_type == "created":
            term_data = data.get("terminal") if isinstance(data, dict) and "terminal" in data else data
            if isinstance(term_data, dict):
                rec = terminal_from_snapshot({**term_data, "address": address})
                self._terminals[address] = rec
            return None

        rec = self._terminals.get(address)
        if rec is None:
            rec = TerminalRecord(address=address)
            self._terminals[address] = rec

        if ev_type == "labels":
            labels = data.get("labels") if isinstance(data, dict) and "labels" in data else data
            if isinstance(labels, dict):
                if "herdr.space" in labels:
                    rec.space = str(labels.get("herdr.space") or "").strip().lower()
                if "herdr.tab" in labels:
                    rec.tab = str(labels.get("herdr.tab") or "").strip()
            return None

        if ev_type == "turn":
            if isinstance(data, dict) and "turn" in data:
                rec.turn = int(data["turn"])
                if rec.turn > 0:
                    rec.has_worked = True
            return None

        if ev_type == "removed":
            self._terminals.pop(address, None)
            self._cancel(address)
            return None

        if ev_type == "status":
            status_obj = data.get("status") if isinstance(data, dict) and "status" in data else data
            if not isinstance(status_obj, dict):
                return None
            prev_state = rec.status_state
            new_state = status_obj.get("state")
            rec.status_state = new_state
            if "app" in status_obj:
                rec.status_app = status_obj.get("app")
            rec.status_kind = status_obj.get("kind")
            rec.status_msg = status_obj.get("msg")

            if new_state == "working":
                rec.has_worked = True
                self._cancel(address)
                return None

            if new_state not in NOTIFY_STATUS_STATES or new_state == prev_state:
                return None

            # Only emit status:idle after working or error; cancel any pending startup blocked timer.
            if new_state == "idle" and prev_state not in ("working", "error"):
                self._cancel(address)
                return None

            target = self.resolve_target(rec.space)
            if target is None:
                return None

            transition = f"status:{new_state}"
            detail_parts = [p for p in (rec.status_kind, rec.status_msg) if p]
            summary = format_summary(
                rec,
                f"transitioned {prev_state or 'unknown'}->{new_state}",
                " - ".join(detail_parts),
            )
            is_startup_blocked = (
                new_state == "blocked"
                and rec.turn == 0
                and (
                    prev_state is None
                    or "trust this folder" in (rec.status_msg or "").lower()
                )
            )
            immediate = False if is_startup_blocked else (transition in IMMEDIATE_TRANSITIONS)
            delay_seconds = self._startup_blocked_debounce_seconds if is_startup_blocked else None
            return BridgeEvent(
                address=address,
                machine=parse_machine(address),
                space=rec.space,
                target=target,
                transition=transition,
                seq=seq,
                summary=summary,
                external_event_id=f"herdr:{address}:seq:{seq}:{transition}"[:200],
                object_ref=f"herdr:{address}",
                immediate=immediate,
                delay_seconds=delay_seconds,
            )

        if ev_type in ("finished", "lost"):
            rec.state = ev_type
            if isinstance(data, dict):
                rec.exit_code = data.get("exit_code", rec.exit_code)
                rec.signal_name = data.get("signal", rec.signal_name)

            target = self.resolve_target(rec.space)
            if target is None:
                return None

            detail = ""
            if ev_type == "finished":
                detail = f"exit_code={rec.exit_code}"
                if rec.signal_name:
                    detail += f" signal={rec.signal_name}"
            summary = format_summary(rec, ev_type, detail)
            return BridgeEvent(
                address=address,
                machine=parse_machine(address),
                space=rec.space,
                target=target,
                transition=ev_type,
                seq=seq,
                summary=summary,
                external_event_id=f"herdr:{address}:seq:{seq}:{ev_type}"[:200],
                object_ref=f"herdr:{address}",
                immediate=True,
            )

        return None


class EventDebouncer:
    """Coalesces rapid non-immediate events per terminal before dispatching."""

    def __init__(
        self,
        delay_seconds: float,
        dispatch: Callable[[BridgeEvent], None],
    ) -> None:
        self._delay = delay_seconds
        self._dispatch = dispatch
        self._lock = threading.Lock()
        self._pending: dict[str, tuple[BridgeEvent, threading.Timer]] = {}

    def submit(self, event: BridgeEvent) -> None:
        delay = self._delay if event.delay_seconds is None else event.delay_seconds
        if event.immediate or delay <= 0:
            self.cancel(event.address)
            self._dispatch(event)
            return

        with self._lock:
            existing = self._pending.pop(event.address, None)
            if existing is not None:
                existing[1].cancel()
            timer = threading.Timer(delay, self._fire, args=(event.address, event.external_event_id))
            timer.daemon = True
            self._pending[event.address] = (event, timer)
            timer.start()

    def cancel(self, address: str) -> None:
        with self._lock:
            existing = self._pending.pop(address, None)
            if existing is not None:
                existing[1].cancel()

    def _fire(self, address: str, expected_event_id: str) -> None:
        with self._lock:
            item = self._pending.get(address)
            if item is None or item[0].external_event_id != expected_event_id:
                return
            self._pending.pop(address, None)
        self._dispatch(item[0])

    def flush(self) -> None:
        with self._lock:
            items = list(self._pending.values())
            self._pending.clear()
        for ev, timer in items:
            timer.cancel()
            self._dispatch(ev)


def handle_relay_payload(
    payload: Any,
    resolve_target: Callable[[str], AgentTarget | None],
    deliver: Callable[[BridgeEvent], tuple[int, dict[str, Any]]] | None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Validate a Unix-socket relay JSON object and hand it to `deliver` (the Worker forwarder)."""
    if not isinstance(payload, dict):
        return {"ok": False, "error": "invalid_payload"}

    space_raw = payload.get("space")
    if not isinstance(space_raw, str) or not space_raw.strip():
        return {"ok": False, "error": "missing_space"}

    target = resolve_target(space_raw)
    if target is None:
        return {"ok": False, "error": "unknown_or_disallowed_space", "space": space_raw.strip()}

    summary_raw = payload.get("summary")
    if not isinstance(summary_raw, str):
        return {"ok": False, "error": "missing_summary"}
    summary = _clean_line(summary_raw)
    if not summary:
        return {"ok": False, "error": "empty_summary"}
    if len(summary) > MAX_SUMMARY_LEN:
        summary = summary[: MAX_SUMMARY_LEN - 3] + "..."

    ref_raw = payload.get("ref")
    object_ref = (
        ref_raw.strip()
        if isinstance(ref_raw, str) and ref_raw.strip()
        else f"herdr:relay:{target.space}"
    )

    event_id_raw = payload.get("event_id")
    external_event_id = (
        event_id_raw.strip()[:200]
        if isinstance(event_id_raw, str) and event_id_raw.strip()
        else f"herdr:relay:{target.space}:{uuid.uuid4().hex[:16]}"
    )

    event = BridgeEvent(
        address=object_ref,
        machine="relay",
        space=target.space,
        target=target,
        transition="relay",
        seq=0,
        summary=summary,
        external_event_id=external_event_id,
        object_ref=object_ref,
        immediate=True,
    )

    if dry_run or deliver is None:
        LOG.info(
            "[DRY-RUN][RELAY] target=%s (%s) id=%s ref=%s summary=%s",
            event.space,
            event.target.key(),
            event.external_event_id,
            event.object_ref,
            event.summary,
        )
        return {
            "ok": True,
            "http_status": 202,
            "status": "dry_run",
            "delivery": "wake",
            "id": external_event_id,
        }

    try:
        status, data = deliver(event)
    except Exception as exc:  # noqa: BLE001
        LOG.error("Relay delivery failed for %s: %s", external_event_id, exc)
        return {"ok": False, "error": "delivery_failed", "id": external_event_id}

    safe_data = redact_dict(data) if isinstance(data, dict) else {}
    ok = status in (200, 202)
    LOG.info(
        "Relay delivered target=%s id=%s ref=%s HTTP=%d status=%s delivery=%s",
        event.space,
        event.external_event_id,
        event.object_ref,
        status,
        safe_data.get("status"),
        safe_data.get("delivery"),
    )
    resp: dict[str, Any] = {
        "ok": ok,
        "http_status": status,
        "status": safe_data.get("status"),
        "delivery": safe_data.get("delivery"),
        "id": safe_data.get("id") or external_event_id,
    }
    if not ok:
        resp["error"] = safe_data.get("error") or safe_data.get("message") or f"http_{status}"
    return resp


class _RelayUnixServer(socketserver.ThreadingUnixStreamServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        socket_path: str,
        handler_fn: Callable[[Any], dict[str, Any]],
    ) -> None:
        self.handler_fn = handler_fn
        super().__init__(socket_path, _RelayConnectionHandler)


class _RelayConnectionHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        try:
            raw = self.rfile.readline(MAX_SOCKET_LINE_BYTES + 1)
            if not raw:
                return
            if len(raw) > MAX_SOCKET_LINE_BYTES:
                resp: dict[str, Any] = {"ok": False, "error": "line_too_long"}
            else:
                line = raw.decode("utf-8", errors="replace").strip()
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    resp = {"ok": False, "error": "invalid_json"}
                else:
                    server: _RelayUnixServer = self.server  # type: ignore[assignment]
                    resp = server.handler_fn(payload)
            out = (json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8")
            self.wfile.write(out)
            self.wfile.flush()
        except OSError:
            return


class RelaySocketServer:
    """Mode-0600 local Unix domain socket server for proactive relay forwarding."""

    def __init__(
        self,
        socket_path: str,
        resolve_target: Callable[[str], AgentTarget | None],
        deliver: Callable[[BridgeEvent], tuple[int, dict[str, Any]]] | None,
        dry_run: bool = False,
    ) -> None:
        self.socket_path = socket_path
        self._resolve_target = resolve_target
        self._deliver = deliver
        self._dry_run = dry_run
        self._server: _RelayUnixServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        path = Path(self.socket_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() or path.is_symlink():
            path.unlink()

        old_umask = os.umask(0o177)
        try:
            self._server = _RelayUnixServer(
                self.socket_path,
                lambda payload: handle_relay_payload(
                    payload,
                    resolve_target=self._resolve_target,
                    deliver=self._deliver,
                    dry_run=self._dry_run,
                ),
            )
            os.chmod(self.socket_path, 0o600)
        finally:
            os.umask(old_umask)

        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.25},
            name="herdr-forwarder-relay-sock",
            daemon=True,
        )
        self._thread.start()
        LOG.info("Listening on relay socket %s (mode 0600)", self.socket_path)

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        path = Path(self.socket_path)
        if path.exists():
            try:
                path.unlink()
            except OSError:
                pass


def load_space_map(config_path: Path) -> dict[str, AgentTarget]:
    """Read spaces.json: {"spaces": {"<space>": {"agent_id"?, "agent_name"?} or "<agent name>"}}.

    Same shape as the Worker's SPACES variable. Only the keys matter to the forwarder: a terminal or relay
    note whose space is not listed here is never forwarded.
    """
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    spaces = raw.get("spaces") if isinstance(raw, dict) and "spaces" in raw else raw
    if not isinstance(spaces, dict):
        raise ValueError(f"{config_path}: expected an object of spaces")
    result: dict[str, AgentTarget] = {}
    for space, spec in spaces.items():
        key = str(space).strip().lower()
        if isinstance(spec, str):
            result[key] = AgentTarget(space=key, agent_name=spec)
        elif isinstance(spec, dict):
            result[key] = AgentTarget(
                space=key,
                agent_id=spec.get("agent_id"),
                agent_name=spec.get("agent_name"),
            )
    return result


def run_forwarder(args: argparse.Namespace, stop_flag: threading.Event | None = None) -> int:
    config_path = Path(args.config) if args.config else DEFAULT_CONFIG_PATH
    try:
        space_map = load_space_map(config_path)
    except (OSError, ValueError) as exc:
        LOG.error("Spaces config %s not usable: %s (copy spaces.example.json to spaces.json)", config_path, exc)
        return 2
    if not space_map:
        LOG.warning("Spaces config %s lists no spaces; nothing will be forwarded", config_path)
    allow_spaces = (
        frozenset(s.strip().lower() for s in args.allow_spaces.split(",") if s.strip())
        if args.allow_spaces
        else None
    )
    forwarder: WorkerForwarder | None = None
    if not args.dry_run:
        try:
            forwarder = forwarder_from_options(
                args.worker_url, args.forwarder_key_file, args.forwarder_id or socket.gethostname()
            )
        except ForwarderConfigError as exc:
            LOG.error("Worker forwarder NOT started: %s", exc)
            return 2
        forwarder.start()
    send: Callable[[BridgeEvent], tuple[int, dict[str, Any]]] | None = (
        forwarder.deliver if forwarder is not None else None
    )

    def dispatch(event: BridgeEvent) -> None:
        if forwarder is None:
            LOG.info(
                "[DRY-RUN] target=%s (%s) id=%s summary=%s",
                event.space,
                event.target.key(),
                event.external_event_id,
                event.summary,
            )
            return
        forwarder.submit(event)

    debouncer = EventDebouncer(args.debounce_seconds, dispatch)
    router = TerminalRouter(
        space_map=space_map,
        allow_spaces=allow_spaces,
        startup_blocked_debounce_seconds=args.startup_blocked_debounce_seconds,
        on_cancel=debouncer.cancel,
    )
    relay_server: RelaySocketServer | None = None
    if args.socket:
        relay_server = RelaySocketServer(
            socket_path=args.socket,
            resolve_target=router.resolve_target,
            deliver=send,
            dry_run=args.dry_run,
        )
        relay_server.start()

    if stop_flag is None:
        stop_flag = threading.Event()
    stop = stop_flag

    def handle_signal(signum: int, _frame: Any) -> None:
        LOG.info("Received signal %d; shutting down", signum)
        stop.set()

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGINT, handle_signal)
        signal.signal(signal.SIGTERM, handle_signal)

    hc_bin = args.hc_bin
    reconnect_backoff = 1.0
    try:
        while not stop_flag.is_set():
            LOG.info("Starting %s events --json", hc_bin)
            proc = subprocess.Popen(
                [hc_bin, "events", "--json"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            assert proc.stdout is not None
            try:
                for line in proc.stdout:
                    if stop_flag.is_set():
                        break
                    ev = router.process_line(line)
                    if ev is not None:
                        debouncer.submit(ev)
                    reconnect_backoff = 1.0
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
            if not stop_flag.is_set():
                LOG.warning(
                    "hc events exited (code=%s); reconnecting in %.1fs",
                    proc.returncode,
                    reconnect_backoff,
                )
                stop_flag.wait(reconnect_backoff)
                reconnect_backoff = min(reconnect_backoff * 2.0, 30.0)
    finally:
        if relay_server is not None:
            relay_server.stop()
        debouncer.flush()
        if forwarder is not None:
            forwarder.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Forward herdr (hc) terminal events and relay notes to the Raft ingress Worker."
    )
    parser.add_argument(
        "--config",
        default=None,
        help=f"spaces.json mapping herdr.space names (default: {DEFAULT_CONFIG_PATH.name} beside this script)",
    )
    parser.add_argument(
        "--socket",
        default=DEFAULT_SOCKET_PATH,
        help="Unix domain socket path for proactive relay notes (empty string disables)",
    )
    parser.add_argument("--worker-url", default=None, help="Worker origin, https:// (POSTs to <url>/hooks/herdr)")
    parser.add_argument(
        "--forwarder-key-file",
        default=None,
        help="0600 file with the 64-hex forwarder key (default: $HERDR_FORWARDER_KEY_FILE)",
    )
    parser.add_argument(
        "--forwarder-id",
        default=None,
        help="X-Herdr-Forwarder value, informational (default: hostname)",
    )
    parser.add_argument("--hc-bin", default=os.environ.get("HC_BIN", "hc"), help="Path to hc binary")
    parser.add_argument("--allow-spaces", default=None, help="Comma-separated allowlist of herdr.space names")
    parser.add_argument("--debounce-seconds", type=float, default=DEFAULT_DEBOUNCE_SECONDS)
    parser.add_argument(
        "--startup-blocked-debounce-seconds",
        type=float,
        default=DEFAULT_STARTUP_BLOCKED_DEBOUNCE_SECONDS,
        help="Debounce window for turn=0 startup blocked prompts (e.g. Trust this folder?)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Log planned events instead of sending them (no Worker URL or key needed)",
    )
    return parser


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    args = build_parser().parse_args()
    return run_forwarder(args)


if __name__ == "__main__":
    sys.exit(main())
