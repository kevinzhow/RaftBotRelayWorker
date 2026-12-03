#!/usr/bin/env python3
"""Zero-secret CLI helper: send one proactive relay note to the herdr forwarder's Unix socket."""

from __future__ import annotations

import argparse
import json
import socket
import sys
from typing import Any

DEFAULT_SOCKET_PATH = "/tmp/herdr-bridge.sock"


def send_relay_note(
    socket_path: str,
    space: str,
    summary: str,
    ref: str | None = None,
    event_id: str | None = None,
    timeout: float = 25.0,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "space": space,
        "summary": summary,
    }
    if ref:
        payload["ref"] = ref
    if event_id:
        payload["event_id"] = event_id

    raw_req = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(socket_path)
        sock.sendall(raw_req)
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        chunks: list[bytes] = []
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
            if b"\n" in chunk:
                break

    raw_resp = b"".join(chunks).decode("utf-8", errors="replace").strip()
    if not raw_resp:
        return {"ok": False, "error": "empty_response"}
    first_line = raw_resp.splitlines()[0]
    try:
        parsed = json.loads(first_line)
    except json.JSONDecodeError:
        return {"ok": False, "error": "invalid_json_response", "raw": first_line}
    return parsed if isinstance(parsed, dict) else {"ok": False, "error": "non_object_response"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Send a proactive relay note to a Raft agent via the herdr forwarder socket."
    )
    parser.add_argument("--space", required=True, help="Target herdr.space (e.g. example)")
    parser.add_argument("--ref", default=None, help="Optional object ref (e.g. herdr:t3)")
    parser.add_argument("--event-id", default=None, help="Optional idempotency key")
    parser.add_argument("--socket", default=DEFAULT_SOCKET_PATH, help="Path to the herdr forwarder Unix socket")
    parser.add_argument("summary", nargs="*", help="Summary text (reads stdin if omitted)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    summary = " ".join(args.summary).strip() if args.summary else sys.stdin.read().strip()
    if not summary:
        print(json.dumps({"ok": False, "error": "empty_summary"}))
        return 2
    try:
        resp = send_relay_note(
            socket_path=args.socket,
            space=args.space,
            summary=summary,
            ref=args.ref,
            event_id=args.event_id,
        )
    except OSError as exc:
        print(json.dumps({"ok": False, "error": f"socket_error: {exc}"}))
        return 1
    print(json.dumps(resp, ensure_ascii=False))
    return 0 if resp.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
