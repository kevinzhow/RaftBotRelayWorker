#!/usr/bin/env python3
"""Relay terminal process: forward each stdin line as a relay note to the herdr forwarder socket.

Run it in a terminal named e.g. `example-relay`; child agents then report with
`hc send example-relay "..."` and each line wakes the agent that owns the space.
Lines of the form `<hc from=ADDR>text</hc>` use `herdr:ADDR` as the object ref.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from typing import Callable, Iterable, TextIO

from herdr_notify import DEFAULT_SOCKET_PATH, send_relay_note

HC_TAG_RE = re.compile(r"^<hc\s+from=([^\s>]+)>(.*?)</hc>$", re.IGNORECASE | re.DOTALL)


def parse_relay_line(
    line: str,
    space: str,
    default_ref: str | None = None,
) -> tuple[str, str] | None:
    """Parse a relay stdin line into (summary, object_ref), or None if blank."""
    stripped = line.strip()
    if not stripped:
        return None
    fallback_ref = default_ref or f"herdr:relay:{space.strip().lower()}"
    match = HC_TAG_RE.match(stripped)
    if match:
        addr = match.group(1).strip().strip("\"'")
        body = match.group(2).strip()
        if not body:
            return None
        ref = addr if addr.startswith("herdr:") else f"herdr:{addr}"
        return body, ref
    return stripped, fallback_ref


def run_relay_loop(
    lines: Iterable[str],
    space: str,
    socket_path: str = DEFAULT_SOCKET_PATH,
    default_ref: str | None = None,
    sender: Callable[..., dict] = send_relay_note,
    out: TextIO | None = None,
) -> int:
    stream = out if out is not None else sys.stdout
    forwarded = 0
    for raw_line in lines:
        parsed = parse_relay_line(raw_line, space=space, default_ref=default_ref)
        if parsed is None:
            continue
        summary, ref = parsed
        try:
            resp = sender(socket_path=socket_path, space=space, summary=summary, ref=ref)
        except OSError as exc:
            resp = {"ok": False, "error": f"socket_error: {exc}"}
        stream.write(json.dumps({"ref": ref, "resp": resp}, ensure_ascii=False) + "\n")
        stream.flush()
        if resp.get("ok"):
            forwarded += 1
    return forwarded


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Forward hc send stdin lines from a relay terminal to the herdr forwarder socket."
    )
    parser.add_argument("--space", required=True, help="Target herdr.space (e.g. example)")
    parser.add_argument("--socket", default=DEFAULT_SOCKET_PATH, help="Path to the herdr forwarder Unix socket")
    parser.add_argument("--default-ref", default=None, help="Fallback ref when line lacks <hc from=...>")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    run_relay_loop(
        lines=sys.stdin,
        space=args.space,
        socket_path=args.socket,
        default_ref=args.default_ref,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
