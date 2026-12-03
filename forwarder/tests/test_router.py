"""Router, debounce, relay socket and relay helper tests (no network, no hc)."""

from __future__ import annotations

import io
import json
import os
import stat
import tempfile
import time
import unittest
from pathlib import Path

from herdr_forwarder import (
    AgentTarget,
    BridgeEvent,
    EventDebouncer,
    RelaySocketServer,
    TerminalRouter,
    load_space_map,
    redact_dict,
)
from herdr_notify import send_relay_note
from herdr_relay import parse_relay_line, run_relay_loop

FORWARDER_DIR = Path(__file__).resolve().parent.parent


def _status_line(seq: int, terminal: str, state: str, **extra: object) -> str:
    status: dict[str, object] = {"app": "agy", "state": state, **extra}
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "method": "event",
            "params": {
                "seq": seq,
                "terminal": terminal,
                "type": "status",
                "data": {"status": status},
            },
        }
    )


class TerminalRouterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.space_map = {
            "example": AgentTarget(space="example", agent_name="ExampleAgent"),
            "build": AgentTarget(space="build", agent_name="BuildAgent"),
            "docs": AgentTarget(space="docs", agent_name="DocsAgent"),
            "ops": AgentTarget(space="ops", agent_name="OpsAgent"),
        }

    def test_snapshot_and_working_to_idle_routes_to_target(self) -> None:
        router = TerminalRouter(self.space_map, allow_spaces=frozenset({"example"}))
        snapshot = {
            "channel": None,
            "seq": 100,
            "terminals": [
                {
                    "address": "example/t9",
                    "name": "example-build",
                    "labels": {"herdr.space": "Example", "herdr.tab": "ci"},
                    "state": "live",
                    "status": {"app": "codex", "state": "working"},
                    "turn": 4,
                },
                {
                    "address": "example/t18",
                    "name": "build-w24",
                    "labels": {"herdr.space": "build", "herdr.tab": "w24"},
                    "state": "live",
                    "status": {"app": "codex", "state": "working"},
                    "turn": 3,
                },
            ],
        }
        self.assertIsNone(router.process_line(json.dumps(snapshot)))

        # Title spinner updates must be ignored
        title_ev = {
            "jsonrpc": "2.0",
            "method": "event",
            "params": {"seq": 101, "terminal": "example/t9", "type": "title", "data": {"title": "working..."}},
        }
        self.assertIsNone(router.process_line(json.dumps(title_ev)))

        # build is not in allow_spaces -> filtered out
        self.assertIsNone(router.process_line(_status_line(102, "example/t18", "idle", app="codex")))

        # example working -> idle produces a BridgeEvent
        ev = router.process_line(_status_line(103, "example/t9", "idle", app="codex"))
        self.assertIsNotNone(ev)
        assert ev is not None
        self.assertEqual(ev.machine, "example")
        self.assertEqual(ev.space, "example")
        self.assertEqual(ev.target.agent_name, "ExampleAgent")
        self.assertEqual(ev.object_ref, "herdr:example/t9")
        self.assertEqual(ev.external_event_id, "herdr:example/t9:seq:103:status:idle")
        self.assertEqual(
            ev.summary,
            "Herdr terminal example/t9 (machine=example space=example name=example-build tab=ci app=codex) "
            "transitioned working->idle turn=4",
        )
        self.assertIn("working->idle", ev.summary)
        self.assertFalse(ev.immediate)

        # Duplicate / stale seq is ignored
        self.assertIsNone(router.process_line(_status_line(103, "example/t9", "idle", app="codex")))

    def test_finished_and_blocked_are_immediate_after_turn_zero(self) -> None:
        router = TerminalRouter(self.space_map)
        router.apply_snapshot(
            10,
            [
                {
                    "address": "t2",
                    "name": "docs-win",
                    "labels": {"herdr.space": "Docs", "herdr.tab": "win"},
                    "state": "live",
                    "status": {"app": "codex", "state": "working"},
                    "turn": 7,
                }
            ],
        )

        ev1 = router.process_line(
            _status_line(11, "t2", "blocked", app="codex", kind="permission", msg="approve tool")
        )
        self.assertIsNotNone(ev1)
        assert ev1 is not None
        self.assertTrue(ev1.immediate)
        self.assertIn("permission - approve tool", ev1.summary)

        finished = {
            "jsonrpc": "2.0",
            "method": "event",
            "params": {
                "seq": 12,
                "terminal": "t2",
                "type": "finished",
                "data": {"exit_code": 0},
            },
        }
        ev2 = router.process_line(json.dumps(finished))
        self.assertIsNotNone(ev2)
        assert ev2 is not None
        self.assertTrue(ev2.immediate)
        self.assertIn("exit_code=0", ev2.summary)
        self.assertEqual(ev2.machine, "local")
        self.assertEqual(ev2.external_event_id, "herdr:t2:seq:12:finished")

    def test_startup_turn0_trust_folder_blocked_and_idle_suppressed(self) -> None:
        delivered: list[BridgeEvent] = []
        debouncer = EventDebouncer(0.05, delivered.append)
        router = TerminalRouter(
            self.space_map,
            startup_blocked_debounce_seconds=0.12,
            on_cancel=debouncer.cancel,
        )
        created = {
            "jsonrpc": "2.0",
            "method": "event",
            "params": {
                "seq": 1,
                "terminal": "t99",
                "type": "created",
                "data": {
                    "terminal": {
                        "name": "agy-new",
                        "labels": {"herdr.space": "Example"},
                        "state": "live",
                        "turn": 0,
                    }
                },
            },
        }
        self.assertIsNone(router.process_line(json.dumps(created)))

        # unknown -> blocked at turn=0 ("Trust this folder?") must be debounced, not immediate
        ev_blocked = router.process_line(
            _status_line(2, "t99", "blocked", kind="permission", msg="Trust this folder?")
        )
        self.assertIsNotNone(ev_blocked)
        assert ev_blocked is not None
        self.assertFalse(ev_blocked.immediate)
        self.assertEqual(ev_blocked.delay_seconds, 0.12)
        debouncer.submit(ev_blocked)

        # 20ms later: blocked -> idle at turn=0 cancels the pending blocked event and emits nothing
        time.sleep(0.02)
        ev_idle = router.process_line(_status_line(3, "t99", "idle"))
        self.assertIsNone(ev_idle)

        # Wait past the 0.12s startup debounce window -> zero notifications delivered
        time.sleep(0.15)
        self.assertEqual(delivered, [])

    def test_startup_turn0_blocked_fires_if_not_resolved(self) -> None:
        delivered: list[BridgeEvent] = []
        debouncer = EventDebouncer(0.05, delivered.append)
        router = TerminalRouter(
            self.space_map,
            startup_blocked_debounce_seconds=0.06,
            on_cancel=debouncer.cancel,
        )
        router.apply_snapshot(
            1,
            [
                {
                    "address": "t100",
                    "name": "agy-stuck",
                    "labels": {"herdr.space": "ops"},
                    "state": "live",
                    "turn": 0,
                }
            ],
        )
        ev_blocked = router.process_line(
            _status_line(2, "t100", "blocked", kind="permission", msg="Trust this folder?")
        )
        assert ev_blocked is not None
        debouncer.submit(ev_blocked)
        time.sleep(0.11)
        self.assertEqual(len(delivered), 1)
        self.assertEqual(delivered[0].transition, "status:blocked")
        self.assertEqual(delivered[0].space, "ops")

    def test_working_transition_cancels_pending_idle_and_startup_blocked(self) -> None:
        delivered: list[BridgeEvent] = []
        debouncer = EventDebouncer(0.08, delivered.append)
        router = TerminalRouter(
            self.space_map,
            startup_blocked_debounce_seconds=0.08,
            on_cancel=debouncer.cancel,
        )
        router.apply_snapshot(
            10,
            [
                {
                    "address": "t101",
                    "name": "worker",
                    "labels": {"herdr.space": "example"},
                    "state": "live",
                    "status": {"app": "agy", "state": "working"},
                    "turn": 2,
                }
            ],
        )
        # Transient working -> idle -> working cancels pending idle
        ev_idle = router.process_line(_status_line(11, "t101", "idle"))
        assert ev_idle is not None
        debouncer.submit(ev_idle)
        time.sleep(0.02)
        self.assertIsNone(router.process_line(_status_line(12, "t101", "working")))
        time.sleep(0.11)
        self.assertEqual(delivered, [])

    def test_unlabeled_terminal_is_never_routed(self) -> None:
        router = TerminalRouter(self.space_map)
        router.apply_snapshot(
            1,
            [
                {
                    "address": "t50",
                    "name": "misc-shell",
                    "labels": {},
                    "state": "live",
                    "status": {"app": "codex", "state": "working"},
                    "turn": 2,
                }
            ],
        )
        self.assertIsNone(router.process_line(_status_line(2, "t50", "idle")))

    def test_redaction_never_leaks_tokens(self) -> None:
        sample = {
            "access_token": "secret-jwt-value",
            "client_secret": "super-secret",
            "nested": {"Authorization": "Bearer xyz", "status": "ok"},
        }
        redacted = redact_dict(sample)
        self.assertEqual(redacted["access_token"], "<REDACTED>")
        self.assertEqual(redacted["client_secret"], "<REDACTED>")
        self.assertEqual(redacted["nested"]["Authorization"], "<REDACTED>")
        self.assertEqual(redacted["nested"]["status"], "ok")

    def test_debouncer_coalesces_non_immediate_and_flushes_immediate(self) -> None:
        delivered: list[BridgeEvent] = []
        debouncer = EventDebouncer(0.05, delivered.append)
        target = self.space_map["example"]

        ev1 = BridgeEvent(
            address="t1",
            machine="local",
            space="example",
            target=target,
            transition="status:idle",
            seq=1,
            summary="first",
            external_event_id="id-1",
            object_ref="herdr:t1",
            immediate=False,
        )
        ev2 = BridgeEvent(
            address="t1",
            machine="local",
            space="example",
            target=target,
            transition="status:done",
            seq=2,
            summary="second",
            external_event_id="id-2",
            object_ref="herdr:t1",
            immediate=False,
        )
        debouncer.submit(ev1)
        debouncer.submit(ev2)
        time.sleep(0.12)
        self.assertEqual([e.external_event_id for e in delivered], ["id-2"])


class SpacesConfigTests(unittest.TestCase):
    def test_example_spaces_json_loads_both_shapes(self) -> None:
        space_map = load_space_map(FORWARDER_DIR / "spaces.example.json")
        self.assertEqual(set(space_map.keys()), {"example", "build"})
        self.assertEqual(space_map["example"].agent_name, "ExampleAgent")
        self.assertIsNone(space_map["example"].agent_id)
        self.assertEqual(space_map["build"].agent_name, "BuildAgent")

    def test_keys_are_lowercased_and_bare_object_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "spaces.json"
            path.write_text(json.dumps({"Example": {"agent_id": "agent-1"}, "Build": "BuildAgent"}))
            space_map = load_space_map(path)
        self.assertEqual(space_map["example"].agent_id, "agent-1")
        self.assertEqual(space_map["build"].agent_name, "BuildAgent")


class RelaySocketAndHelpersTests(unittest.TestCase):
    def test_parse_relay_line_hc_tag_and_plain(self) -> None:
        self.assertEqual(
            parse_relay_line("<hc from=t3>build green on example</hc>\n", space="docs"),
            ("build green on example", "herdr:t3"),
        )
        self.assertEqual(
            parse_relay_line("<hc from=example/t9>PR ready</hc>", space="build"),
            ("PR ready", "herdr:example/t9"),
        )
        self.assertEqual(
            parse_relay_line("plain status note", space="example"),
            ("plain status note", "herdr:relay:example"),
        )
        self.assertIsNone(parse_relay_line("   \n", space="example"))
        self.assertIsNone(parse_relay_line("<hc from=t3>   </hc>", space="example"))

    def test_unix_socket_relay_end_to_end_with_notify_and_relay_helper(self) -> None:
        space_map = {
            "docs": AgentTarget(space="docs", agent_name="DocsAgent"),
            "build": AgentTarget(space="build", agent_name="BuildAgent"),
        }
        router = TerminalRouter(space_map)
        delivered: list[BridgeEvent] = []

        def fake_deliver(event: BridgeEvent) -> tuple[int, dict[str, object]]:
            delivered.append(event)
            return 202, {
                "status": "queued",
                "delivery": "wake",
                "id": f"evt-{len(delivered)}",
                "access_token": "should-never-appear-in-socket-response",
            }

        with tempfile.TemporaryDirectory() as tmpdir:
            sock_path = os.path.join(tmpdir, "relay.sock")
            server = RelaySocketServer(
                socket_path=sock_path,
                resolve_target=router.resolve_target,
                deliver=fake_deliver,
            )
            server.start()
            try:
                mode = stat.S_IMODE(os.stat(sock_path).st_mode)
                self.assertEqual(mode, 0o600)

                # 1. herdr_notify.send_relay_note -> docs (case-insensitive space)
                resp = send_relay_note(
                    socket_path=sock_path,
                    space="Docs",
                    summary="review complete",
                    ref="herdr:t3",
                    event_id="custom-evt-1",
                )
                self.assertTrue(resp["ok"])
                self.assertEqual(resp["http_status"], 202)
                self.assertEqual(resp["status"], "queued")
                self.assertEqual(resp["delivery"], "wake")
                self.assertEqual(resp["id"], "evt-1")
                self.assertNotIn("access_token", resp)
                self.assertNotIn("should-never-appear", json.dumps(resp))

                # 2. Unknown space rejected cleanly
                bad = send_relay_note(socket_path=sock_path, space="unknown", summary="nope")
                self.assertFalse(bad["ok"])
                self.assertEqual(bad["error"], "unknown_or_disallowed_space")

                # 3. herdr_relay.run_relay_loop parses <hc from=...> and plain lines
                out = io.StringIO()
                count = run_relay_loop(
                    lines=[
                        "\n",
                        "<hc from=t3>worker finished tests</hc>\n",
                        "manual ping\n",
                    ],
                    space="build",
                    socket_path=sock_path,
                    out=out,
                )
                self.assertEqual(count, 2)
                self.assertEqual(len(delivered), 3)
                self.assertEqual(delivered[0].target.agent_name, "DocsAgent")
                self.assertEqual(delivered[0].external_event_id, "custom-evt-1")
                self.assertEqual(delivered[1].target.agent_name, "BuildAgent")
                self.assertEqual(delivered[1].object_ref, "herdr:t3")
                self.assertEqual(delivered[1].summary, "worker finished tests")
                self.assertEqual(delivered[2].object_ref, "herdr:relay:build")
                self.assertEqual(delivered[2].summary, "manual ping")
            finally:
                server.stop()
                self.assertFalse(os.path.exists(sock_path))


if __name__ == "__main__":
    unittest.main()
