import json
import queue
import socket
import threading
import unittest
from unittest.mock import Mock

from ogm_pi.ipc_server import AppAccess, AppAccessPolicy, IPCServer, PEER_APP_REQUEST_KEY, Subscriber
from ogm_pi.pinmap import PinMap, PinRecord, RegSpan
from ogm_pi.store import RegisterStore


def make_pinmap() -> PinMap:
    pins = [
        PinRecord(
            name="audio_ctrl",
            type="AUDIO_PI_CTRL",
            pin=0,
            args=[16, 0],
            coils=RegSpan(0, 0),
            discretes=RegSpan(0, 0),
            input_regs=RegSpan(0, 6),
            holding_regs=RegSpan(0, 4),
        ),
        PinRecord(
            name="audio_slot_01",
            type="AUDIO_PI_SLOT",
            pin=0,
            args=[],
            coils=RegSpan(0, 0),
            discretes=RegSpan(0, 0),
            input_regs=RegSpan(6, 4),
            holding_regs=RegSpan(4, 9),
        ),
        PinRecord(
            name="RESET",
            type="BOARD_RESET",
            pin=0,
            args=[],
            coils=RegSpan(0, 1),
            discretes=RegSpan(0, 0),
            input_regs=RegSpan(0, 0),
            holding_regs=RegSpan(0, 0),
        ),
    ]
    raw = {
        "address": 41,
        "hash": 1,
        "pins": [],
        "totals": {
            "coils": 1,
            "discretes": 0,
            "input_regs": 10,
            "holding_regs": 13,
        },
    }
    return PinMap(raw=raw, pins=pins, pins_by_name={pin.name: pin for pin in pins})


def make_server(*, event_log_max: int = 8, subscriber_queue_max: int = 8) -> IPCServer:
    pinmap = make_pinmap()
    return IPCServer(
        RegisterStore(pinmap.totals),
        pinmap,
        "/tmp/ogm_pi_test.sock",
        event_log_max=event_log_max,
        subscriber_queue_max=subscriber_queue_max,
    )


def read_json(conn) -> dict:
    return json.loads(conn.readline())


class SubscribeHarness:
    def __init__(self, server: IPCServer, request: dict) -> None:
        self.server = server
        endpoint, self.peer = socket.socketpair()
        self.peer.settimeout(2)
        self.conn = self.peer.makefile("rb")
        self.thread = threading.Thread(
            target=server._handle_client,
            args=(endpoint,),
            daemon=True,
        )
        self.thread.start()
        self.peer.sendall(json.dumps({"cmd": "subscribe", **request}).encode() + b"\n")

    def close(self) -> None:
        self.conn.close()
        self.peer.close()
        self.server.stop()
        self.thread.join(timeout=1.5)


class IPCServerEventStreamTest(unittest.TestCase):
    def test_idle_subscriber_releases_worker_after_peer_closes(self) -> None:
        server = make_server()
        harness = SubscribeHarness(server, {})
        try:
            self.assertTrue(read_json(harness.conn)["subscribed"])
            harness.conn.close()
            harness.peer.close()
            harness.thread.join(timeout=2.5)
            self.assertFalse(harness.thread.is_alive())
            self.assertEqual(server._subscribers, [])
        finally:
            harness.close()

    def test_half_closed_subscriber_can_still_receive_events_after_idle_check(self) -> None:
        server = make_server()
        harness = SubscribeHarness(server, {"events": ["board_reset"]})
        try:
            self.assertTrue(read_json(harness.conn)["subscribed"])
            harness.peer.shutdown(socket.SHUT_WR)
            harness.thread.join(timeout=1.2)
            server.publish_events([{"event": "board_reset"}])
            self.assertEqual(read_json(harness.conn)["event"], "board_reset")
        finally:
            harness.close()

    def test_peer_gone_during_ack_releases_registered_subscriber(self) -> None:
        server = make_server()
        endpoint, peer = socket.socketpair()
        peer.close()
        with endpoint:
            server._handle_subscribe(endpoint, {"cmd": "subscribe"})
        self.assertEqual(server._subscribers, [])

    def test_app_reload_passes_optional_app_name(self) -> None:
        server = make_server()
        seen: list[str | None] = []
        server.set_app_reload_handler(lambda name: seen.append(name) or {"name": name or ""})

        response = server._handle_request({"id": 1, "cmd": "app_reload", "name": "cctv_station"})

        self.assertTrue(response["ok"])
        self.assertEqual(seen, ["cctv_station"])
        self.assertEqual(response["app"]["name"], "cctv_station")

    def test_app_reload_without_name_reloads_all(self) -> None:
        server = make_server()
        seen: list[str | None] = []
        server.set_app_reload_handler(lambda name: seen.append(name) or {"scope": "all" if name is None else name})

        response = server._handle_request({"id": 1, "cmd": "app_reload"})

        self.assertTrue(response["ok"])
        self.assertEqual(seen, [None])
        self.assertEqual(response["app"]["scope"], "all")

    def test_app_scoped_ipc_allows_bound_reads(self) -> None:
        server = make_server()
        handle = server._resolver.handle_for_name("audio_slot_01")
        server.set_app_access_policy(
            AppAccessPolicy({"audio": AppAccess(read_handles={handle}, write_handles=set(), gpio_handles=set())})
        )

        response = server._handle_request(
            {"id": 1, "cmd": "get_many", "handles": [handle], PEER_APP_REQUEST_KEY: "audio"}
        )

        self.assertTrue(response["ok"])
        self.assertEqual(response["items"][0]["name"], "audio_slot_01")

    def test_app_scoped_ipc_rejects_unbound_reads(self) -> None:
        server = make_server()
        allowed = server._resolver.handle_for_name("audio_slot_01")
        denied = server._resolver.handle_for_name("audio_ctrl")
        server.set_app_access_policy(
            AppAccessPolicy({"audio": AppAccess(read_handles={allowed}, write_handles=set(), gpio_handles=set())})
        )

        with self.assertLogs("ogm_pi.ipc_server", level="ERROR"):
            response = server._handle_request(
                {"id": 1, "cmd": "get_many", "handles": [denied], PEER_APP_REQUEST_KEY: "audio"}
            )

        self.assertFalse(response["ok"])
        self.assertIn("not allowed to read", response["error"])

    def test_app_scoped_ipc_rejects_read_only_writes(self) -> None:
        server = make_server()
        handle = server._resolver.handle_for_name("audio_slot_01")
        server.set_app_access_policy(
            AppAccessPolicy({"audio": AppAccess(read_handles={handle}, write_handles=set(), gpio_handles=set())})
        )

        with self.assertLogs("ogm_pi.ipc_server", level="ERROR"):
            response = server._handle_request(
                {
                    "id": 1,
                    "cmd": "set_many",
                    "writes": [{"handle": handle, "values": {"holding_regs": [0] * 9}}],
                    PEER_APP_REQUEST_KEY: "audio",
                }
            )

        self.assertFalse(response["ok"])
        self.assertIn("not allowed to write", response["error"])

    def test_admin_ipc_is_not_app_scoped(self) -> None:
        server = make_server()
        handle = server._resolver.handle_for_name("audio_slot_01")
        server.set_app_access_policy(AppAccessPolicy({}))

        response = server._handle_request(
            {"id": 1, "cmd": "set_many", "writes": [{"handle": handle, "values": {"holding_regs": [0] * 9}}]}
        )

        self.assertTrue(response["ok"])

    def test_publish_events_assigns_ipc_seq_and_replays_since(self) -> None:
        server = make_server()
        server.publish_events(
            [
                {
                    "event": "change",
                    "seq": 99,
                    "source": "modbus",
                    "name": "audio_slot_01",
                    "types": ["holding_regs"],
                    "changed_offsets": {"holding_regs": [6]},
                    "values": {"holding_regs": [1, 0, 0, 0, 0, 2, 7, 0, 1]},
                }
            ]
        )

        harness = SubscribeHarness(
            server,
            {
                "id": 1,
                "cmd": "subscribe",
                "events": ["change"],
                "types": ["holding_regs"],
                "names": ["audio_slot_01"],
                "since_ipc_seq": 0,
            },
        )
        try:
            ack = read_json(harness.conn)
            event = read_json(harness.conn)
            since = server._get_pin("audio_slot_01", since=98)
        finally:
            harness.close()

        self.assertTrue(ack["ok"])
        self.assertEqual(ack["ipc_seq"], 1)
        self.assertEqual(ack["replayed"], 1)
        self.assertEqual(event["ipc_seq"], 1)
        self.assertEqual(event["seq"], 99)
        self.assertEqual(event["name"], "audio_slot_01")
        self.assertTrue(since["changed"])
        self.assertEqual(since["last_seq"], 99)
        self.assertEqual(since["last_ipc_seq"], 1)

    def test_replay_unavailable_is_rejected(self) -> None:
        server = make_server(event_log_max=1)
        for idx in range(2):
            server.publish_events(
                [
                    {
                        "event": "change",
                        "source": "modbus",
                        "name": "audio_slot_01",
                        "types": ["holding_regs"],
                        "changed_offsets": {"holding_regs": [6]},
                        "values": {"holding_regs": [idx, 0, 0, 0, 0, 2, idx + 1, 0, 1]},
                    }
                ]
            )

        harness = SubscribeHarness(
            server,
            {
                "id": 2,
                "cmd": "subscribe",
                "events": ["change"],
                "types": ["holding_regs"],
                "names": ["audio_slot_01"],
                "since_ipc_seq": 0,
            },
        )
        try:
            response = read_json(harness.conn)
        finally:
            harness.close()

        self.assertFalse(response["ok"])
        self.assertEqual(response["error"], "replay_unavailable")
        self.assertEqual(response["current_ipc_seq"], 2)
        self.assertEqual(response["oldest_ipc_seq"], 2)

    def test_quiet_pin_replays_then_receives_live_events_after_unrelated_churn(self) -> None:
        server = make_server(event_log_max=2)
        for value in range(1, 21):
            server._set_pin("audio_ctrl", {"holding_regs": [value, 0, 0, 0]})
        server._set_pin("RESET", {"coils": [1]})
        harness = SubscribeHarness(server, {"events": ["change", "board_reset"], "names": ["RESET"],
                                            "since_ipc_seq": 0})
        try:
            ack = read_json(harness.conn)
            self.assertTrue(ack["ok"])
            self.assertEqual((ack["replayed"], ack["ipc_seq"]), (1, 21))
            server.publish_events([{"event": "board_reset"}])
            self.assertEqual(read_json(harness.conn)["ipc_seq"], 21)
            self.assertEqual(read_json(harness.conn)["ipc_seq"], 22)
        finally:
            harness.close()

    def test_evicted_events_use_the_same_filters_as_live_delivery(self) -> None:
        server = make_server(event_log_max=1)
        server.publish_events([
            {"event": "change", "name": "audio_ctrl", "types": ["coils", "holding_regs"]},
            {"event": "board_reset"},
            {"event": "change", "name": "audio_slot_01", "types": ["holding_regs"]},
            {"event": "change", "name": "RESET", "types": ["coils"]},
        ])
        for events, types, names, since, ok in [
            ({"change"}, {"coils"}, {"audio_ctrl"}, 0, False),
            ({"change"}, {"holding_regs"}, {"audio_ctrl"}, 0, False),
            ({"change"}, {"coils"}, None, 1, True),
            ({"change"}, {"holding_regs"}, None, 2, False),
            ({"change"}, {"coils", "holding_regs"}, {"RESET"}, 0, True),
            ({"change"}, {"coils"}, {"audio_slot_01"}, 0, True),
            ({"change"}, set(), None, 0, True),
            ({"change"}, {"holding_regs"}, set(), 0, True),
            ({"change", "board_reset"}, {"coils"}, {"RESET"}, 1, False),
            ({"board_reset"}, set(), set(), 1, False),
            ({"board_reset"}, set(), set(), 2, True),
        ]:
            with self.subTest(events=events, types=types, names=names, since=since):
                sub = Subscriber(Mock(), events, types, names, queue.Queue())
                reply = server._register_subscriber(sub, since, None)
                self.assertEqual(reply["ok"], ok)
                if not ok:
                    self.assertEqual(reply["error"], "replay_unavailable")

    def test_unknown_pins_cannot_grow_the_replay_index(self) -> None:
        server = make_server(event_log_max=1)
        server.publish_events({"event": "change", "types": ["coils"], "name": f"unknown_{n}"}
                              for n in range(1000))
        self.assertEqual(server._evicted_changes, {(None, "coils"): 999})
        self.assertEqual(server._last_ipc_seq_by_pin, {})
        for names, ok in [({"RESET"}, True), ({"unknown_10"}, False), (None, False)]:
            sub = Subscriber(Mock(), {"change"}, {"coils"}, names, queue.Queue())
            self.assertEqual(server._register_subscriber(sub, 0, None)["ok"], ok)

    def test_future_cursor_and_oversized_matching_replay_still_fail(self) -> None:
        server = make_server(event_log_max=2, subscriber_queue_max=1)
        server.publish_events([{"event": "board_reset"}] * 2)
        sub = Subscriber(Mock(), {"board_reset"}, set(), set(), queue.Queue())
        self.assertEqual(server._register_subscriber(sub, 0, None)["error"], "replay_too_large")
        self.assertIn("ahead of current", server._register_subscriber(sub, 3, None)["error"])
        self.assertEqual(server._subscribers, [])

    def test_ipc_set_publishes_change_event_with_offsets(self) -> None:
        server = make_server()
        harness = SubscribeHarness(
            server,
            {
                "id": 3,
                "cmd": "subscribe",
                "events": ["change"],
                "types": ["holding_regs"],
                "names": ["audio_slot_01"],
            },
        )
        try:
            ack = read_json(harness.conn)
            updated = server._set_pin(
                "audio_slot_01",
                {"holding_regs": [1, 0, 0, 0, 0, 2, 7, 0, 1]},
            )
            event = read_json(harness.conn)
            since = server._get_pin("audio_slot_01", since=0)
        finally:
            harness.close()

        self.assertTrue(ack["ok"])
        self.assertEqual(updated["name"], "audio_slot_01")
        self.assertEqual(event["source"], "ipc")
        self.assertEqual(event["ipc_seq"], 1)
        self.assertEqual(event["changed_offsets"]["holding_regs"], [0, 5, 6, 8])
        self.assertEqual(event["values"]["holding_regs"], [1, 0, 0, 0, 0, 2, 7, 0, 1])
        self.assertTrue(since["changed"])
        self.assertEqual(since["last_ipc_seq"], 1)

    def test_ipc_set_many_idempotent_write_does_not_publish_event(self) -> None:
        server = make_server()
        handle = server._resolver.handle_for_name("audio_slot_01")
        write = {
            "handle": handle,
            "values": {"holding_regs": [1, 0, 0, 0, 0, 2, 7, 0, 1]},
        }

        server._set_many([write])
        server._set_many([write])

        self.assertEqual(len(server._event_log), 1)

    def test_board_reset_matches_even_with_name_and_type_filters(self) -> None:
        server = make_server()
        harness = SubscribeHarness(
            server,
            {
                "id": 4,
                "cmd": "subscribe",
                "events": ["board_reset"],
                "types": ["holding_regs"],
                "names": ["audio_slot_01"],
            },
        )
        try:
            ack = read_json(harness.conn)
            server.publish_events([{"event": "board_reset", "source": "runtime", "reason": "test"}])
            event = read_json(harness.conn)
        finally:
            harness.close()

        self.assertTrue(ack["ok"])
        self.assertEqual(event["event"], "board_reset")
        self.assertEqual(event["ipc_seq"], 1)

    def test_empty_name_filter_preserves_ack_and_only_receives_board_reset(self) -> None:
        server = make_server()
        harness = SubscribeHarness(server, {"names": [], "events": ["change", "board_reset"]})
        try:
            self.assertIsNone(read_json(harness.conn)["names"])
            server._set_pin("RESET", {"coils": [1]})
            server.publish_events([{"event": "board_reset"}])
            self.assertEqual(read_json(harness.conn)["ipc_seq"], 2)
        finally:
            harness.close()

    def test_subscriber_overflow_reports_terminal_error(self) -> None:
        sub = Subscriber(
            conn=Mock(spec=socket.socket),
            events={"change"},
            types={"holding_regs"},
            names=None,
            queue=queue.Queue(maxsize=1),
        )
        self.assertTrue(sub.enqueue({"event": "change", "ipc_seq": 1, "types": ["holding_regs"]}))
        self.assertFalse(sub.enqueue({"event": "change", "ipc_seq": 2, "types": ["holding_regs"]}))
        error = sub.queue.get_nowait()

        self.assertTrue(sub.closed)
        self.assertEqual(error["event"], "subscription_error")
        self.assertEqual(error["error"], "queue_overflow")
        self.assertEqual(error["overflow_at_ipc_seq"], 2)


if __name__ == "__main__":
    unittest.main()
