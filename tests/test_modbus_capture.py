import unittest
from unittest.mock import Mock, patch

from ogm_pi.modbus_capture import ModbusCapture
from ogm_pi.rtu_framing import RtuFramer
import test_modbus_receive as receive_harness
from test_modbus_receive import adu, make_adapter
from ogm_pi import modbus_server as server
from ogm_pi.pinmap import PinMap
from ogm_pi.store import RegisterStore


class CaptureTests(unittest.TestCase):
    def test_slow_logger_cannot_grow_queue_or_block_producer(self):
        capture = ModbusCapture(41)
        with patch("ogm_pi.modbus_capture.time.monotonic_ns") as clock:
            for i in range(1000):
                clock.return_value = i * capture.TRIGGER_NS
                capture.raw(b"x" * 4096, 0, 0)
                capture.trigger("loss")
        self.assertEqual(capture.outbox.qsize(), 2)
        self.assertEqual(capture.counts["batches_dropped"], 998)
        self.assertEqual(len(capture.events), capture.CAPACITY)
        self.assertEqual(len(capture.events[-1][3]["data"]), capture.RAW_LIMIT)
        self.assertTrue(capture.events[-1][3]["truncated"])

    def test_trigger_rate_limit_and_periodic_health(self):
        capture = ModbusCapture(42)
        with patch("ogm_pi.modbus_capture.time.monotonic_ns", return_value=0):
            capture.last_report = 0
            capture.trigger("first")
            for _ in range(100):
                capture.trigger("repeat")
        self.assertEqual(capture.outbox.get_nowait()["reason"], "first")
        self.assertEqual(capture.counts["trigger_suppressed"], 100)
        with patch("ogm_pi.modbus_capture.time.monotonic_ns", return_value=capture.REPORT_NS):
            capture.heartbeat({"rx_ok": 12})
        batch = capture.outbox.get_nowait()
        self.assertEqual(batch["parser"], {"rx_ok": 12})
        self.assertEqual(batch["reason"], "health")

    def test_delay_before_acceptance_is_captured(self):
        capture = ModbusCapture(41)
        capture.transaction(b"request", 1, 5_000_001, 5_000_010,
                            5_000_010, 5_000_100, 5_000_110, 7)
        batch = capture.outbox.get_nowait()
        self.assertEqual(batch["reason"], "slow_service")
        event = batch["events"][-1][3]
        self.assertEqual(event["service_ns"], 99)
        self.assertEqual(event["read_to_reply_ns"], 5_000_099)

    def test_parser_hook_preserves_stale_drop_and_current_delivery(self):
        capture = ModbusCapture(41)
        framer = RtuFramer(41, capture=capture.parser)
        stale = adu([41, 4, 0, 8, 0, 1])
        current = adu([41, 4, 0, 9, 0, 1])
        framer.feed(stale + current)
        self.assertEqual(framer.pop(), current)
        batch = capture.outbox.get_nowait()
        self.assertEqual(batch["events"][-1][2], "rx_stale_local")
        self.assertEqual(batch["events"][-1][3]["data"], stale)
        self.assertEqual(framer.stats["rx_stale_local"], 1)

    def test_adapter_captures_raw_and_accepted_without_per_frame_logging(self):
        capture = ModbusCapture(42)
        adapter = make_adapter(42)
        adapter._capture = capture
        adapter._framer.capture = capture.parser
        request = adu([42, 4, 0, 8, 0, 1])
        self.assertEqual(receive_harness.ReceiveTests().receive(adapter, [request]), (8, request))
        self.assertEqual([row[2] for row in capture.events], ["rx", "accepted"])
        self.assertGreater(adapter._capture_accepted_ns, 0)

    def test_reporter_serializes_bytes_off_producer_thread(self):
        capture = ModbusCapture(41)
        capture.record("test", request=b"\x29\x04")
        capture.trigger("test")
        capture.stop_event.set()
        with patch("ogm_pi.modbus_capture.LOGGER.info") as log:
            capture._reporter()
        self.assertIn('"request":"2904"', log.call_args.args[1])
        self.assertTrue(capture.outbox.empty())

    def test_invalid_threshold_is_rejected(self):
        for value in [0, -1, float("nan"), float("inf"), 1001]:
            with self.assertRaises(ValueError):
                ModbusCapture(41, value)

    def test_production_backend_measures_store_reply_and_post_reply_separately(self):
        pinmap = PinMap(raw={"totals": {}}, pins=[], pins_by_name={})
        backend = server.LibModbusBackend(RegisterStore({}), pinmap, "/dev/test", 250000, 41,
                                         capture_enabled=True)
        request = adu([41, 4, 0, 8, 0, 1])
        backend._adapter = Mock()
        backend._adapter._capture_read_ns = 1_000_000
        backend._adapter._capture_accepted_ns = 1_100_000
        backend._adapter.receive_request.return_value = (8, request)
        now = [1_100_000]

        def sync():
            now[0] += 2_000_000

        def reply(_):
            now[0] += 3_000_000
            return 7

        def post(_):
            now[0] += 6_000_000
            backend._stop_event.set()

        backend._sync_store_to_mapping = sync
        backend._adapter.reply.side_effect = reply
        backend._apply_master_write_updates = post
        with patch("time.monotonic_ns", side_effect=lambda: now[0]):
            backend._serve_loop()
        batch = backend._capture.outbox.get_nowait()
        event = batch["events"][-1][3]
        self.assertEqual(event["sync_end_ns"] - event["accepted_ns"], 2_000_000)
        self.assertEqual(event["reply_end_ns"] - event["reply_start_ns"], 3_000_000)
        self.assertEqual(event["finished_ns"] - event["reply_end_ns"], 6_000_000)
        self.assertEqual(event["request"], request)

    def test_disabled_backend_allocates_no_capture(self):
        pinmap = PinMap(raw={"totals": {}}, pins=[], pins_by_name={})
        backend = server.LibModbusBackend(RegisterStore({}), pinmap, "/dev/test", 250000, 42)
        self.assertIsNone(backend._capture)
