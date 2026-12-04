import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from ogm_pi.ipc_server import IPCServer
from ogm_pi.modbus_server import LibModbusAdapter, LibModbusBackend
from ogm_pi.pin_runtime import PinRuntime
from ogm_pi.pinmap import PinMap, PinRecord, RegSpan
from ogm_pi.store import RegisterStore


class RegisterEventOrderTest(unittest.TestCase):
    def setUp(self):
        empty, single = RegSpan(0, 0), RegSpan(0, 1)
        gain = PinRecord("gain", "PLAIN_HOLDING_REG", 0, [25], empty, empty, empty, single)
        pinmap = PinMap({"totals": {"holding_regs": 1}}, [gain], {"gain": gain})
        self.store = RegisterStore(pinmap.totals)
        self.ipc = IPCServer(self.store, pinmap, "/unused")
        self.handle = self.ipc._resolver.handle_for_name("gain")
        self.runtime = PinRuntime(pinmap, self.store, event_sink=self.ipc.publish_events)
        self.backend = LibModbusBackend(self.store, pinmap, "/unused", 250000, 42,
                                        event_sink=self.ipc.publish_events)
        self.backend._shadow = self.store.snapshot_tables()
        self.mapping = [0]
        # Exercise the actual sparse mapping, store and event tracker. Only the
        # libmodbus mapping pointer and wire operations are supplied by the test.
        self.adapter = LibModbusAdapter.__new__(LibModbusAdapter)
        self.adapter._sizes = pinmap.totals
        self.adapter._table_pointer = lambda _table: self.mapping
        self.backend._adapter = self.adapter

    def test_snapshot_cannot_cross_master_or_reset_publication(self):
        for master in (False, True):
            with self.subTest(master=master):
                initial, final = (25, 0) if master else (0, 25)
                self.store.set_pin(self.ipc._pinmap.find_pin("gain"), {"holding_regs": [initial]})
                self.backend._sync_store_to_mapping()
                old_cursor = self.ipc._get_pin("gain")["ipc_seq"]
                published, release, started = threading.Event(), threading.Event(), threading.Event()

                def publish(events):
                    self.ipc.publish_events(events)
                    published.set()
                    if not release.wait(3):
                        raise TimeoutError("test writer was never released")

                def snapshot():
                    started.set()
                    return self.ipc._get_pin("gain", since=0)

                with ThreadPoolExecutor(2) as pool:
                    if master:
                        self.backend._event_sink = publish
                        self.mapping[0] = final
                        write = pool.submit(self.backend._apply_master_write_updates, {"holding_regs": [(0, 1)]})
                    else:
                        self.runtime._event_sink = publish
                        write = pool.submit(self.runtime.reset_all)
                    try:
                        self.assertTrue(published.wait(1))
                        read = pool.submit(snapshot)
                        self.assertTrue(started.wait(1))
                        with self.assertRaises(TimeoutError):
                            read.result(timeout=0.05)
                    finally:
                        release.set()
                    write.result(timeout=1)
                    result = read.result(timeout=1)
                self.assertEqual(result["values"]["holding_regs"], [final])
                self.assertEqual(result["ipc_seq"], old_cursor + 1)
                self.assertEqual(self.ipc._get_many([self.handle])["ipc_seq"], result["ipc_seq"])

    def test_ipc_write_during_serial_reply_follows_the_master_and_is_synced(self):
        replying, release, started = threading.Event(), threading.Event(), threading.Event()

        def reply(_length):
            self.mapping[0] = 40
            replying.set()
            if not release.wait(3):
                raise TimeoutError("test serial reply was never released")
            self.backend._stop_event.set()
            return 8

        def ipc_mute():
            started.set()
            return self.ipc._set_many([{"handle": self.handle, "values": {"holding_regs": [0]}}])

        request = bytes.fromhex("2a 06 00 00 00 28 00 00")
        with (patch.object(self.adapter, "receive_request", return_value=(8, request)),
              patch.object(self.adapter, "reply", side_effect=reply),
              ThreadPoolExecutor(3) as pool):
            worker = pool.submit(self.backend._serve_loop)
            try:
                self.assertTrue(replying.wait(1))
                read = pool.submit(self.ipc._get_many, [self.handle]).result(timeout=1)
                self.assertEqual((read["ipc_seq"], read["items"][0]["values"]["holding_regs"]), (0, [0]))
                mute = pool.submit(ipc_mute)
                self.assertTrue(started.wait(1))
                with self.assertRaises(TimeoutError):
                    mute.result(timeout=0.05)
            finally:
                release.set()
            worker.result(timeout=1)
            self.assertEqual(mute.result(timeout=1)["ipc_seq"], 2)
        self.assertEqual([(e["source"], e["values"]["holding_regs"]) for e in self.ipc._event_log],
                         [("modbus", [40]), ("ipc", [0])])
        self.backend._sync_store_to_mapping()
        self.assertEqual(self.mapping, [0])

    def test_failed_ipc_writes_publish_the_values_already_applied(self):
        with self.assertRaises(ValueError):
            self.ipc._set_many([{"handle": self.handle, "values": {"holding_regs": [25]}}, {}])
        with self.assertRaises(ValueError):
            self.ipc._set_pin("gain", {"holding_regs": [0], "invalid": [1]})
        self.assertEqual([e["values"]["holding_regs"] for e in self.ipc._event_log], [[25], [0]])
        self.assertEqual(self.ipc._get_pin("gain")["ipc_seq"], 2)
