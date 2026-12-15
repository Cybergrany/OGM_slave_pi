from types import SimpleNamespace
import unittest

from ogm_pi.gpio import NullGpioAdapter
from ogm_pi.ipc_server import AppAccess, AppAccessPolicy, IPCServer, PEER_APP_REQUEST_KEY
from ogm_pi.pin_runtime import InputDigital, PinRuntime
from ogm_pi.pinmap import PinMap, PinRecord, RegSpan
from ogm_pi.store import RegisterStore


LINE = 7


def make_input(args=None, *, pressed=False):
    gpio = NullGpioAdapter()
    gpio.write(LINE, not pressed)
    pin = PinRecord(
        name="button",
        type="INPUT_DIGITAL",
        pin=LINE,
        args=list(args or []),
        coils=RegSpan(0, 0),
        discretes=RegSpan(0, 1),
        input_regs=RegSpan(0, 0),
        holding_regs=RegSpan(0, 0),
    )
    store = RegisterStore({"coils": 0, "discretes": 1, "input_regs": 0, "holding_regs": 0})
    handler = InputDigital(pin, store, SimpleNamespace(gpio=gpio))
    return handler, store, gpio


def set_pressed(gpio: NullGpioAdapter, pressed: bool) -> None:
    gpio.write(LINE, not pressed)


def read_discrete(store: RegisterStore) -> int:
    return store.read_register_index("discretes", 0)


class InputDigitalTimingTest(unittest.TestCase):
    def test_opt_in_local_snapshot_inside_a_latched_press(self) -> None:
        template, store, gpio = make_input([800, 0, 0])
        pin = template.pin
        pinmap = PinMap(raw={}, pins=[pin], pins_by_name={pin.name: pin})
        server = IPCServer(store, pinmap, "/unused")
        runtime = PinRuntime(pinmap, store, gpio)
        server.set_local_input_reader(runtime.local_input)
        handle = server._resolver.handle_for_name(pin.name)
        request = {"cmd": "get_many", "handles": [handle], "include_local_inputs": True}
        handler = runtime._handlers[0]
        self.assertNotIn("local_input", server._handle_request(request)["items"][0])
        handler.update(0)
        for t, pressed, seq in [(0.01, True, 1), (0.03, False, 1), (0.1, True, 2), (0.12, False, 2)]:
            set_pressed(gpio, pressed)
            handler.update(t)
            item = server._handle_request(request)["items"][0]
            self.assertEqual(item["local_input"], {"stable_high": pressed, "press_seq": seq})
            self.assertEqual(item["values"]["discretes"], [1])
            self.assertEqual(read_discrete(store), 1)
        legacy = server._handle_request({"cmd": "get_many", "handles": [handle]})
        self.assertNotIn("local_input", legacy["items"][0])
        handler.update(0.82)
        self.assertEqual(read_discrete(store), 0)

        server.set_app_access_policy(AppAccessPolicy({"other": AppAccess(set(), set(), set())}))
        with self.assertLogs("ogm_pi.ipc_server", level="ERROR"):
            denied = server._handle_request({**request, PEER_APP_REQUEST_KEY: "other"})
        self.assertFalse(denied["ok"])
        self.assertNotIn("items", denied)

    def test_local_sample_respects_debounce_and_reset_is_not_an_edge(self) -> None:
        handler, store, gpio = make_input([800, 30, 0])
        handler.update(0)
        set_pressed(gpio, True)
        handler.update(0.01)
        self.assertEqual(handler.local_sample(), {"stable_high": False, "press_seq": 0})
        handler.update(0.05)
        self.assertEqual(handler.local_sample(), {"stable_high": True, "press_seq": 1})
        set_pressed(gpio, False)
        handler.update(0.06)
        self.assertEqual(handler.local_sample(), {"stable_high": False, "press_seq": 1})
        self.assertEqual(read_discrete(store), 1)
        set_pressed(gpio, True)
        handler.reset()
        self.assertEqual(handler.local_sample(), {"stable_high": True, "press_seq": 1})

    def test_untimed_local_state_follows_gpio_including_reset(self) -> None:
        handler, store, gpio = make_input([])
        handler.update(0)
        set_pressed(gpio, True)
        handler.update(0.02)
        self.assertEqual(handler.local_sample(), {"stable_high": True, "press_seq": 1})
        store.write_register_index("discretes", 0, 0)
        handler.update(0.04)
        self.assertEqual(read_discrete(store), 1)
        set_pressed(gpio, False)
        handler.reset()
        self.assertEqual(handler.local_sample(), {"stable_high": False, "press_seq": 1})

    def test_legacy_input_follows_raw_gpio_immediately(self) -> None:
        handler, store, gpio = make_input([])

        handler.update(0.0)
        self.assertEqual(read_discrete(store), 0)

        set_pressed(gpio, True)
        handler.update(0.01)
        self.assertEqual(read_discrete(store), 1)

        set_pressed(gpio, False)
        handler.update(0.02)
        self.assertEqual(read_discrete(store), 0)

    def test_invalid_timing_args_fall_back_to_legacy_behavior(self) -> None:
        with self.assertLogs("ogm_pi.pin_runtime", level="WARNING"):
            handler, store, gpio = make_input([200])

        handler.update(0.0)
        set_pressed(gpio, True)
        handler.update(0.01)
        self.assertEqual(read_discrete(store), 1)

        set_pressed(gpio, False)
        handler.update(0.02)
        self.assertEqual(read_discrete(store), 0)

    def test_latch_stretches_short_press(self) -> None:
        handler, store, gpio = make_input([200, 0])

        handler.update(0.0)
        set_pressed(gpio, True)
        handler.update(0.25)
        self.assertEqual(read_discrete(store), 1)

        set_pressed(gpio, False)
        handler.update(0.26)
        self.assertEqual(read_discrete(store), 1)

        handler.update(0.449)
        self.assertEqual(read_discrete(store), 1)

        handler.update(0.451)
        self.assertEqual(read_discrete(store), 0)

    def test_latch_does_not_delay_release_after_minimum_hold(self) -> None:
        handler, store, gpio = make_input([200, 0])

        handler.update(0.0)
        set_pressed(gpio, True)
        handler.update(0.25)
        self.assertEqual(read_discrete(store), 1)

        set_pressed(gpio, False)
        handler.update(0.501)
        self.assertEqual(read_discrete(store), 0)

    def test_zero_low_latch_allows_immediate_repeat_press(self) -> None:
        handler, store, gpio = make_input([200, 0, 0])

        handler.update(0.0)
        set_pressed(gpio, True)
        handler.update(0.01)
        self.assertEqual(read_discrete(store), 1)

        set_pressed(gpio, False)
        handler.update(0.02)
        self.assertEqual(read_discrete(store), 1)
        handler.update(0.211)
        self.assertEqual(read_discrete(store), 0)

        set_pressed(gpio, True)
        handler.update(0.212)
        self.assertEqual(read_discrete(store), 1)

    def test_rising_debounce_suppresses_short_press(self) -> None:
        handler, store, gpio = make_input([0, 50])

        handler.update(0.0)
        set_pressed(gpio, True)
        handler.update(0.10)
        self.assertEqual(read_discrete(store), 0)

        set_pressed(gpio, False)
        handler.update(0.12)
        handler.update(0.20)
        self.assertEqual(read_discrete(store), 0)

    def test_rising_debounce_reports_stable_press_and_releases_immediately(self) -> None:
        handler, store, gpio = make_input([0, 50])

        handler.update(0.0)
        set_pressed(gpio, True)
        handler.update(0.10)
        handler.update(0.149)
        self.assertEqual(read_discrete(store), 0)

        handler.update(0.151)
        self.assertEqual(read_discrete(store), 1)

        set_pressed(gpio, False)
        handler.update(0.152)
        self.assertEqual(read_discrete(store), 0)

    def test_debounce_and_latch_preserve_each_minimum_reported_state_time(self) -> None:
        handler, store, gpio = make_input([300, 100])

        handler.update(0.0)
        set_pressed(gpio, True)
        handler.update(0.050)
        self.assertEqual(read_discrete(store), 0)

        handler.update(0.151)
        self.assertEqual(read_discrete(store), 0)

        handler.update(0.301)
        self.assertEqual(read_discrete(store), 1)

        set_pressed(gpio, False)
        handler.update(0.400)
        handler.update(0.600)
        self.assertEqual(read_discrete(store), 1)

        handler.update(0.602)
        self.assertEqual(read_discrete(store), 0)

    def test_rapid_changes_preserve_minimum_reported_state_time(self) -> None:
        handler, store, gpio = make_input([200, 0])

        handler.update(0.0)
        set_pressed(gpio, True)
        handler.update(0.25)
        self.assertEqual(read_discrete(store), 1)

        set_pressed(gpio, False)
        handler.update(0.26)
        handler.update(0.451)
        self.assertEqual(read_discrete(store), 0)

        set_pressed(gpio, True)
        handler.update(0.452)
        self.assertEqual(read_discrete(store), 0)

        handler.update(0.653)
        self.assertEqual(read_discrete(store), 1)


if __name__ == "__main__":
    unittest.main()
