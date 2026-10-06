"""Optional bounded RX-thread flight recorder. Only the reporter formats/logs.

Times are userspace monotonic times, not UART wire times. One RX producer owns
the ring and counters; the reporter receives immutable snapshots via a bounded
queue. A slow logger loses diagnostic batches, never waits in the RX thread.
"""

from collections import Counter, deque
import json
import logging
import queue
import threading
import time

LOGGER = logging.getLogger(__name__)


class ModbusCapture:
    VERSION = 1
    CAPACITY = 64
    CONTEXT = 24
    RAW_LIMIT = 256
    REPORT_NS = 15_000_000_000
    TRIGGER_NS = 5_000_000_000

    def __init__(self, address, slow_ms=4.0):
        if not 0 < slow_ms <= 1000:
            raise ValueError("modbus_capture_slow_ms must be > 0 and <= 1000")
        self.address = address
        self.slow_ns = int(slow_ms * 1_000_000)
        self.events = deque(maxlen=self.CAPACITY)
        self.counts = Counter()
        self.sequence = 0
        self.last_trigger = None
        self.last_report = time.monotonic_ns()
        self.started = self.last_report
        self.anchor_wall_ns = time.time_ns()
        self.maximum_ns = 0
        self.max_read_to_reply_ns = 0
        self.slowest = None
        self.outbox = queue.Queue(maxsize=2)
        self.stop_event = threading.Event()
        self.thread = None

    def start(self):
        self.thread = threading.Thread(target=self._reporter, name="ogm_modbus_capture", daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(timeout=1.0)

    def record(self, kind, **fields):
        self.sequence += 1
        if len(self.events) == self.CAPACITY:
            self.counts["ring_overwrites"] += 1
        self.events.append((self.sequence, time.monotonic_ns(), kind, fields))

    def raw(self, chunk, wait_started_ns, read_started_ns):
        self.counts["rx_chunks"] += 1
        self.counts["rx_bytes"] += len(chunk)
        self.record("rx", data=chunk[:self.RAW_LIMIT], size=len(chunk),
                    truncated=len(chunk) > self.RAW_LIMIT,
                    wait_started_ns=wait_started_ns, read_started_ns=read_started_ns)

    def parser(self, kind, data, remaining):
        self.counts[kind] += 1
        self.record(kind, data=bytes(data[:self.RAW_LIMIT]), remaining=remaining)
        self.trigger(kind)

    def transaction(self, request, read_ns, accepted_ns, sync_ns, reply_start_ns,
                    reply_end_ns, finished_ns, result):
        elapsed = reply_end_ns - accepted_ns
        read_to_reply = reply_end_ns - read_ns
        self.counts["transactions"] += 1
        self.maximum_ns = max(self.maximum_ns, elapsed)
        self.max_read_to_reply_ns = max(self.max_read_to_reply_ns, read_to_reply)
        self.counts["service_ge_deadline"] += elapsed >= self.slow_ns
        self.record("transaction", request=request, read_ns=read_ns, accepted_ns=accepted_ns,
                    sync_end_ns=sync_ns, reply_start_ns=reply_start_ns,
                    reply_end_ns=reply_end_ns, finished_ns=finished_ns,
                    service_ns=elapsed, read_to_reply_ns=read_to_reply, result=result)
        if self.slowest is None or read_to_reply > self.slowest[3]["read_to_reply_ns"]:
            self.slowest = self.events[-1]
        if read_to_reply >= self.slow_ns or finished_ns - reply_end_ns >= self.slow_ns:
            self.trigger("slow_service")

    def trigger(self, reason):
        now = time.monotonic_ns()
        self.counts["triggers"] += 1
        if self.last_trigger is not None and now - self.last_trigger < self.TRIGGER_NS:
            self.counts["trigger_suppressed"] += 1
            return
        self.last_trigger = now
        self._publish(reason, list(self.events)[-self.CONTEXT:])

    def heartbeat(self, parser_stats):
        now = time.monotonic_ns()
        if now - self.last_report >= self.REPORT_NS:
            self.last_report = now
            self._publish("health", [self.slowest] if self.slowest else [], parser_stats)
            self.slowest = None

    def _publish(self, reason, events, parser_stats=None):
        snapshot = dict(version=self.VERSION, address=self.address, reason=reason,
                        mono_ns=time.monotonic_ns(), wall_ns=time.time_ns(),
                        started_mono_ns=self.started, started_wall_ns=self.anchor_wall_ns,
                        slow_ns=self.slow_ns, max_service_ns=self.maximum_ns,
                        max_read_to_reply_ns=self.max_read_to_reply_ns,
                        counts=dict(self.counts), parser=dict(parser_stats or {}),
                        events=events)
        try:
            self.outbox.put_nowait(snapshot)
        except queue.Full:
            self.counts["batches_dropped"] += 1

    @staticmethod
    def _json(value):
        return json.dumps(value, separators=(",", ":"),
                          default=lambda value: value.hex() if isinstance(value, bytes) else str(value))

    def _reporter(self):
        LOGGER.info("ModbusCapture enabled version=%d address=%d slow_ns=%d context=%d interval_s=5 health_s=15",
                    self.VERSION, self.address, self.slow_ns, self.CONTEXT)
        while not self.stop_event.is_set() or not self.outbox.empty():
            try:
                batch = self.outbox.get(timeout=0.25)
            except queue.Empty:
                continue
            events = batch.pop("events")
            batch_id = batch["mono_ns"]
            LOGGER.info("ModbusCapture summary %s", self._json(batch))
            for sequence, when, kind, fields in events:
                LOGGER.info("ModbusCapture event %s", self._json(dict(
                    batch=batch_id, address=self.address, seq=sequence,
                    mono_ns=when, kind=kind, **fields)))
