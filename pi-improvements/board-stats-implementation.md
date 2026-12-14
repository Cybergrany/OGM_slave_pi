# Correct the Pi BOARD_STATS producer

Implementation contract, 14 December 2026. Target the current Pi receive
path reviewed at `d2194fe`. Verify the exact deployed package before
updating. The older planning checkout predates the framer. Implement once
in the current daemon. Do not port the old receive loop into it.

This is part of the [default device health dashboards](https://github.com/Cybergrany/OpenGameMaster_pio/blob/agent/rpi-observability-plan-4c8e/docs/ogm-health-dashboards.md#pi-producer-correction).
It is a Pi software update independent of journal enrolment, OverlayFS and
MCU v6. Keep the existing Modbus address, `PIN_HASH`, poll spans, input
positions, application ABI and control behaviour. No new master polls.

## What must change

[BoardStats._write](https://github.com/Cybergrany/OGM_slave_pi/blob/d2194fe/ogm_pi/pin_runtime.py#L651)
currently clamps the Linux available memory reading in KiB into 16 bits
and writes constant zero for all five error fields. Its
[uptime](https://github.com/Cybergrany/OGM_slave_pi/blob/d2194fe/ogm_pi/pin_runtime.py#L834)
starts with the daemon. Replacing that clock with host uptime would hide
daemon restarts from the master. Preserve this service-lifetime signal,
repair memory and error accounting at source and report actual Linux boot
evidence through the existing OS health producer.

## Fixed register contract

Proposed **semantic change** to the existing Pi block. The corrected daemon
emits only profile `0x5001` in word 0. Reserve the value in the shared
stats catalogue after checking all readers, archive builds and fixtures.
This distinguishes it from current Pi and MCU version 1 and the bridge's
own ready marker 2. Restrict the profile to approved Pi endpoints. Never
write it into the bridge's own stats, reuse a pin-hash bit, insert a
register or infer the unit from magnitude. There is no format toggle.

| Relative words | Meaning in the corrected Pi block |
| --- | --- |
| 0 | `0x5001`, Pi runtime statistics revision 1 |
| 1 | Linux `MemAvailable` in whole MiB, rounded down from KiB. 0 is valid. 65534 means at least 65534 MiB. 65535 means unavailable. |
| 2 | Count of recognised daemon Modbus faults since service start, saturating u16 |
| 3 | Same events since the most recent board reset, saturating u16 |
| 4 | Latest fault code, zero before any fault in this daemon lifetime |
| 5 | Receive buffer overflow episodes since board reset, saturating u16. Included in the fault counts. |
| 6–8 | Daemon uptime in ms, modulo 2³² |
| 9–11 | Time since board reset in ms, modulo 2³² |
| 12–14 | Daemon uptime in ms when the most recent fault was recorded. Valid when word 4 is nonzero, even at time zero. |

Use [the existing encoding](https://github.com/Cybergrany/OGM_slave_pi/blob/d2194fe/ogm_pi/pin_runtime.py#L50)
for all three times. Emit low word, high word, then the
[existing CRC16](https://github.com/Cybergrany/OGM_slave_pi/blob/d2194fe/ogm_pi/store.py#L350).
A reset preserves words 2, 4 and 12–14. Reset the counters in 3 and 5
and the origin of 9–11 within the single board-reset transaction. A
daemon start creates new service counters and a new time origin. Normal
clock wrap, log rotation, a client disconnect and collector restart do
none of these. No persistent counters or SD writes.

Read available memory using a helper that distinguishes absent, malformed,
negative, wrong-unit and inaccessible readings from zero. Test the sentinel
and upper bound before scaling. Convert a normal reading to bytes as
`word × 1048576`, advertise 1 MiB precision and display lower bounds
explicitly. Never display 65535 as a measurement. Keep unrelated custom
metric pins and their established units untouched. Read outside the serial
loop and store locks. Cache with age in RAM for forced reset publication,
use unavailable if expired. No subprocess, network or filesystem I/O in
the reset or request handler.

## Count faults at their origin

Create one fixed-size stats owner in [daemon assembly](https://github.com/Cybergrany/OGM_slave_pi/blob/d2194fe/ogm_pi/daemon.py#L669).
Pass it to PinRuntime and the existing RTU backend. Retain the framer's
diagnostic categories. Increment the shared state at each accepted fault
site, in the same step as the relevant diagnostic count, independent of
logging level, capture settings and dashboard access. Keep the normal
success path free of new allocations. The following proposed code assignments
require a collision check and named decoding in the paired master and host.

| Code | One counted occurrence |
| --- | --- |
| `0x5101` | `rx_crc_bad` discard |
| `0x5102` | `rx_len_reject` discard |
| `0x5103` | `rx_unknown` discard |
| `0x5104` | `rx_partial_timeout_drops` when buffered input actually expires |
| `0x5105` | `rx_overflows` when the buffer enters discard mode. Also increment word 5 once. |
| `0x5106` | `rx_stale_local` for one skipped local request, whether detected in the parser or with pending kernel input |
| `0x5107` | Runtime backend receive failure |
| `0x5108` | Runtime backend reply failure |
| `0x5109` | Other runtime backend failure escaping the same worker boundary |

- Hook [the framer](https://github.com/Cybergrany/OGM_slave_pi/blob/d2194fe/ogm_pi/rtu_framing.py#L146)
  and [the pending-input check](https://github.com/Cybergrany/OGM_slave_pi/blob/d2194fe/ogm_pi/modbus_server.py#L860)
  exactly once. Discarding subsequent bytes in the same overflow episode
  adds no faults. An unaddressable corrupt frame is a receiver observation.
  It cannot identify a faulty sender. Valid foreign traffic, normal idle,
  handled broadcasts, intentionally ignored custom frames, expected stop
  interrupts and `rx_resync_bytes` add nothing.
- At [the serve loop](https://github.com/Cybergrany/OGM_slave_pi/blob/d2194fe/ogm_pi/modbus_server.py#L1153)
  count after stop filtering and before recoverable/fatal dispatch. Do not
  count again in capture, warning, crash or daemon callbacks. Keep the
  existing fail-fast and output handling intact. Never wait for a stats
  flush before exit. A fatal last fault may only survive in the journal.
  A backend disabled at startup cannot claim active receive coverage.
- Use one short lock for the counter tuple and reset boundary. Update last
  code and time even after saturation. Publish a coherent 15-word image
  with [RegisterStore](https://github.com/Cybergrany/OGM_slave_pi/blob/d2194fe/ogm_pi/store.py#L150)
  at the [configured cadence](https://github.com/Cybergrany/OGM_slave_pi/blob/d2194fe/ogm_pi/daemon.py#L674)
  (default 5 s) and on initialisation and reset. Capture monotonic time
  once for the image. Observe the [reset lock order](https://github.com/Cybergrany/OGM_slave_pi/blob/d2194fe/ogm_pi/pin_runtime.py#L807)
  of event writer when required, store transaction, then stats lock.
  A fault writer takes only the stats lock. Release it before store writes.
  Fence periodic work by reset generation so an old sample cannot overwrite
  the post-reset image. No periodic work or register writes for absent pins.

## OS health, rollout and verification

- Send Linux uptime, boot ID and daemon identity separately on the approved
  health envelope. Change of known OS boot ID means a detected OS boot.
  A daemon restart with the same boot ID is a service restart. An app
  supervisor restart and a board reset are separate again. Never infer
  OS reboot from a drop in word 6. Keep one registered owner for available
  memory as defined by the common contract. No duplicate health log.
- Commission the paired host/master first with verified Pi node bindings.
  Treat version 1 Pi errors as uninstrumented, keep its raw capped memory
  out of numerical history and label its clock as daemon time. A bridge
  may still contribute genuine overlay faults. Rehearse the deployer
  and restore on a test Pi first. On one writable Pi with collection
  off, verify revision, counters, service and OS clocks. Restore the
  original package and pinmap. Reapply the correction before enabling
  collection. Old readings retain their original semantics.
  Unknown or mismatched profiles raise a diagnostic. No speculative decoder
  or automatic downgrade. Do not require a collector for corrected Modbus data.
- Run the [golden example](https://github.com/Cybergrany/OpenGameMaster_pio/blob/agent/rpi-observability-plan-4c8e/docs/examples/ogm-health-history.example.yaml)
  through the producer, direct master, bridge and Console. Exercise each
  counted/excluded event with capture and verbose logging both on and off,
  65534 → 65535 → 65535, independent time wraps, simultaneous poll/reset
  and an unreadable memory source. Check exact register order, CRC, memory
  units, reset scope and zeroes on an actually clean interval.
- Compare both real pizza maps and a synthetic direct Pi before and after.
  Require unchanged hashes, total register counts, every application offset
  and child stride. Check mixed children through an unmodified bridge,
  its error overlay and ready marker, old/new service restart, reset and
  normal gameplay. Compare response latency, missed requests, CPU and SD
  writes under identical load. A change to a control or recovery decision
  blocks release. Include CLI/deployer status, README and operator labels.
