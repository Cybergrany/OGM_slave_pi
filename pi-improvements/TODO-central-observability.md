# TODO: SD-Card, Journal, Health, and Wi-Fi Client Work

Implementation backlog. The [Pi producer review](board-stats-implementation.md)
uses Pi main `d2194fe`. Earlier deployment work was reviewed at `8d7a57f`.
The [local runtime upgrade](https://github.com/Cybergrany/OpenGameMaster_pio/blob/agent/rpi-observability-plan-4c8e/docs/ogm-local-runtime-upgrade.md) reviewed on 2026-12-14
keeps host monitoring and System Info in PIO. Pi clients send journals and
health through a single LAN receiver. Any TB export is downstream on the host.

See the [coordinated plan](https://github.com/Cybergrany/OpenGameMaster_pio/blob/agent/rpi-observability-plan-4c8e/docs/rpi-observability-implementation-plan.md)
for enrolment, rollout and recovery.

## Refactor `sd_card_improvements.sh`

- [ ] Separate the requested operation from platform/zram checks so
      status/verify/OverlayFS maintenance commands do not fail on an unrelated
      zram prerequisite.
- [ ] Make SD baseline, final OverlayFS target, and central collection
      independent configuration axes.
- [ ] Stop removing the managed collection configuration merely because a later
      run omits a collector or disables OverlayFS.
- [ ] Add explicit enable/update/disable/leave collection behavior.
- [ ] Add noninteractive flags/config suitable for `deploy_slave_pi.py`.
- [ ] Add stable `--status-json` and `--verify-json` output with schema version.
- [ ] Report root/boot mount state, OverlayFS expected/active, maintenance marker,
      marker ownership/transaction, boot ID, journal mode/caps, collection
      target, queue state, and required reboot.
- [ ] Give maintenance enter/restart commands a transaction ID and owner so one
      deployer cannot close another operator's maintenance session.
- [ ] Follow the [boot schedule](https://github.com/Cybergrany/OpenGameMaster_pio/blob/agent/rpi-observability-plan-4c8e/docs/rpi-observability-implementation-plan.md#92-two-reboot-state-machine).
      Verify new boot ID, owner, root and boot modes and continued launch
      inhibition after each planned reboot. Finish protected with boot
      read-only. Preserve operator-owned maintenance.

## Inhibit application starts across maintenance boots

- [ ] Provision the versioned early-boot helper on writable storage after
      a verified backup and before the first managed payload change.
      Verify it on the persistent root before protected maintenance.
      Refuse a missing prerequisite before reboot and give supervised
      writable provisioning steps that preserve current volatile data.
- [ ] Keep a small root-owned transaction and permission record on the
      persistent boot partition. Sync and verify each transition, then
      restore mount policy. Keep it independent of the existing
      [maintenance marker](https://github.com/Cybergrany/OGM_slave_pi/blob/d2194fe/pi-improvements/sd_card_improvements.sh#L439),
      which clears before the final reboot. Store no secrets or heartbeats
      there. Report owner, generation, phase and hold in status JSON.
- [ ] Gate [both units](https://github.com/Cybergrany/OGM_slave_pi/blob/d2194fe/scripts/install_pi.sh#L905), supervised groups
      and desktop launch paths before automatic activation. Suppress
      installer starts and restarts during a transaction. Missing or
      invalid permission on a managed device inhibits activation. Keep
      SSH and independent UPS shutdown running. Test socket traffic,
      restart policies and a reboot with the deployer disconnected.
- [ ] Support a single-boot trial for a verified owner and generation.
      Expire it locally on timeout. Revoke and quiesce on failure.
      Commit normal start only after acceptance. Preserve intentionally
      inactive and disabled services.

## Structured central collection

- [ ] Consume an approved generated fleet/enrolment binding from the current
      assembled stack; do not create a USB runtime or a ThingsBoard identity.
- [ ] Preserve private identity material without distributing TB tokens to Pis.
- [ ] Use one bounded cursor-capable reader following the [log contract](https://github.com/Cybergrany/OpenGameMaster_pio/blob/agent/rpi-observability-plan-4c8e/docs/ogm-database-design.md#logs).
      Forward one stable opaque journal ID with each event. Verify retries
      and restart before enabling collection. A missing stable ID blocks
      enrolment with a reason. No automatic alternate reader.
- [ ] Allowlist stable device ID, hostname, device/receive time, boot ID,
      entry ID, unit, syslog identifier, PID, facility, priority and message.
- [ ] Explicitly reject `_CMDLINE`, process environment, credentials, and
      unrestricted journal metadata.
- [ ] Keep cursor/queue state under `/run`; do not configure an SD-card spool.
- [ ] Bound message size, memory queue count/bytes, retry delay, and shutdown
      behavior.
- [ ] Make collector host, port (default TCP 514), and source filters
      noninteractive/configurable.
- [ ] Implement the shared [Pi exchange v1](https://github.com/Cybergrany/OpenGameMaster_pio/blob/agent/rpi-observability-plan-4c8e/docs/rpi-observability-implementation-plan.md#62-receiver-boundaries)
      and receipt challenge. Verify the observed peer, connection,
      boot and unique attempt. Distinguish current health acceptance,
      journal commit and history commit. Resume only contiguous resolved
      records. With lost RAM state signal a gap and start at the tail.
- [ ] Ensure collection failure cannot block `ogm_pi`, applications, shutdown,
      or boot.
- [ ] Add source identity/enrolment material without storing ThingsBoard
      credentials on the Pi.

## Lightweight health producer

- [ ] Add a versioned `ogm-health` command with bounded `--status-json` output.
- [ ] Match existing health names/units where appropriate and carry actual
      sample time, boot/source epoch and freshness; do not label stale samples
      with a fresh send timestamp.
- [ ] Reuse `ogm_health_v1_` units and keys where applicable. Keep the host
      snapshot within global and per-device budgets. Do not start a second
      sampler, SDK or delivery queue for TB.
- [ ] Add systemd service/timer units at a low configurable cadence.
- [ ] Emit from the approved system unit through journald. Classify by
      trusted unit metadata and validated envelope. Test an application
      logging identical JSON and a delayed sample from the previous boot.
- [ ] Collect uptime/boot ID, OverlayFS/boot/maintenance state, service/socket/app
      health, CPU temperature, throttle/undervoltage state, memory/zram/swap,
      disk/free space, journal/forwarder drops, deployment version/result, and
      collector reachability.
- [ ] Treat missing platform-specific metrics as unavailable, not healthy zero.
- [ ] Record proven OS boot-ID changes separately from Modbus daemon
      restarts, application restarts and board resets. Verify collector
      restart alone produces no counts. Coordinate available-memory source
      ownership at commissioning. A lost collector leaves a visible gap.
- [ ] Budget incremental writes including journald and rsyslog. Measure
      writable, overlaid and separate persistent log layouts with the
      collector off, online, offline and reconnecting. Preserve local
      caps and verify zero persistent queue and cursor writes.
- [ ] Keep the receiver's current snapshot available during DB failure.
      Store approved measurements once. The receiver must not also persist
      the health envelope as a journal event.
- [ ] Preserve separately installed `ups-shutdown` services and GPIO ownership;
      optionally read bounded status, without changing UPS behavior or adding
      UPS installation to this scope.
- [ ] Add fixture-root tests for Pi model/OS variants and missing interfaces.

## Harden `wifi-stability.sh`

- [ ] Complete all platform/preflight validation before writing any managed
      NetworkManager, Netplan, or module configuration.
- [ ] Add `--status-json`, `--verify`, noninteractive configuration, and
      `--defer-restart`.
- [ ] Back up each managed file and provide exact rollback/status output.
- [ ] Return whether a reboot or NetworkManager restart is required without
      performing it when invoked by the deployer.
- [ ] Validate the existing Raspberry Pi OS Trixie Netplan requirements in
      preflight. Only apply the detected supported platform configuration.
- [ ] Verify power-save, roam-off, autoconnect, active profile, address,
      route and DNS after reboot. Require fresh receipt on collector
      enable/update, cessation after drain on disable and no receipt
      for an absent unchanged collector. Report an unreachable unchanged
      collector as degraded independently of package checks.
- [ ] Add fixture tests proving a failed Trixie preflight leaves no partial
      changes.

## Canonical collector transition

- [ ] Document the Compose collector as the single central destination.
- [ ] Inventory existing `omfwd` clients and the host-native
      `setup-rpi-log-server.sh` listener. Isolate incompatible destinations
      before listener activation. Stop the old sender before enabling
      the new sender. Show any gap. Check the original destination before
      rollback. Prove a gradual rollout without dual forwarding.
- [ ] Provide explicit verify/export/disable guidance for the old file collector;
      never silently delete its logs or firewall rules.
- [ ] Correct the old host-native documentation about per-device size and
      free-space limits. Document that collector as a migration source only.
      Keep it outside the managed release. Never restart it on receiver loss.

## Tests and documentation

- [ ] Verify enrolment, boot/replay/clock-skew handling and stable local
      identity in the authenticated Console with no TB services. When export
      exists, compare Pi sample counts and forwarded bytes with it on, off
      and stalled under identical input.
- [ ] Support the [deployer recovery contract](https://github.com/Cybergrany/OpenGameMaster_pio/blob/agent/rpi-observability-plan-4c8e/docs/rpi-observability-implementation-plan.md#93-backup-and-restore-contract).
      Verify both the persistent baseline and the quiesced visible tree
      off-device before reboot. Restore the initial modes and owner,
      then replay volatile changes and deletions once in the RAM upper.
      Prove both views before trial, including the next normal boot
      semantics in a separate recovery test.
- [ ] Shell syntax/static checks for every changed script.
- [ ] Fixture-root tests for maintenance ownership, writable/protected states,
      collection enable/disable/leave, config idempotence, and rollback.
- [ ] Test forwarding syntax and structured records. Verify retry across
      midnight, source restart, two identical messages with distinct IDs
      and rejection of conflicting content under a repeated ID.
- [ ] Test simultaneous power restoration, jittered reconnection,
      per-source fairness, queue saturation, malformed input, receiver
      outage and recovery during the [combined commissioning test](https://github.com/Cybergrany/OpenGameMaster_pio/blob/agent/rpi-observability-plan-4c8e/docs/ogm-architecture-review.md#combined-acceptance-test).
      Keep journal loss visible. Verify no SD spool or effect on gameplay.
- [ ] Prove interruption and exact restore on a test Pi before one
      writable-root canary. Test package rollback without collection
      before collector enrolment. Rehearse all mount transitions,
      early boot without SSH, deferred Wi-Fi, UPS/GPIO state, power loss
      and both restored views before the protected-root canary.
- [ ] Measure ongoing SD writes before/after under normal runtime and outage.
- [ ] Update `tuning_sd_card_improvements.md` and the main README only after the
      tested commands and defaults are final.

## Pi identity alongside slave v6

Follow the [slave v6 identification contract](https://github.com/Cybergrany/OpenGameMaster_pio/blob/agent/rpi-observability-plan-4c8e/docs/slave-v6.md)
when presenting a Pi alongside MCU devices on the deployed `dec-3-verify`
master. The v5 USB session and the Pi's Modbus layout are separate contracts.

- [ ] Keep existing Pi maps unchanged during the central and collector
      upgrades. Preserve the 15 positions, protected timestamps, hash
      and all subsequent application inputs. In particular,
      the pizza Pi maps declare stats before other input registers.
- [ ] Bind collector, runtime package and application versions to the same
      authorized logical node. Keep their source and observation time distinct
      from a BuildTools firmware ID. Report an unavailable MCU build as unknown
      even after a successful Pi deployment or collector enrollment.
- [ ] Test an unchanged Pi behind an upgraded bridge alongside a v6 child.
      Verify zero identity reads for the Pi, stable child slots, identical
      pin addresses and unchanged UUID/history with ThingsBoard disconnected.
      Verify that restore-last restores the recorded package and pinmap.

## Correct the Pi stats producer

- [ ] Implement the [fixed-width Pi correction](board-stats-implementation.md)
      on the current Pi daemon. Apply the new semantics only through a
      verified package update. Keep this independent of OS collection.
- [ ] Replace clipped KiB and constant fault fields. Ship one shared source
      for parser, overflow and backend errors. Label the daemon clock.
      Test word order, CRCs, saturation, concurrent reset and exact restore.
- [ ] Verify the paired host recognises `0x5001` and the agreed fault codes.
      Keep legacy readings visibly limited. Never change the bridge marker
      or count a daemon restart as an OS reboot.

## Scope boundaries

- Preserve pin layout, register lengths, application behaviour and IPC.
  The Pi correction explicitly changes the version and measurement semantics.
  No ThingsBoard credentials belong on the Pi.
- The paired master and host supply the catalogue and communication history
  while this Pi still runs field software. When enabling Pi
  collection later, bind its journal and OS health to the existing local node.
  The Pi client can also use its approved standalone identity off the Modbus
  network. The central contract is in the PIO implementation plan, section 10.
