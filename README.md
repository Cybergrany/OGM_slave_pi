# OGM_slave_pi

Raspberry Pi Modbus RTU slave + IPC gateway for OpenGameMaster pin layouts.
This repo reads the same `ExternalIODefines.yaml` used by `OGM_The_Core`,
exports a per-board pinmap JSON (register layout + hash), and exposes
registers over a local Unix socket for other programs on the Pi.

## What lives here

- `config/ExternalIODefines.yaml`: manual copy of the master pin list.
- `config/PinTraits.yaml`: master register footprint definitions.
- `config/CustomSlaveDefines/PinTraits.yaml`: custom pin footprints.
- `scripts/export_pinmap.py`: YAML -> pinmap JSON exporter.
- `scripts/install_pi.sh`: installer/update script with UART preflight/fix support.
- `ogm_pi/`: daemon + IPC client modules.
- `ogm_pi/custom_loader.py`: dynamic loader for custom runtime pin handlers.
- `systemd/`: example units for a root-owned socket and user-owned service.

## Recommended deploy flow (from OGM_The_Core)

For production deployments, use:

```bash
cd /path/to/OGM_The_Core
python3 scripts/deploy_slave_pi.py
```

That helper exports pinmaps from master source-of-truth files, bundles custom
Pi pin handlers from `OGM_The_Core/Defines/CustomSlaveDefines/slave_pi`,
uploads the runtime/config payload to the Pi, and runs install or sync actions.

Before an app-only visual/gameplay test, see
[Desktop App Backup and Rollback](docs/app_backup_rollback.md) for a cold-copy
procedure that preserves the deployed app, configuration and Python environment.

In Desktop deploy layout (`/home/<user>/Desktop/OGM_slave_pi`), daemon runtime
logs and crash dumps are persisted under:
- `runtime_failures.log`
- `crash_dumps/` (timestamped dumps + `latest.log`)

## Pi hook test app

Modbus receive framing, custom shape hooks, diagnostics and rollout limits are
documented in [Modbus RX framing](docs/modbus_rx_framing.md).

Deploy-loadable GUI-emulation integration tests live under `tests/`.

- Setup/install/run/uninstall guide: `tests/README.md`
- Test app payload source: `tests/slave_pi_apps/gui_hook_test`

## Installation (Pi)

1) **Install system dependencies** (libmodbus runtime + libgpiod bindings):
```bash
sudo apt-get update
sudo apt-get install -y libmodbus5 python3-libgpiod \
  || sudo apt-get install -y libmodbus python3-gpiod
```

2) **Create a virtualenv and install Python deps**:
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

3) **Copy/refresh config files** (manual workflow):
- Update `config/ExternalIODefines.yaml` from `OGM_The_Core/Defines/ExternalIODefines.yaml`.
- Update `config/PinTraits.yaml` from `OGM_Portable/Defines/PinTraits.yaml`.
- Update `config/CustomSlaveDefines/PinTraits.yaml` from `OGM_The_Core/Defines/CustomSlaveDefines/PinTraits.yaml`.

4) **Export a pinmap for the board address**:
```bash
python3 scripts/export_pinmap.py --address 99 --output out/pinmap_99.json
```
Notes:
- The exporter accepts version-1 definitions and version-2 definitions with
  boards/bridges under `networks`. Traits and exported pinmap JSON remain version 1.
- With version 2, baud comes from the selected network's `serial.baud`. If an
  address appears on multiple networks, use `--name` or `--network <network_name>`.
  The Core deployment wrapper currently selects by address, so ambiguous board
  addresses require exporting explicitly rather than guessing a network.
- Use `--name <board_name>` instead of `--address` if you prefer names.
- Use `--skip-external` to ignore boards marked `external_management: true`.
- For bridge children, use `--child-name`/`--child-address` and optionally `--bridge-name`:
  `python3 scripts/export_pinmap.py --child-name slave_pi --bridge-name bridge_console --output out/pinmap_slave_pi.json`

5) **Configure the daemon**:

Edit `config/ogm_pi.yaml` (or `/etc/ogm_pi/ogm_pi.yaml` if using systemd) to set the
pinmap path and serial settings.

Example:
```yaml
pinmap: /etc/ogm_pi/pinmap.json
custom_types_dir: /opt/OGM_slave_pi/custom_types
apps_dir: /opt/OGM_slave_pi/apps
app_config_version: 2
serial: /dev/serial0
baud: 250000
slave_address: 99
gpio_chip: /dev/gpiochip0
modbus_log_every_failure: false
modbus_show_all_frames: false
apps:
  cctv_station:
    enabled: true
    name: cctv_station
    command: "python3 scripts/run_kiosk.py"
    # Optional. If blank, daemon uses "<apps_dir>/<app.name>".
    cwd: ""
    restart_policy: always
    restart_backoff_ms: 2000
    startup_timeout_ms: 10000
    shutdown_timeout_ms: 5000
    # Pin names resolved once to handles and passed to this child app via env.
    pin_bindings: []
    # Pin names that map to GPIO lines this app may access through IPC.
    gpio_bindings: []
    env: {}
```
For USB adapters instead of GPIO14/15 UART, use `serial: /dev/ttyUSB0` (or your adapter path).

`app_config_version: 2` and `apps:` are mandatory. A legacy top-level `app:`
block is rejected at daemon startup with an instruction to run a full runtime
upgrade/install, because mixed supervisor/runtime versions are intentionally
not supported.

Child app environment injected by daemon:
- `OGM_PI_SOCKET_PATH`
- `OGM_PI_APPS_DIR`
- `OGM_PI_PINMAP_HASH`, `OGM_PI_BOARD_ID`, `OGM_PI_BOARD_NAME`
- `OGM_PI_PIN_BINDINGS` (JSON array of `{name,handle}`)
- `OGM_PI_GPIO_BINDINGS` (JSON array of `{name,handle,line}`)

Supervised app IPC is scoped by process identity. A child app can only read or
write handles declared in its own `pin_bindings`, and can only use GPIO handles
declared in its own `gpio_bindings`. Plain string `pin_bindings` are writable
for compatibility. To share a register for observation without creating a
multi-writer conflict, use `pin_bindings: [{name: SomePin, access: read}]`.
If two enabled apps both declare writable access to the same pin, daemon startup
fails loudly and names the conflicting apps.

Each supervised app runs in a dedicated process group. App reload, daemon
shutdown, and unexpected app-wrapper exit terminate the complete process tree
before restart. This is required for wrappers that launch compositors or media
workers; descendants must not survive and retain DRM, GPIO, or audio resources.

6) **Run the daemon**:
```bash
python3 -m ogm_pi.daemon --config config/ogm_pi.yaml
```
If you only want IPC (no Modbus backend), add `--no-modbus`.
Optional serial settings: `--parity`, `--data-bits`, `--stop-bits`.
GPIO example (BCM numbering via libgpiod):
```bash
python3 -m ogm_pi.daemon --config config/ogm_pi.yaml
```

7) **View live logs**
```bash
journalctl -fu ogm_pi.service
```

## IPC usage (Unix socket)

The daemon exposes a line-delimited JSON protocol over `/run/ogm_pi.sock`.
Each request is a single JSON line, and each response is a JSON line.
If you are not using the systemd socket unit, set `--socket-path` to a
user-writable path (for example `/tmp/ogm_pi.sock`) or run the daemon with
privileges that can create `/run/ogm_pi.sock`.

Supported commands:
- `list` (list pins + spans)
- `get` (read all registers associated with a pin)
- `set` (write registers; IPC allows all types)
- `schema` (return the full pinmap JSON)
- `resolve` (resolve pin names to stable integer handles)
- `get_many` / `set_many` (batch read/write by handle)
- `gpio_read` / `gpio_write` (GPIO by handle; app-claimed lines only)
- `app_reload` (restart all configured child apps, or one named child app, without daemon restart)
- `subscribe` (stream events: `change`, `board_reset`)

Examples:
```bash
python3 -m ogm_pi.cli list
python3 -m ogm_pi.cli get DoorSensor
python3 -m ogm_pi.cli set LightRelay --type coils --value 1
python3 -m ogm_pi.cli resolve DoorSensor LightRelay
python3 -m ogm_pi.cli get-many 1 2
python3 -m ogm_pi.cli app-reload
python3 -m ogm_pi.cli app-reload cctv_station
python3 -m ogm_pi.cli schema
```

Subscribe example (NDJSON stream):
```bash
printf '{"id":1,"cmd":"subscribe","events":["change","board_reset"],"types":["coils","holding_regs"]}\n' | socat - UNIX-CONNECT:/run/ogm_pi.sock
```
Helper script:
```bash
./scripts/subscribe.py --socket /run/ogm_pi.sock --events change,board_reset --types coils,holding_regs
```
`subscribe` emits:
- `change` for Modbus master writes and IPC `set` / `set_many` writes
- `board_reset` when `BOARD_RESET` runs through runtime reset flow
- `ipc_seq` on every event; strict clients can reconnect with
  `since_ipc_seq` to replay retained events without a delivery gap

`get` and `get_many` return register values and an `ipc_seq` from the same
snapshot. A client can subscribe from that cursor using its usual filters.
When the shared history fills, unrelated pin changes can age out without
interrupting that client. An evicted matching event returns
`replay_unavailable`. Board resets match every subscription that requests
them, regardless of pin names or register types.

Apps that need physical controls can add `"include_local_inputs": true` to
`get_many`. A primed `INPUT_DIGITAL` item then also contains, for example,
`"local_input": {"stable_high": false, "press_seq": 3}`. The level includes
polarity and debounce, before either latch. The counter increments on each
accepted press during this daemon's lifetime. Priming and board reset do
not synthesize presses. Baseline it on startup and after interruptions.
This snapshot uses the usual pin read permissions. Register `values`,
Modbus reads and the subscription cursor are unchanged.

`get` can include `since` to check for master-originated changes:
```bash
printf '{"id":2,"cmd":"get","name":"LightRelay","since":40}\n' | socat - UNIX-CONNECT:/run/ogm_pi.sock
```

## Python example (direct socket)

```python
import json
import socket

SOCK_PATH = "/run/ogm_pi.sock"

def request(payload):
    msg = json.dumps(payload).encode("utf-8") + b"\n"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.connect(SOCK_PATH)
        sock.sendall(msg)
        data = sock.makefile("rb").readline()
    return json.loads(data.decode("utf-8"))

# Read a pin
resp = request({"id": 1, "cmd": "get", "name": "DoorSensor"})
print(resp)

# Write a pin (coils/holding_regs are writable by Modbus; IPC can write any type)
resp = request({
    "id": 2,
    "cmd": "set",
    "name": "LightRelay",
    "values": {"coils": [1]}
})
print(resp)
```

## Systemd integration (optional)

This repo ships example units that create the socket as root and run the
daemon as a non-root user. Adjust `User`, `Group`, and `ExecStart` to fit
your system.

```bash
sudo cp systemd/ogm_pi.socket /etc/systemd/system/
sudo cp systemd/ogm_pi.service /etc/systemd/system/

# Edit /etc/ogm_pi/ogm_pi.yaml to point at your pinmap and serial device.
sudo systemctl daemon-reload
sudo systemctl enable --now ogm_pi.socket
```

The socket unit controls permissions via `SocketMode` and `SocketGroup`.
Add your client user to that group to allow IPC access.

## Install script (Pi)

```bash
sudo ./scripts/install_pi.sh --board-name slave_pi --slave-address 99
```

This installs OS deps, creates the service user, copies the repo to `/opt/OGM_slave_pi`,
installs the venv, writes `/etc/ogm_pi/ogm_pi.yaml`, exports a pinmap to
`/etc/ogm_pi/pinmap.json`, and enables systemd units.

By default, the installer now prompts:
- `Use default install config for GPIO14/15 RS485 [Y/n]`
- `Disable Bluetooth and dedicate serial0 to GPIO14/15 (recommended) [Y/n]`

If accepted (default), it uses `/dev/serial0` and applies UART compatibility
checks/fixes (`--uart-fix`) for better Modbus RTU reliability on Pi UART pins.
Use `--no-default-install-config` and/or `--no-uart-fix` to opt out.

UART preflight/fix behavior (for `/dev/serial*`, `/dev/ttyAMA*`, `/dev/ttyS*`):
- Reports resolved UART mapping (`readlink -f`), serial-getty status, and cmdline serial console state.
- With `--uart-fix` (default), applies compatibility updates (enable UART, disable serial console/getty; optionally disable bt UART service when dedicated serial0 mode is accepted).
- If UART boot settings are changed, installer marks reboot required, enables units, and skips immediate service restart.
- Hard-fails if parity `E/O` is requested while selected UART resolves to `ttyS*` (mini UART).

Common variations:

```bash
# Bridge child pinmap (under bridge_console)
sudo ./scripts/install_pi.sh --child-name slave_pi --bridge-name bridge_console --slave-address 99

# Use a prebuilt pinmap
sudo ./scripts/install_pi.sh --pinmap-src /path/to/pinmap.json --write-pinmap

# Update install in place (preserve config/pinmap)
sudo ./scripts/install_pi.sh --update

# Update install and explicitly regenerate config + bundled apps
sudo ./scripts/install_pi.sh --update --write-config --write-apps

# Non-interactive install using default GPIO14/15 profile
sudo ./scripts/install_pi.sh --default-install-config --board-name slave_pi --slave-address 99

# USB RS485 adapter install (skip default GPIO14/15 profile prompt/settings)
sudo ./scripts/install_pi.sh --no-default-install-config --serial /dev/ttyUSB0 --board-name slave_pi --slave-address 99

# Remove units (keep config + install)
sudo ./scripts/install_pi.sh --uninstall

# Remove units and purge install/config dirs
sudo ./scripts/install_pi.sh --uninstall --purge

# Desktop deploy-layout cleanup (service + runtime/config/incoming/staging)
sudo ./scripts/uninstall.sh

# Also remove deploy/runtime failure logs under Desktop/OGM_slave_pi
sudo ./scripts/uninstall.sh --delete-logs
```

If `ogm_pi.yaml` already exists, installer preserves it by default. With config
override flags, interactive runs now prompt before regenerating; non-interactive
runs preserve unless `--write-config` is provided.
If the apps dir already exists and has files, installer preserves existing app
payloads by default and prompts on interactive runs; use `--write-apps` to force
overwrite/sync from the bundle.
Installer also applies shared runtime permissions so both `ogm_pi` and the invoking
user can read/write under the install tree (including app payload output folders).
Use `--skip-apt`/`--skip-pip` for offline installs and `--skip-systemd` to avoid
touching systemd. If you change `--target-dir`, `--config-dir`, or `--socket-path`,
the installer writes matching systemd units.
Custom handler modules default to `<target-dir>/custom_types`; override with
`--custom-types-dir` if needed.
Child app payload root defaults to `<target-dir>/apps`; override with `--apps-dir`.

## Pinmap JSON schema (v1)

Root fields (summary):
- `schema_version`: integer
- `generated_at`: ISO-8601 string
- `source`: file paths used for generation
- `network_baud`: from ExternalIODefines.yaml
- `hash`: 32-bit FNV-1a layout hash (master-compatible)
- `id`, `label`, `kind`, `address`, `zone`, `reset_on_init`, `has_stats`
- `totals`: register totals by type
- `pins`: ordered list, starting with injected `PIN_HASH`

Each pin record:
- `name`, `type`, `pin`, `args`
- `coils`, `discretes`, `input_regs`, `holding_regs` as `[start, count]`

`pin` may be an int or a string token (e.g., `A0`). `args` is always an
array (empty if none) and is passed through without interpretation so
future scripts can add semantics if needed.

## Custom pin handlers

`ogm_pi` can load custom runtime handlers from a directory of Python modules.

- Config key: `custom_types_dir` (CLI override: `--custom-types-dir`)
- Default when unset: `<install-root>/custom_types` (for example `/opt/OGM_slave_pi/custom_types`)
- Each module may export:
  - `HANDLER_TYPES = {"PIN_TYPE_NAME": HandlerClass, ...}`
  - `METRIC_INPUT_REGS = {"pin_name": MetricHandlerClass, ...}` (optional)

Handler classes should follow the built-in `PinHandler` interface
(`init`, `update`, `reset`, optional `force_safe`), and can import helpers
from `ogm_pi.pin_runtime`.

`ogm_pi` fails startup if:
- `custom_types_dir` is configured but missing
- a custom module fails to import
- custom handler/metric names collide with built-ins or each other

## Custom type workflow example (TM1637)

- Add/maintain trait footprint in `OGM_The_Core/Defines/CustomSlaveDefines/PinTraits.yaml`.
- Add runtime module in `OGM_The_Core/Defines/CustomSlaveDefines/slave_pi/` exporting `HANDLER_TYPES`.
- Add app payload files (optional) in `OGM_The_Core/Defines/CustomSlaveDefines/slave_pi_apps/`.
- Use pin entries in `ExternalIODefines.yaml` with matching type and args.
  For `segmentDisplay_tm1637`: `args: [clk_gpio, dio_gpio, optional_boot_test_ms, optional_bit_delay_us]`.
- Deploy using `OGM_The_Core/scripts/deploy_slave_pi.py` so custom handler files are synced to the Pi runtime.
- Use deploy action `sync-app` to hotload app payload updates and trigger `app_reload`.

## Notes / gotchas

- `PIN_HASH` uses two input registers: low word first, high word second. Bridge children use `child_hash_<child_name>` for the hash pin name.
- Pin order matters for register layout; do not reorder YAML entries.
- Modbus writes should only target coils/holding regs, but IPC can write all.
- Bridge child pinmaps are supported, but OGM_slave_pi itself remains a single Modbus slave (it does not act as a bridge).
- If a pin is named `pi_cpu_temp_c_x100` or `pi_cpu_load_1m_x100`, the daemon will populate it from system metrics.
- BOARD_STATS uptime uses the daemon service lifetime (resets on service restart).
- BOARD_SHUTDOWN is an edge-triggered admin pin (`1 coil + 1 discrete online flag`): when its coil is set true the daemon clears the coil, sets online false, then runs `sudo -n /usr/local/sbin/ogm_pi_shutdown` (installed by `install_pi.sh`, executes `shutdown now` as root). Wake is not implemented; bring the slave back by external power cycle.
- GPIO collisions are hard-fail: runtime pin handlers and child apps cannot claim the same line.
- `INPUT_DIGITAL` uses active-low GPIO input (`pull_up=True`) and supports
  optional `args: [latch_ms, debounce_ms]`. `latch_ms` is the minimum reported
  state time for both pressed and released states; `debounce_ms` applies only to
  rising/pressed transitions. The asymmetric form
  `args: [high_latch_ms, debounce_ms, low_latch_ms]` can retain brief presses
  without delaying the next press while released. Changing args changes the pin
  hash, so regenerate and redeploy matching master/bridge/Pi pinmaps together.

## Example Raspberry Pi board entry

```yaml
- name: slave_pi
  address: 99
  zone: 0
  external_management: true
  has_stats: true
  reset_on_init: true
  pins:
    # Use Raspberry Pi BCM GPIO numbering.
    - { name: pi_input_1,  type: INPUT_DIGITAL,  pin: 17, args: [200, 0] }
    - { name: pi_input_2,  type: INPUT_DIGITAL,  pin: 27 }
    - { name: pi_output_1, type: OUTPUT_DIGITAL, pin: 22, args: [0] }
    - { name: pi_output_2, type: OUTPUT_DIGITAL, pin: 23, args: [0] }
    - { name: pi_cpu_temp_c_x100,  type: PLAIN_INPUT_REG, args: [0] }    # centigrade * 100
    - { name: pi_cpu_load_1m_x100, type: PLAIN_INPUT_REG, args: [0] }    # load avg * 100
    - { name: SHUTDOWN, type: BOARD_SHUTDOWN, pin: 0 }                    # coil trigger + online DI
    - { name: RESET, type: BOARD_RESET, pin: 0 }
```
