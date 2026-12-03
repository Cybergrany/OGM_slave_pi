# Pizza playtest window

Play the `pizza_right` modes from a local game checkout on a Windows desktop. The preview imports the game's registry, input router and mode implementations. A pygame-ce renderer draws their lines, triangles, rotated labels and image asset. The virtual board uses the slave Pi register store and shows the values published by the game.

## Run from PowerShell

From the root of `OGM_slave_pi`, set up the desktop environment once. These commands use Python 3.14 and pip 25.1 or later.

```powershell
py -3.14 -m venv .\tools\slave_pi_graphics\.venv
.\tools\slave_pi_graphics\.venv\Scripts\python.exe -m pip install --group ".\tools\slave_pi_graphics\pyproject.toml:preview"
```

With `OGM_The_Core` beside `OGM_slave_pi`, launch the right-hand display with one command.

```powershell
.\tools\slave_pi_graphics\.venv\Scripts\python.exe -m tools.slave_pi_graphics
```

For a different game checkout or worktree, pass its path or the path to its `pizza_right` directory. Mode names and IDs come from that checkout's registry.

```powershell
.\tools\slave_pi_graphics\.venv\Scripts\python.exe -m tools.slave_pi_graphics --app "..\OGM_The_Core" --mode missile_silo --seed 421
```

To playtest a new pizza mode, register it in that checkout's `pizza_modes` registry, relaunch with `--mode YOUR_MODE_NAME`, or select it with Tab. Modes using the existing pizza drawing calls work through the same desktop renderer.

| Key | Action |
| --- | --- |
| Arrow keys | Steer through the selected input source. Releasing the key or switching away from the window releases the input. |
| Tab or 0–9 | Cycle through registered modes or select a registered scene ID. Release directions after a scene change. |
| M | Toggle between the simulated master and the four local buttons. |
| C / D | Toggle the globe sight or drift. Hold a target in the centre of the sight until the published target count falls. |
| N | In Target Alignment, reload the editable round file. In the other scenes, launch a Missile Silo round with the selected seed. |
| R | Simulate board reset and apply the profile's reset scene and control defaults. |
| Esc | Close the window. |

The preview loads `prod_config/right.json` by default. Launch enables the sight as a master would. Board reset restores the configured sight setting. The default Missile Silo replay seed is `1234`. Its status readout uses the published values 0 (idle), 1 (waiting for neutral), 2 (running), 3 (impact) and 4 (complete).

Use `--surface left` for the other production profile or `--config PATH` for a tuning file. Relaunch to pick up source or configuration edits. With `--pinmap PATH`, the simulator resolves the manifest against an exported pizza child pinmap and validates its register spans. The default assigns local slots to the manifest's named controls. The terminal prints the selected app, configuration and board.

The window scales the completed circular playfield. Resizing preserves game coordinates and hitboxes. Fonts, rasterisation and border glow are desktop approximations. The installed Pi is the reference for panel alignment, GLES output, input latency and frame pacing.

## Play Target Alignment

Run from the Pi checkout with a game checkout containing scene 4. The example uses Up and Down for zoom, Left and Right for tilt, and six pairs on the selected surface.

```powershell
$python = ".\tools\slave_pi_graphics\.venv\Scripts\python.exe"
$round = ".\tools\slave_pi_graphics\target_alignment_round.json"
& $python -m tools.slave_pi_graphics --app "..\OGM_The_Core" --round $round --surface right --button-timing production
```

Edit the JSON and press **N**. The preview validates the settings, writes them to the surface’s virtual registers and commits a new round ID. A malformed edit leaves the current round available to play. Change `pair_count` to request a different number of targets. The same `layout_seed` reproduces the field. Set `OFF_SEED` to 0 to exercise immediate completion or 100 to start every assigned axis at its safe limit. `grace_px` defaults to 20 in the example.

Available button actions are `none`, `pan_up/down/left/right`, `tilt_up/down/left/right`, `rotate_cw`, `rotate_ccw`, `zoom_in` and `zoom_out`. Pair each pan, tilt and zoom axis with its opposite. A single rotation button wraps around. Production timing gives each simulated press the 800 ms minimum reported by the physical buttons. `M` switches between local buttons and the simulated master.

To check the field on both production surfaces before play, run the validator. It uses the Pi’s placement, geometry and movement bounds, reports whether the starting pose is already within grace, and returns a failing exit code if either surface rejects the file.

```powershell
& $python -m tools.slave_pi_graphics --app "..\OGM_The_Core" --validate-round $round
```

## Verify the preview

Run the integration tests from the Pi repo root with the desktop interpreter. They use the sibling game checkout by default. Set `PIZZA_PREVIEW_APP` to the `pizza_right` app directory to test a different checkout.

```powershell
.\tools\slave_pi_graphics\.venv\Scripts\python.exe -B -m unittest tools.slave_pi_graphics.test_preview
```
