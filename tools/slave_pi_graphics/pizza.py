"""Adapter for the unmodified pizza_right application from a game checkout."""

import importlib
import json
import sys
import types
from pathlib import Path

from .board import PreviewBoard


DIRECTIONS = ("up", "down", "left", "right")
EXAMPLE_ROUND = Path(__file__).with_name("target_alignment_round.json")


def axis_bits(negative, positive):
    """Encode a master motion axis. Opposing directions cancel."""
    if negative == positive:
        return 0
    return 1 if negative else 2


def load_app(directory: Path):
    manifest = json.loads((directory / "app.json").read_text(encoding="utf-8"))
    if manifest.get("name") != "pizza_right" or not (directory / "pizza_runtime/app_runtime.py").is_file():
        raise ValueError(f"Expected a pizza_right app directory at {directory}")
    # One app per process. Imports from the selected checkout must stay read-only.
    sys.dont_write_bytecode = True
    if sys.path[0] != str(directory):
        sys.path.insert(0, str(directory))
    # Only the Pi startup diagnostics use grp. Their code is never invoked by this runner.
    stub_grp = sys.platform == "win32" and "grp" not in sys.modules
    if stub_grp:
        sys.modules["grp"] = types.ModuleType("grp")
    try:
        runtime = importlib.import_module("pizza_runtime.app_runtime")
        modes = importlib.import_module("pizza_modes")
        if any(not Path(module.__file__).resolve().is_relative_to(directory) for module in (runtime, modes)):
            raise RuntimeError("A different pizza checkout is loaded. Launch a new preview process.")
        registry = modes.build_mode_registry()
    finally:
        if stub_grp:
            del sys.modules["grp"]
    return manifest, runtime, registry


def load_alignment_round(path, profile):
    from pizza_runtime.alignment_registers import RoundSettings
    from pizza_modes.alignment_field import AlignmentField

    settings = RoundSettings.from_document(json.loads(path.read_text(encoding="utf-8")))
    field = AlignmentField(profile, settings)
    return settings, field


class PizzaSession:
    def __init__(self, directory, config_path, pinmap_path, mode, seed, round_path=None, production_timing=False):
        manifest, self.app, self.registry = load_app(directory)
        parsed = json.loads(config_path.read_text(encoding="utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError(f"Expected a config object in {config_path}")
        config = self.app.normalize_config(parsed, self.app.DEFAULT_CONFIG)
        tables = {name: "coils" for name in self.app.CONTROL_COILS}
        tables.update(dict.fromkeys(self.app.CONTROL_HR, "holding_regs"))
        tables.update(dict.fromkeys(self.app.CONTROL_IR, "input_regs"))
        tables.update(dict.fromkeys(self.app.MANUAL_BUTTON_KEYS, "discretes"))
        tables["RESET"] = "coils"
        self.board = PreviewBoard(manifest, tables, pinmap_path)
        self.state = self.app.RuntimeState(
            cfg=config, cfg_path=config_path, debug_hot_reload=False,
            handle_by_name=self.board.handles, ipc=self.board,
        )
        self.seed = seed
        self.round_path = round_path or EXAMPLE_ROUND
        self.production_timing = production_timing
        self.held_keys = set()
        self.latch_until = {}
        self.last_error = ""
        self.router = self.app.DirectionalInputRouter()
        self.app.seed_register_defaults(self.state)
        self.select_mode(self.mode_id(mode))
        # A simulated master enables play on the shipped right profile, which boots with the sight off.
        self.board.write("crosshair_enabled", True)
        if "missile_round_seed" in self.board.handles:
            self.board.write("missile_round_seed", seed)
        self.state.controls.update(self.board.snapshot())
        scene = self.app.resolve_scene(self.state)
        self.host = self.app.ModeHost(self.registry, scene, self.router)
        self.state.active_scene = self.state.requested_scene = scene

    def mode_id(self, value):
        for mode_id, spec in self.registry.specs.items():
            if str(value) in (str(mode_id), spec.name):
                return mode_id
        names = ", ".join(spec.name for spec in self.registry.specs.values())
        raise ValueError(f"Unknown pizza mode {value!r}. Available modes: {names}")

    def cycle_mode(self):
        ids = sorted(self.registry.specs)
        active, _known = self.registry.resolve(self.board.read("active_scene"))
        current = ids.index(active)
        self.select_mode(ids[(current + 1) % len(ids)])

    def select_mode(self, scene):
        if self.registry.specs[scene].name == "target_alignment":
            if "alignment_round_id" not in self.board.handles:
                raise ValueError("This pinmap has no complete target alignment register block")
            if self.board.read("alignment_round_id") == 0:
                self.load_round()
        self.board.write("active_scene", scene)
        self.last_error = ""

    def load_round(self):
        try:
            settings, _field = load_alignment_round(self.round_path, self.state.cfg)
        except (ValueError, OSError) as exc:
            raise ValueError(f"{self.round_path}: {exc}") from exc
        for name, value in settings.register_values().items():
            self.board.write(name, value)
        generation = self.board.read("alignment_round_id") % 65535 + 1
        self.board.write("alignment_round_id", generation)
        self.last_error = ""

    def reset_board(self, now):
        scene = self.state.cfg["reset_scene"]
        self.board.reset()
        self.release_keys()
        self.last_error = ""
        self.app.seed_register_defaults(self.state, scene_override=scene)
        self.state.controls.update(self.board.snapshot())
        self.host.reset_all(scene, self.state, now)
        self.state.active_scene = self.host.current_mode
        self.state.requested_scene = scene

    def replay_round(self):
        current, _ = self.registry.resolve(self.board.read("active_scene"))
        if self.registry.specs[current].name == "target_alignment":
            self.load_round()
            return
        scene = self.mode_id("missile_silo")
        self.board.write("missile_round_seed", self.seed)
        self.board.write("active_scene", scene)
        self.board.write("missile_round_id", (self.board.read("missile_round_id") + 1) & 0xFFFF)

    def release_keys(self):
        self.held_keys.clear()
        self.latch_until.clear()

    def apply_keys(self, held, now):
        if self.production_timing:
            for direction in held - self.held_keys:
                # The physical Pi retains a reported rising edge for 800 ms.
                # A second tap before release does not restart that latch.
                if now >= self.latch_until.get(direction, 0):
                    self.latch_until[direction] = now + 0.8
            self.held_keys = set(held)
            held = held | {d for d, end in self.latch_until.items() if now < end}

        manual = bool(self.board.read("manual_control"))
        for direction in DIRECTIONS:
            self.board.write(f"button_{direction}", manual and direction in held)
        if "motion_command" in self.board.handles:
            vertical_bits = axis_bits("up" in held, "down" in held)
            horizontal_bits = axis_bits("left" in held, "right" in held)
            self.board.write("motion_command", 0 if manual else vertical_bits | (horizontal_bits << 2))
        else:
            for direction in DIRECTIONS:
                self.board.write(direction, not manual and direction in held)

    def frame(self, renderer, dt, now, held):
        self.apply_keys(held, now)
        state = self.state
        state.controls.update(self.board.snapshot())
        state.requested_scene = self.app.resolve_scene(state)
        self.host.select(state.requested_scene, state, now)
        state.active_scene = self.host.current_mode
        raw = self.app.DirectionLevels(*self.app.resolve_raw_direction_inputs(state))
        state.directional_input = self.router.sample(
            raw, all_sources_neutral=self.app.all_direction_sources_neutral(state)
        )
        state.viewport = renderer.begin_mode_frame(state.cfg, now)
        self.host.update_render(max(0.001, min(0.25, dt)), state, renderer, now)
        renderer.end_mode_frame(state.cfg, now)
