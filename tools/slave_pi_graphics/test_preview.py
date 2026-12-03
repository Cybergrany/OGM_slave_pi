import json
import os
from pathlib import Path
import random
import tempfile
import unittest

os.environ.setdefault("PYGAME_HIDE_SUPPORT_PROMPT", "1")
import pygame as pg

from .__main__ import APP_PATH, handle_key
from .board import PreviewBoard
from .pizza import PizzaSession
from .renderer import PizzaRenderer


DEFAULT_APP = Path(__file__).resolve().parents[3] / "OGM_The_Core" / APP_PATH
APP = Path(os.environ.get("PIZZA_PREVIEW_APP", DEFAULT_APP)).resolve()


class BoardTests(unittest.TestCase):
    def test_exported_pinmap_controls_actual_handles_and_spans(self):
        manifest = {"pin_bindings": ["target_count"]}
        layout = {
            "label": "test-right",
            "totals": {"input_regs": 6},
            "pins": [
                {"name": "other", "input_regs": [1, 1]},
                {"name": "target_count", "input_regs": [4, 1]},
            ],
        }
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "pinmap.json"
            path.write_text(json.dumps(layout), encoding="utf-8")
            board = PreviewBoard(manifest, {"target_count": "input_regs"}, path)
            self.assertEqual(board.handles["target_count"], 2)
            board.request({"id": 12, "cmd": "set_many", "writes": [
                {"handle": 2, "values": {"input_regs": [11]}},
            ]})
            self.assertEqual(board.store.snapshot_tables()["input_regs"], [0, 0, 0, 0, 11, 0])
            with self.assertRaisesRegex(ValueError, "target_count.*holding_regs"):
                PreviewBoard(manifest, {"target_count": "holding_regs"}, path)


class PizzaPlayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (APP / "app.json").is_file():
            raise FileNotFoundError(f"Set PIZZA_PREVIEW_APP to the pizza_right app directory (looked in {APP})")

    def setUp(self):
        self.addCleanup(random.setstate, random.getstate())
        random.seed(7)
        pg.font.init()
        self.addCleanup(pg.font.quit)
        self.session = PizzaSession(APP, APP / "prod_config/right.json", None, "globe", 1234)
        state = self.session.state
        viewport = self.session.app.SdlGlesRenderer.viewport_from_config(state.cfg, 480, 480)
        self.renderer = PizzaRenderer(APP, viewport)
        self.session.host.prepare(self.renderer, state)
        self.addCleanup(self.session.host.shutdown, self.renderer, state)
        self.now = 0.0

    def frame(self, *directions):
        self.now += 1 / 45
        self.session.frame(self.renderer, 1 / 45, self.now, set(directions))

    def test_steer_and_clear_a_target_on_the_right_profile(self):
        board = self.session.board
        handle_key(pg.K_d, pg, self.session, self.now)
        self.frame()
        initial = board.read("target_count")
        self.frame()
        for _ in range(22):
            self.frame("right")
        self.assertEqual(board.read("motion_command"), 8)
        for _ in range(75):
            self.frame()
        self.assertEqual(board.read("motion_command"), 0)
        self.assertEqual(board.read("target_count"), initial - 1)
        self.assertEqual(self.renderer.frame.get_at((0, 0))[:3], (0, 0, 0))

    def test_handoff_round_replay_and_reset(self):
        s = self.session
        b = s.board
        self.frame()
        self.frame("up")
        handle_key(pg.K_n, pg, s, self.now)
        self.frame("up")
        self.frame("up")
        self.assertTrue(s.state.directional_input.gated)
        self.assertEqual(b.read("missile_status"), 1)
        for _ in range(4):
            self.frame()
        self.assertEqual(b.read("missile_status"), 2)
        round_id = b.read("missile_active_round_id")
        course = tuple(s.host.mode.runtime.events)
        self.assertTrue(course)
        handle_key(pg.K_n, pg, s, self.now)
        for _ in range(4):
            self.frame()
        self.assertEqual(b.read("missile_active_round_id"), round_id + 1)
        self.assertEqual(s.host.mode.runtime.effective_seed, 1234)
        self.assertEqual(tuple(s.host.mode.runtime.events), course)
        handle_key(pg.K_m, pg, s, self.now)
        self.frame("up", "right")
        self.assertEqual((b.read("button_up"), b.read("button_right"), b.read("motion_command")), (1, 1, 0))
        handle_key(pg.K_r, pg, s, self.now)
        self.frame()
        self.assertEqual(s.state.active_scene, s.state.cfg["reset_scene"])
        self.assertEqual(b.read("crosshair_enabled"), int(s.state.cfg["crosshair_enabled"]))
        self.assertEqual(b.read("missile_active_round_id"), 0)

    def test_image_and_screensaver_render_different_centres(self):
        handle_key(pg.K_0, pg, self.session, self.now)
        self.frame()
        center = self.renderer.center
        self.assertEqual(self.renderer.frame.get_at(center)[:3], (0, 0, 0))
        handle_key(pg.K_2, pg, self.session, self.now)
        self.frame()
        self.assertNotEqual(self.renderer.frame.get_at(center)[:3], (0, 0, 0))


if __name__ == "__main__":
    unittest.main()
