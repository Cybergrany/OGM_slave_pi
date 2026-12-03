"""Launch a pizza playtest window against a local game checkout."""

import argparse
import json
import os
from pathlib import Path
import sys
import time

from .pizza import PizzaSession, load_alignment_round, load_app


APP_PATH = Path("Defines/CustomSlaveDefines/slave_pi_apps/pizza_right")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    default_game = Path(__file__).resolve().parents[3] / "OGM_The_Core"
    parser.add_argument("--app", type=Path, default=default_game, help="Pizza app directory or OGM game checkout (default: sibling OGM_The_Core)")
    profile = parser.add_mutually_exclusive_group()
    profile.add_argument("--surface", choices=("right", "left"), default="right", help="Production panel profile (default: right)")
    profile.add_argument("--config", type=Path, help="Use this pizza JSON config for the preview")
    parser.add_argument("--pinmap", type=Path, help="Exported pizza child pinmap (default: local slots from app.json)")
    parser.add_argument("--mode", help="Registered mode name or numeric scene ID (default: globe)")
    parser.add_argument("--seed", type=int, default=1234, help="Missile Silo course seed for launch and replay (default: 1234)")
    rounds = parser.add_mutually_exclusive_group()
    rounds.add_argument("--round", type=Path, help="Editable target alignment round JSON (N reloads it)")
    rounds.add_argument("--validate-round", type=Path, help="Check a round against both production surfaces without opening a window")
    parser.add_argument("--button-timing", choices=("direct", "production"), default="direct",
                        help="Production emulates the pizza controller's 800 ms minimum press")
    args = parser.parse_args(argv)
    if args.mode is None:
        args.mode = "target_alignment" if args.round else "globe"
    if not 1 <= args.seed <= 65535:
        parser.error("--seed must be between 1 and 65535")
    return args


def handle_key(key, pg, session, now):
    board = session.board
    if key == pg.K_TAB:
        session.cycle_mode()
    elif pg.K_0 <= key <= pg.K_9:
        scene = key - pg.K_0
        if scene in session.registry.specs:
            session.select_mode(scene)
    elif key == pg.K_r:
        session.reset_board(now)
    elif key == pg.K_n:
        session.replay_round()
    elif key in (pg.K_m, pg.K_c, pg.K_d):
        name = {pg.K_m: "manual_control", pg.K_c: "crosshair_enabled", pg.K_d: "globe_drift"}[key]
        board.write(name, not board.read(name))


def status_line(session):
    board = session.board
    source = "Buttons" if board.read("manual_control") else "Remote"
    if source == "Remote" and "motion_command" in board.handles:
        source += f" 0x{board.read('motion_command'):X}"
    mode_name = session.host.mode.name
    if mode_name == "missile_silo":
        return (f"{source}    Status {board.read('missile_status')}    "
                f"Progress {board.read('missile_progress') / 10:g}%    Impacts {board.read('missile_collision_count')}    "
                f"Round {board.read('missile_active_round_id')}    Seed {board.read('missile_round_seed')}")
    if mode_name == "target_alignment" and "alignment_status" in board.handles:
        from pizza_runtime.alignment_registers import Status
        published = Status(board.read("alignment_status"))
        return (f"{source}    {published.name}    Round {board.read('alignment_ack_round_id')}    "
                f"Pairs {board.read('alignment_pair_count')}    Seed {board.read('alignment_layout_seed')}")
    if mode_name == "globe":
        sight = "on" if board.read("crosshair_enabled") else "off"
        drift = "on" if board.read("globe_drift") else "off"
        return f"{source}    Targets {board.read('target_count')}    Sight {sight}    Drift {drift}"
    return source


def present(pg, screen, renderer, session, font):
    width, height = screen.get_size()
    screen.fill("#11161c")
    replay = "N  reload round file" if session.host.mode.name == "target_alignment" else "N  replay seeded course"
    rows = (
        (f"{session.host.mode.name}    {status_line(session)}", "#ecf4fa"),
        ("Arrows  steer     Tab / 0-9  scene     M  input     C  sight     D  drift", "#acb9c3"),
        (session.last_error or f"{replay}     R  board reset     Esc  quit", "#ffcb75" if session.last_error else "#acb9c3"),
    )
    line_height = font.get_linesize() + 3
    footer = len(rows) * line_height + 12
    available = max(1, height - footer)
    side = max(1, min(width, available))
    panel = pg.transform.smoothscale(renderer.frame, (side, side))
    screen.blit(panel, ((width - side) // 2, (available - side) // 2))
    for index, (text, colour) in enumerate(rows):
        line = font.render(text, True, colour)
        screen.blit(line, (8, available + 5 + index * line_height))
    pg.display.flip()


def run_window(pg, session, directory, config_path):
    from .renderer import PizzaRenderer

    pg.display.init()
    pg.font.init()
    try:
        screen = pg.display.set_mode((680, 730), pg.RESIZABLE)
        pg.display.set_caption(f"Pizza playtest  |  {config_path.name}  |  {session.board.label}  |  {directory}")
        cfg = session.state.cfg
        viewport = session.app.SdlGlesRenderer.viewport_from_config(cfg, 480, 480)
        renderer = PizzaRenderer(directory, viewport)
        font = pg.font.Font(pg.font.match_font(("Inter", "Roboto")), 21)
        arrows = {pg.K_UP: "up", pg.K_DOWN: "down", pg.K_LEFT: "left", pg.K_RIGHT: "right"}
        held = set()
        clock = pg.time.Clock()
        try:
            session.host.prepare(renderer, session.state)
            last_frame = time.monotonic()
            while True:
                now = time.monotonic()
                for event in pg.event.get():
                    if event.type == pg.QUIT or (event.type == pg.KEYDOWN and event.key == pg.K_ESCAPE):
                        return
                    if event.type == pg.WINDOWFOCUSLOST:
                        held.clear()
                        session.release_keys()
                    elif event.type == pg.KEYDOWN:
                        if event.key in arrows:
                            held.add(arrows[event.key])
                        elif not getattr(event, "repeat", False):
                            try:
                                handle_key(event.key, pg, session, now)
                            except (ValueError, OSError) as exc:
                                session.last_error = str(exc)
                                print(session.last_error, file=sys.stderr, flush=True)
                    elif event.type == pg.KEYUP and event.key in arrows:
                        held.discard(arrows[event.key])
                session.frame(renderer, now - last_frame, now, held)
                present(pg, screen, renderer, session, font)
                last_frame = now
                clock.tick(cfg["target_fps"])
        finally:
            session.host.shutdown(renderer, session.state)
    finally:
        pg.quit()


def validate_round(directory, path, extra_profile=None):
    _, runtime, registry = load_app(directory)
    if not any(spec.name == "target_alignment" for spec in registry.specs.values()):
        raise ValueError(f"{directory} does not provide target_alignment")
    profiles = [directory / "prod_config" / (side + ".json") for side in ("left", "right")]
    if extra_profile is not None:
        profiles.append(extra_profile)
    valid = True
    for profile in profiles:
        try:
            cfg = runtime.normalize_config(json.loads(profile.read_text(encoding="utf-8")), runtime.DEFAULT_CONFIG)
            settings, field = load_alignment_round(path, cfg)
            from pizza_modes.alignment_field import full_matching
            covered = full_matching(field.contacts(field.centers()))
            print(f"{profile.name}: valid, {settings.pair_count} pairs, seed {settings.layout_seed}, "
                  f"OFF_SEED {settings.off_seed}, starts fully covered: {covered}")
        except (ValueError, OSError) as exc:
            print(f"{profile.name}: {path}: {exc}", file=sys.stderr)
            valid = False
    return 0 if valid else 1


def main(argv=None):
    args = parse_args(argv)
    directory = args.app.expanduser().resolve()
    if not (directory / "app.json").is_file() and (directory / APP_PATH).is_dir():
        directory = directory / APP_PATH
    config = args.config.resolve() if args.config else directory / "prod_config" / f"{args.surface}.json"
    os.environ.setdefault("PYGAME_HIDE_SUPPORT_PROMPT", "1")
    try:
        if args.validate_round is not None:
            return validate_round(directory, args.validate_round, args.config)
        import pygame as pg
        if not getattr(pg, "IS_CE", False):
            raise RuntimeError("The preview requires pygame-ce. See the testbench README for setup.")
        session = PizzaSession(directory, config, args.pinmap, args.mode, args.seed, args.round,
                               production_timing=args.button_timing == "production")
        print(f"App: {directory}\nConfig: {config}\nBoard: {session.board.label}", flush=True)
        run_window(pg, session, directory, config)
    except Exception as exc:
        print(f"Pizza preview failed ({directory}): {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
