"""pygame-ce implementation of the drawing calls used by pizza modes."""

import math

import pygame as pg


class PizzaRenderer:
    def __init__(self, app_dir, viewport):
        self.viewport = viewport
        self.origin = (viewport.center_x - viewport.radius, viewport.center_y - viewport.radius)
        side = math.ceil(viewport.diameter)
        self.frame = pg.Surface((side, side))
        self.layer = pg.Surface((side, side), pg.SRCALPHA)
        self.mask = pg.Surface((side, side))
        self.center = (round(viewport.radius), round(viewport.radius))
        pg.draw.circle(self.mask, "white", self.center, round(viewport.radius))
        self.asset = app_dir / "assets" / "wireframe_globe.png"
        self.scene_image = None
        self.scene_key = None
        self.fonts = {}
        self.labels = {}

    def _point(self, x, y):
        return (round(x - self.origin[0]), round(y - self.origin[1]))

    def begin_mode_frame(self, cfg, now_s):
        self.frame.fill("black")
        return self.viewport

    def end_mode_frame(self, cfg, now_s):
        self.frame.blit(self.mask, (0, 0), special_flags=pg.BLEND_RGB_MULT)
        radius = self.viewport.radius
        phase = now_s * 2000 * math.pi / max(100, cfg["glowanimspeed"])
        width = min(radius - 1, max(0.5, cfg["glow_radius"] - math.sin(phase) * cfg["glow_pulse_distance_px"]))
        colour = pg.Color(cfg["glow_colour"])
        self.layer.fill((0, 0, 0, 0))
        for offset in range(math.ceil(width)):
            t = max(0.0, 1 - offset / width)
            intensity = t * t * (3 - 2 * t)
            rgba = [round(channel * intensity) for channel in colour[:3]] + [round(255 * intensity)]
            pg.draw.circle(self.layer, rgba, self.center, round(radius - offset), 2)
        self.frame.blit(self.layer, (0, 0))

    def _geometry(self, vertices, colour, alpha, line_width):
        if not vertices or alpha <= 0:
            return
        points = [self._point(x, y) for x, y in zip(vertices[::2], vertices[1::2])]
        step = 3 if line_width is None else 2
        if len(points) % step or len(vertices) % 2:
            raise ValueError(f"Incomplete pizza geometry batch ({len(vertices)} coordinates)")
        target = self.frame if alpha >= 1 else self.layer
        if target is self.layer:
            # pygame.draw writes RGBA directly. Composite each batch in the game's draw order.
            xs, ys = zip(*points)
            pad = line_width or 1
            bounds = pg.Rect(min(xs) - pad, min(ys) - pad,
                             max(xs) - min(xs) + 2 * pad + 1, max(ys) - min(ys) + 2 * pad + 1)
            bounds = bounds.clip(self.frame.get_rect())
            if not bounds:
                return
            target.fill((0, 0, 0, 0), bounds)
            colour = (*pg.Color(colour)[:3], round(255 * alpha))
        for i in range(0, len(points), step):
            if line_width is None:
                pg.draw.polygon(target, colour, points[i:i + 3])
            else:
                pg.draw.line(target, colour, points[i], points[i + 1], line_width)
        if target is self.layer:
            self.frame.blit(target, bounds.topleft, bounds)

    def draw_globe_lines(self, vertices, color_hex, alpha=1.0, line_width=1.0):
        self._geometry(vertices, color_hex, alpha, max(1, round(line_width)))

    def draw_filled_triangles(self, vertices, color_hex, alpha=1.0):
        self._geometry(vertices, color_hex, alpha, None)

    def prepare_scene_image(self, cfg):
        key = (cfg["max_diameter"], cfg["rotation"])
        if key == self.scene_key:
            return
        image = pg.image.load(str(self.asset))
        diameter, rotation = key
        scale = min(1.0, diameter / max(image.get_size()))
        size = tuple(max(1, round(n * scale)) for n in image.get_size())
        image = pg.transform.smoothscale(image, size)
        self.scene_image = pg.transform.rotozoom(image, rotation, 1)
        self.scene_key = key

    def draw_scene_image(self, cfg, cx, cy):
        self.prepare_scene_image(cfg)
        self.frame.blit(self.scene_image, self.scene_image.get_rect(center=self._point(cx, cy)))

    def _font(self, size):
        if size not in self.fonts:
            self.fonts[size] = pg.font.Font(None, size)
            self.fonts[size].set_bold(True)
        return self.fonts[size]

    def measure_status_box(self, text, preferred_height):
        height = max(18, int(preferred_height))
        width, text_height = self._font(max(10, int(height * 0.82))).size(text)
        return width + 2 * max(12, height // 2), max(height, text_height + 2 * max(6, height // 4))

    def draw_status_box(self, slot, text, center_x, center_y, width, height, rotation_deg, fill_hex, alpha=1.0):
        if not text or width <= 0 or height <= 0 or alpha <= 0:
            return
        w, h = max(1, round(width)), max(1, round(height))
        key = (text, w, h, rotation_deg, fill_hex)
        cached = self.labels.get(slot)
        if cached is None or cached[0] != key:
            label = pg.Surface((w, h), pg.SRCALPHA)
            label.fill(fill_hex)
            for size in range(max(10, int(h * 0.82)), 7, -1):
                font = self._font(size)
                tw, th = font.size(text)
                if tw <= w - 2 * max(8, w // 14) and th <= h - 2 * max(4, h // 8):
                    break
            glyphs = font.render(text, True, "black")
            label.blit(glyphs, glyphs.get_rect(center=label.get_rect().center))
            label = pg.transform.rotozoom(label, -rotation_deg, 1)
            self.labels[slot] = (key, label)
        label = self.labels[slot][1]
        label.set_alpha(round(255 * min(1, alpha)))
        self.frame.blit(label, label.get_rect(center=self._point(center_x, center_y)))
