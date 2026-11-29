"""Build Cutoff brand assets: SVGs with text converted to outlines, plus PNG renders.

Run from the repo root:
    uv run --with fonttools python docs/brand/build_brand.py --fonts /path/to/fonts

Fonts (SIL OFL): Inter variable and JetBrains Mono variable from github.com/google/fonts.
Text is converted to paths, so the SVGs render the same everywhere without the fonts.
"""

from __future__ import annotations

import argparse
import subprocess
from pathlib import Path

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

HERE = Path(__file__).parent
INK = "#0B0D10"
PAPER = "#F5F5F4"
SIGNAL = "#E5484D"
MUTED = "#8B8D98"
GRID = "#16181D"

MARK_BODY = (
    f'<path d="M76.29 43.93 A30 30 0 1 0 76.29 84.07" fill="none" stroke="{PAPER}" '
    'stroke-width="14"/>'
    f'<path d="M104 38 L90 90" fill="none" stroke="{SIGNAL}" stroke-width="9" '
    'stroke-linecap="round"/>'
)


def mark(x: float, y: float, size: float) -> str:
    s = size / 128
    return (
        f'<g transform="translate({x} {y}) scale({s})">'
        f'<rect width="128" height="128" rx="28" fill="{INK}"/>{MARK_BODY}</g>'
    )


class Face:
    def __init__(self, path: Path, wght: int, opsz: float | None = None):
        font = TTFont(path)
        axes = {"wght": wght}
        if opsz is not None and "opsz" in {a.axisTag for a in font["fvar"].axes}:
            axes["opsz"] = opsz
        self.font = instantiateVariableFont(font, axes)
        self.glyphs = self.font.getGlyphSet()
        self.cmap = self.font.getBestCmap()
        self.upm = self.font["head"].unitsPerEm
        self.hmtx = self.font["hmtx"]

    def text(self, s: str, x: float, y: float, size: float, fill: str, track: float = 0.0):
        """Return (svg path element, advance width). y is the baseline."""
        scale = size / self.upm
        pen = SVGPathPen(self.glyphs)
        cursor = 0.0
        for ch in s:
            name = self.cmap[ord(ch)]
            tpen = TransformPen(pen, (scale, 0, 0, -scale, x + cursor, y))
            self.glyphs[name].draw(tpen)
            cursor += self.hmtx[name][0] * scale + track * size
        width = cursor - track * size
        return f'<path d="{pen.getCommands()}" fill="{fill}"/>', width


def svg(w: int, h: int, body: str, label: str) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" '
        f'height="{h}" role="img" aria-label="{label}">{body}</svg>\n'
    )


def wordmark(inter: Face, text_fill: str) -> str:
    h = 128
    word, width = inter.text("cutoff", 156, 92, 96, text_fill, track=-0.03)
    return svg(int(156 + width + 8), h, mark(0, 0, 128) + word, "Cutoff")


def social(inter: Face, inter_reg: Face, mono: Face) -> str:
    w, h = 1280, 640
    lines = "".join(
        f'<path d="M{x} 0V{h}" stroke="{GRID}" stroke-width="1"/>' for x in range(0, w, 64)
    ) + "".join(f'<path d="M0 {y}H{w}" stroke="{GRID}" stroke-width="1"/>' for y in range(0, h, 64))
    word, _ = inter.text("cutoff", 360, 318, 168, PAPER, track=-0.035)
    tag, _ = inter_reg.text(
        "Stop the agent fleet. Revoke every key. Prove it.", 366, 400, 38, MUTED
    )
    prompt, pw = mono.text("$ ", 128, 548, 28, SIGNAL)
    cmd, _ = mono.text("cutoff kill --all", 128 + pw, 548, 28, PAPER)
    body = (
        f'<rect width="{w}" height="{h}" fill="{INK}"/>{lines}'
        + mark(128, 184, 192)
        + word
        + tag
        + prompt
        + cmd
    )
    return svg(w, h, body, "Cutoff: stop the agent fleet, revoke every key, prove it")


def render(src: Path, dst: Path, size: str) -> None:
    subprocess.run(
        ["convert", "-background", "none", "-density", "384", str(src), "-resize", size, str(dst)],
        check=True,
    )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fonts", type=Path, required=True)
    args = ap.parse_args()
    inter = Face(args.fonts / "Inter.ttf", 650, opsz=32)
    inter_reg = Face(args.fonts / "Inter.ttf", 450, opsz=18)
    mono = Face(args.fonts / "JetBrainsMono.ttf", 500)

    (HERE / "mark.svg").write_text(svg(128, 128, mark(0, 0, 128), "Cutoff"))
    (HERE / "wordmark-dark.svg").write_text(wordmark(inter, PAPER))
    (HERE / "wordmark-light.svg").write_text(wordmark(inter, INK))
    (HERE / "social-preview.svg").write_text(social(inter, inter_reg, mono))

    png = HERE / "png"
    png.mkdir(exist_ok=True)
    for n in (16, 32, 64, 128, 256, 512, 1024):
        render(HERE / "mark.svg", png / f"mark-{n}.png", f"{n}x{n}")
    render(HERE / "social-preview.svg", png / "social-preview.png", "1280x640")
    render(HERE / "wordmark-dark.svg", png / "wordmark-dark.png", "x256")
    render(HERE / "wordmark-light.svg", png / "wordmark-light.png", "x256")
    subprocess.run(
        ["convert", *(str(png / f"mark-{n}.png") for n in (16, 32, 64)), str(HERE / "favicon.ico")],
        check=True,
    )


if __name__ == "__main__":
    main()
