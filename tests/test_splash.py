"""Tests for the ADReach terminal splash animation."""
from __future__ import annotations

import io
import re

import pytest

from adreach import __version__, splash

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]")


def _plain(frame: str) -> list[str]:
    return [ANSI_RE.sub("", line).rstrip() for line in frame.split("\r\n")]


def test_splash_disabled_for_non_tty_stream(monkeypatch):
    monkeypatch.delenv("ADREACH_NO_ANIM", raising=False)
    assert splash.should_animate(io.StringIO()) is False
    assert splash.animate(io.StringIO(), duration=0.01) is False


def test_splash_env_kill_switch(monkeypatch):
    monkeypatch.setenv("ADREACH_NO_ANIM", "1")
    assert splash.should_animate(io.StringIO()) is False


@pytest.mark.parametrize("cols,rows", [(80, 24), (120, 40), (60, 18), (46, 15), (30, 10)])
def test_render_frame_all_layouts(cols, rows):
    for progress in (0.0, 0.25, 0.5, 0.75, 0.86, 0.95, 1.0):
        frame = splash.render_frame(cols, rows, progress, truecolor=True)
        lines = frame.split("\r\n")
        assert len(lines) == rows
        plain = _plain(frame)
        assert all(len(line) <= cols for line in plain)
        # 24-bit SGR colours emitted in truecolor mode
        assert "\x1b[38;2;" in frame
        assert "\x1b[48;2;" in frame


def test_render_frame_256_colour_fallback():
    frame = splash.render_frame(80, 24, 0.5, truecolor=False)
    assert "\x1b[38;5;" in frame
    assert "\x1b[48;5;" in frame
    assert "\x1b[38;2;" not in frame


def test_final_frame_contains_centred_lockup():
    cols, rows = 80, 24
    plain = _plain(splash.render_frame(cols, rows, 1.0, truecolor=True))
    joined = "\n".join(plain)
    assert "Active Directory path-of-least-privilege auditor" in joined
    assert f"v{__version__}" in joined
    # the tagline is horizontally centred
    tag_row = next(line for line in plain if "path-of-least-privilege" in line)
    left = len(tag_row) - len(tag_row.lstrip())
    text_width = len(tag_row.strip())
    assert abs(left - (cols - text_width) // 2) <= 1


def test_final_lockup_uses_braille_icon_on_tall_terminal():
    frame = splash.render_frame(80, 24, 1.0, truecolor=True)
    plain = "\n".join(_plain(frame))
    assert any(0x2800 <= ord(ch) <= 0x28FF for ch in plain)
    layout = splash.lockup_layout(80, 24)
    assert layout["use_icon"] is True
    assert layout["icon_rows"] == 6
    assert layout["banner_top"] > 0
    assert layout["tagline"]


def test_small_terminal_drops_icon_and_banner_art():
    layout = splash.lockup_layout(40, 12)
    assert layout["use_icon"] is False
    assert layout["banner"] == ["A D R e a c h"]
    assert layout["tagline"] == f"ADReach v{__version__}"


def test_frame_state_shrinks_and_centres():
    full = splash._frame_state(80, 24, 0.50)   # hold phase
    final = splash._frame_state(80, 24, 1.0)
    assert full["scale"] > final["scale"] * 1.5
    assert final["offset"] == 1.0
    layout = splash.lockup_layout(80, 24)
    assert final["centre_y"] == pytest.approx(layout["icon_center_y"])
    # final geometry is centred horizontally on the terminal
    assert layout["icon_center_y"] < 24 * 4 / 2  # icon sits above the wordmark


def test_print_lockup_non_tty_smoke(capsys):
    splash.print_lockup()
    out = capsys.readouterr().out
    plain = ANSI_RE.sub("", out)
    assert "path-of-least-privilege auditor" in plain
