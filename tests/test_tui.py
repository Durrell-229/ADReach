"""Tests for the ADReach Textual TUI."""
from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

pytest.importorskip("textual", reason="Textual is required for the TUI tests")

from textual.widgets import Input, RichLog, Select, Switch

from adreach import splash
from adreach.tui import (
    AdReachApp,
    SplashScreen,
    TuiScreen,
    command_specs,
    coerce_value,
    namespace_from_values,
)

SAMPLE = str(Path(__file__).resolve().parent.parent / "examples" / "sample-domain.json")


def test_specs_cover_cli_commands_without_internal_ones():
    specs = command_specs()
    assert set(specs) == {
        "collect", "paths", "export", "exploit", "roast",
        "rbcd", "adcs", "coerce", "dcsync",
        "tools", "ctf", "import",
    }
    assert all(spec.handler for spec in specs.values())
    assert all(spec.fields for spec in specs.values())


def test_specs_include_unified_ctf_tools():
    by_name = {f.dest: f for f in command_specs()["ctf"].fields}
    assert by_name["target"].required is True
    assert by_name["domain"].required is True
    assert by_name["username"].required is True
    assert by_name["mode"].kind == "choice"
    assert by_name["mode"].choices == ("recon", "full")
    assert by_name["password"].kind == "secret"
    imp = {f.dest: f for f in command_specs()["import"].fields}
    assert imp["input"].required is True
    assert imp["output"].default == "adreach-data.json"

    order = __import__("adreach.tui", fromlist=["_ORDER"])._ORDER
    assert list(order) == list(command_specs()) or set(order) == set(command_specs())


def test_specs_preserve_field_kinds():
    by_name = {f.dest: f for f in command_specs()["paths"].fields}
    assert by_name["format"].kind == "choice"
    assert by_name["format"].choices == ("human", "json", "markdown")
    assert by_name["max_depth"].kind == "int"
    assert by_name["max_depth"].required is False
    assert by_name["input"].required is True

    coerce_fields = {f.dest: f for f in command_specs()["coerce"].fields}
    assert coerce_fields["scope_host"].kind == "list"
    assert coerce_fields["method"].kind == "choice"
    assert coerce_fields["run"].kind == "bool"

    collect_fields = {f.dest: f for f in command_specs()["collect"].fields}
    assert collect_fields["password"].kind == "secret"


def test_namespace_from_values_coerces_types_and_validates():
    spec = command_specs()["paths"]
    ns = namespace_from_values(spec, {
        "input": "graph.json",
        "source": "alice",
        "target": "",
        "max_depth": "4",
        "format": "json",
        "output": "",
    })
    assert ns.input == "graph.json"
    assert ns.source == "alice"
    assert ns.target is None
    assert ns.max_depth == 4
    assert ns.format == "json"
    assert ns.output is None

    with pytest.raises(ValueError, match="Champ requis"):
        namespace_from_values(spec, {"input": "", "source": "alice"})
    with pytest.raises(ValueError, match="doit être un entier"):
        namespace_from_values(spec, {"input": "g.json", "source": "alice", "max_depth": "x"})


def test_coerce_list_and_bool_and_secret():
    coerce_fields = {f.dest: f for f in command_specs()["coerce"].fields}
    assert coerce_value(coerce_fields["scope_host"], "dc01, dc02  srv") == ["dc01", "dc02", "srv"]
    assert coerce_value(coerce_fields["run"], True) is True
    collect_fields = {f.dest: f for f in command_specs()["collect"].fields}
    assert coerce_value(collect_fields["password"], "  ") is None
    assert coerce_value(collect_fields["password"], "pw") == "pw"


def test_splash_screen_renders_braille_cube_smaller():
    frame = splash.render_frame(80, 24, 0.5, truecolor=True)
    assert any(0x2800 <= ord(ch) <= 0x28FF for ch in frame)
    state = splash._frame_state(80, 24, 0.5)
    # full phase capped at 13% of the short axis (subpixels), plus 2% breathing
    assert state["scale"] <= min(80 * 2, 24 * 4) * 0.13 * 1.02 + 1e-6


def test_tui_headless_select_and_run_paths():
    async def scenario():
        app = AdReachApp(animate=False)
        async with app.run_test(size=(100, 32)) as pilot:
            await pilot.pause(0.2)
            screen = app.screen
            assert isinstance(screen, TuiScreen)
            assert screen.current is None
            await screen._select_command("paths")
            await pilot.pause(0.1)
            assert screen.current == "paths"
            screen.query_one("#f-input", Input).value = SAMPLE
            screen.query_one("#f-source", Input).value = "alice"
            screen.run_selected()
            for _ in range(100):
                await pilot.pause(0.05)
                if screen.last_run is not None:
                    break
            assert screen.last_run is not None
            name, status, text = screen.last_run
            assert name == "paths"
            assert status == "OK"
            assert "alice" in text and "backup-admin" in text
            assert screen.running is False
            log = screen.query_one("#output", RichLog)
            assert len(log.lines) > 0
            await pilot.press("ctrl+l")
            await pilot.pause(0.1)
            assert len(log.lines) == 0
        return True

    assert asyncio.run(scenario())


def test_tui_form_rejects_missing_required_field():
    async def scenario():
        app = AdReachApp(animate=False)
        async with app.run_test(size=(100, 32)) as pilot:
            await pilot.pause(0.2)
            screen = app.screen
            await screen._select_command("collect")
            await pilot.pause(0.1)
            screen.run_selected()
            await pilot.pause(0.1)
            assert screen.last_run is None
            assert screen.running is False

    asyncio.run(scenario())


def test_tui_splash_plays_then_reveals_main_screen():
    async def scenario():
        app = AdReachApp(animate=True, duration=0.2)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause(0.05)
            assert isinstance(app.screen, SplashScreen)
            await pilot.pause(1.3)
            assert isinstance(app.screen, TuiScreen)
            await pilot.press("f2")
            await pilot.pause(0.1)
            assert isinstance(app.screen, SplashScreen)
            await pilot.pause(2.2)
            assert isinstance(app.screen, TuiScreen)

    asyncio.run(scenario())


def test_tui_tools_command_runs_in_console():
    async def scenario():
        app = AdReachApp(animate=False)
        async with app.run_test(size=(100, 32)) as pilot:
            await pilot.pause(0.2)
            screen = app.screen
            await screen._select_command("tools")
            await pilot.pause(0.1)
            assert screen.current == "tools"
            assert isinstance(screen.query_one("#f-format"), Select)
            screen.run_selected()
            for _ in range(100):
                await pilot.pause(0.05)
                if screen.last_run is not None:
                    break
            assert screen.last_run is not None
            assert screen.last_run[0] == "tools"
            assert screen.last_run[1] == "OK"
            assert "ADReach toolkit" in screen.last_run[2]

    asyncio.run(scenario())


def test_tui_widget_kinds_reflect_spec():
    async def scenario():
        app = AdReachApp(animate=False)
        async with app.run_test(size=(100, 40)) as pilot:
            await pilot.pause(0.2)
            screen = app.screen
            await screen._select_command("paths")
            await pilot.pause(0.1)
            assert isinstance(screen.query_one("#f-format"), Select)
            assert isinstance(screen.query_one("#f-max_depth"), Input)
            await screen._select_command("coerce")
            await pilot.pause(0.1)
            assert isinstance(screen.query_one("#f-run"), Switch)
            assert screen.query_one("#f-method", Select).value == "all"

    asyncio.run(scenario())
