"""Interactive terminal UI (TUI) for ADReach.

The TUI keeps the same commands and handlers as the CLI.  Each subcommand
gets a form generated from its argparse definition, and the result is shown
in a neon console below.  The braille splash animation plays on entry and
can be replayed from the sidebar or with F2.
"""
from __future__ import annotations

import argparse
import io
import re
import sys
import time
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
from typing import Any

from rich.markup import escape as markup_escape
from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.widgets import Button, Input, RichLog, Select, Static, Switch

from . import __version__, splash
from . import cli as cli_module

_ORDER = (
    "collect", "paths", "import", "export", "exploit", "roast", "rbcd", "adcs",
    "coerce", "dcsync", "ctf", "tools",
)

_META = {
    "collect": ("Collecter", "◈", "Collecte LDAP de l'annuaire vers un graphe JSON."),
    "paths": ("Chemins", "↗", "Chemins d'escalade accessibles depuis un compte."),
    "import": ("Import BH", "▤", "Importer un export BloodHound (ZIP / dossier / JSON) dans ADReach."),
    "export": ("Export", "⇩", "Export du graphe au format BloodHound."),
    "exploit": ("Exploit", "⚡", "Plan et exécution encadrée d'un chemin (dry-run par défaut)."),
    "roast": ("Roast", "✦", "Kerberoast, AS-REP roast et kerberoast ciblé."),
    "rbcd": ("RBCD", "⇄", "Écriture / restauration de la délégation RBCD."),
    "adcs": ("ADCS", "▣", "Énumération des CA/templates et audit ESC1–ESC8."),
    "coerce": ("Coerce", "◎", "Coercition d'un hôte (MS-RPRN / EFSRPC / DFSNM)."),
    "dcsync": ("DCSync", "❖", "Audit des droits DCSync et plan secretsdump."),
    "ctf": ("Plan CTF", "⌖", "Plan de commandes CTF : BloodHound, Impacket, Responder, Certipy, Hashcat…"),
    "tools": ("Outils", "⚙", "Détection de la boîte à outils AD/CTF installée sur la machine."),
}


# ---------------------------------------------------------------------------
# Command metadata extracted from argparse
# ---------------------------------------------------------------------------

@dataclass
class FieldSpec:
    dest: str
    flag: str
    kind: str
    required: bool
    default: Any
    choices: tuple[str, ...]
    help: str


@dataclass
class CommandSpec:
    name: str
    title: str
    glyph: str
    summary: str
    handler: Any
    fields: list[FieldSpec]


def command_specs() -> dict[str, CommandSpec]:
    """Build form metadata from the real CLI parser (single source of truth)."""
    parser = cli_module.build_parser()
    specs: dict[str, CommandSpec] = {}
    for action in parser._actions:
        if not isinstance(action, argparse._SubParsersAction):
            continue
        for name, sub in action.choices.items():
            if name in ("splash", "tui"):
                continue
            fields: list[FieldSpec] = []
            for act in sub._actions:
                if act.dest == "help" or not act.option_strings:
                    continue
                if isinstance(act, argparse._StoreTrueAction):
                    kind = "bool"
                elif isinstance(act, argparse._AppendAction):
                    kind = "list"
                elif act.choices:
                    kind = "choice"
                elif act.dest == "password":
                    kind = "secret"
                elif act.type is int:
                    kind = "int"
                elif act.type is float:
                    kind = "float"
                else:
                    kind = "text"
                flag = max(act.option_strings, key=len).lstrip("-")
                fields.append(FieldSpec(
                    dest=act.dest,
                    flag=flag,
                    kind=kind,
                    required=bool(act.required),
                    default=act.default,
                    choices=tuple(str(c) for c in (act.choices or ())),
                    help=str(act.help or ""),
                ))
            title, glyph, summary = _META.get(name, (name.title(), "◆", ""))
            specs[name] = CommandSpec(
                name=name,
                title=title,
                glyph=glyph,
                summary=summary,
                handler=getattr(cli_module, f"_{name}"),
                fields=fields,
            )
    return specs


def coerce_value(field: FieldSpec, raw: Any) -> Any:
    """Convert a form value to the type the handler expects."""
    if field.kind == "bool":
        return bool(raw)
    if field.kind == "choice":
        return raw if raw not in (None, "") else field.default
    if field.kind == "list":
        if isinstance(raw, (list, tuple)):
            return list(raw)
        return [token for token in re.split(r"[,\s]+", str(raw or "")) if token]
    text = "" if raw is None else str(raw).strip()
    if field.kind == "secret":
        return text or None
    if field.kind in ("int", "float"):
        if text == "":
            if field.required:
                raise ValueError(f"Champ requis : --{field.flag}")
            return field.default
        try:
            return int(text) if field.kind == "int" else float(text)
        except ValueError:
            label = "un entier" if field.kind == "int" else "un nombre"
            raise ValueError(f"--{field.flag} doit être {label}") from None
    if text == "":
        if field.required:
            raise ValueError(f"Champ requis : --{field.flag}")
        return field.default
    return text


def namespace_from_values(spec: CommandSpec, values: dict[str, Any]) -> argparse.Namespace:
    """Turn raw form values into the argparse Namespace used by CLI handlers."""
    ns = argparse.Namespace()
    for field in spec.fields:
        setattr(ns, field.dest, coerce_value(field, values.get(field.dest, field.default)))
    return ns


# ---------------------------------------------------------------------------
# Widgets
# ---------------------------------------------------------------------------

def _make_input(field: FieldSpec):
    if field.kind == "bool":
        return Switch(value=bool(field.default), id=f"f-{field.dest}")
    if field.kind == "choice":
        options = [(choice, choice) for choice in field.choices]
        value = field.default if field.default in field.choices else field.choices[0]
        return Select(options, value=value, allow_blank=False, id=f"f-{field.dest}")
    default = field.default
    text = ""
    if default not in (None, ""):
        text = str(default)
    if field.kind == "list":
        text = ""
    if field.kind == "secret":
        return Input(value="", password=True, placeholder="valeur ou ADREACH_PASSWORD",
                     id=f"f-{field.dest}")
    placeholder = field.help
    if field.kind == "int" or field.kind == "float":
        placeholder = placeholder or ("entier" if field.kind == "int" else "nombre")
    if field.kind == "list":
        placeholder = "séparés par des virgules"
    return Input(value=text, placeholder=placeholder, id=f"f-{field.dest}")


class SplashScreen(Screen):
    """Plays the braille splash animation over the TUI."""

    DEFAULT_CSS = """
    SplashScreen {
        background: #04070d;
        align: center middle;
    }
    #splash-canvas {
        width: 100%;
        height: 100%;
        padding: 0;
        margin: 0;
        background: #04070d;
    }
    """

    def __init__(self, duration: float = 2.1, hold: float = 0.35, fps: int = 30) -> None:
        super().__init__()
        self.duration = max(0.1, duration)
        self.hold = max(0.0, hold)
        self.fps = max(1, fps)
        self._start = 0.0
        self._timer = None
        self._cols = 80
        self._rows = 24
        self._progress = 0.0

    def compose(self) -> ComposeResult:
        yield Static("", id="splash-canvas")

    def on_mount(self) -> None:
        self._sync_size()
        self._start = time.monotonic()
        self._draw(0.0)
        self._timer = self.set_interval(1.0 / self.fps, self._advance)

    def _sync_size(self) -> None:
        size = self.app.size
        self._cols = max(20, size.width)
        self._rows = max(10, size.height)

    def on_resize(self) -> None:
        self._sync_size()
        self._draw(self._progress)

    def _draw(self, progress: float) -> None:
        self._progress = progress
        frame = splash.render_frame(self._cols, self._rows, progress, truecolor=True)
        canvas = self.query_one("#splash-canvas", Static)
        canvas.update(Text.from_ansi(frame.replace("\r\n", "\n")))

    def _advance(self) -> None:
        elapsed = time.monotonic() - self._start
        progress = min(1.0, elapsed / self.duration)
        self._draw(progress)
        if progress >= 1.0:
            if self._timer is not None:
                self._timer.stop()
                self._timer = None
            self.set_timer(self.hold, self._close)

    def _close(self) -> None:
        self.dismiss()


class TuiScreen(Screen):
    """Main ADReach TUI: tool sidebar, generated form, neon console."""

    BINDINGS = [
        Binding("f1", "home", "Accueil", show=False),
        Binding("f2", "replay_splash", "Animation", show=False),
        Binding("ctrl+r", "run_tool", "Exécuter", show=False),
        Binding("ctrl+l", "clear_output", "Effacer", show=False),
        Binding("ctrl+q", "quit_app", "Quitter", show=False),
    ]

    DEFAULT_CSS = """
    TuiScreen {
        background: #050912;
        color: #cfe9f2;
    }
    #topbar {
        height: 3;
        background: #07111e;
        border-bottom: solid #1de0c8;
        padding: 0 1;
        align: left middle;
    }
    #brand {
        width: auto;
        color: #2ef2d0;
        text-style: bold;
        padding: 0 2 0 0;
    }
    #brand-sub {
        width: 1fr;
        color: #5e8aa0;
    }
    #brand-tag {
        width: auto;
        color: #ff4fd8;
        text-style: bold;
        border: round #ff4fd8;
        padding: 0 1;
    }
    #body {
        height: 1fr;
    }
    #sidebar {
        width: 30;
        height: 1fr;
        background: #060d18;
        border-right: solid #143949;
        padding: 1 1;
    }
    .section-title {
        color: #ff4fd8;
        text-style: bold;
        padding: 0 1;
        margin-bottom: 1;
    }
    #sidebar Button.nav {
        width: 100%;
        height: 1;
        min-height: 1;
        margin: 0;
        padding: 0 1;
        background: #081422;
        color: #9fd6e8;
        border: none;
        text-align: left;
    }
    #sidebar Button.nav:hover {
        background: #0c1d31;
        color: #ffffff;
    }
    #sidebar Button.nav.-active,
    #sidebar Button.nav.active {
        background: #0b2a33;
        color: #2ef2d0;
        text-style: bold;
    }
    #sidebar Button.alt {
        color: #9b8cff;
        background: #060d18;
    }
    #sidebar Button.alt:hover {
        color: #ff4fd8;
        background: #120d1f;
    }
    #workspace {
        height: 1fr;
        width: 1fr;
        padding: 0 1;
    }
    #form-panel {
        height: 56%;
        border: round #143949;
        background: #060e19;
        padding: 0 1;
    }
    #form-panel:focus-within {
        border: round #2ef2d0;
    }
    #form-scroll {
        height: 1fr;
        padding: 0;
        scrollbar-size-vertical: 1;
    }
    #form-fields {
        height: auto;
    }
    #cmd-title {
        color: #2ef2d0;
        text-style: bold;
        padding: 0;
    }
    #cmd-desc {
        color: #6f96a8;
        margin-bottom: 1;
    }
    .field {
        height: auto;
        margin-bottom: 0;
    }
    .field-label {
        color: #7fd8e8;
        padding: 0;
    }
    Input {
        height: 1;
        min-height: 1;
        background: #0a1a2b;
        border: none;
        padding: 0 1;
        color: #e6f7ff;
    }
    Input:focus {
        background: #103447;
        color: #ffffff;
    }
    Select {
        width: 100%;
        background: #08131f;
    }
    Switch {
        width: auto;
    }
    #actions {
        height: auto;
        margin-top: 0;
        padding: 0;
        border-top: solid #143949;
    }
    #actions Button {
        height: 1;
        min-height: 1;
        margin: 0 1 0 0;
        padding: 0 1;
        border: none;
        text-style: bold;
    }
    #btn-run {
        background: #0c3a36;
        color: #2ef2d0;
    }
    #btn-run:hover {
        background: #2ef2d0;
        color: #041014;
    }
    #btn-run:disabled {
        opacity: 0.5;
    }
    #btn-clear {
        background: #161b2e;
        color: #9b8cff;
    }
    #btn-clear:hover {
        background: #2a2450;
        color: #ffffff;
    }
    #output-panel {
        height: 1fr;
        border: round #143949;
        background: #040810;
        margin-top: 1;
        padding: 0 1;
    }
    #output {
        height: 1fr;
        background: #040810;
        color: #bfe9f5;
        scrollbar-size-vertical: 1;
    }
    #statusline {
        height: 1;
        background: #07111e;
        color: #5e8aa0;
        padding: 0 1;
    }
    .home-text {
        color: #cfe9f2;
        padding: 0 1;
    }
    """

    def __init__(self) -> None:
        super().__init__()
        self.specs = command_specs()
        self.current: str | None = None
        self.running = False
        self.last_run: tuple[str, str, str] | None = None

    # -- layout ------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Horizontal(id="topbar"):
            yield Static("◆ ADReach", id="brand")
            yield Static("ACTIVE DIRECTORY · PATH-OF-LEAST-PRIVILEGE AUDITOR", id="brand-sub")
            yield Static(f"v{__version__}", id="brand-tag")
        with Horizontal(id="body"):
            with Vertical(id="sidebar"):
                yield Static("OUTILS", classes="section-title")
                yield Button("◇  Accueil", id="nav-home", classes="nav")
                for name in _ORDER:
                    spec = self.specs[name]
                    yield Button(f"{spec.glyph}  {spec.title}", id=f"nav-{name}", classes="nav")
                yield Static("", classes="spacer")
                yield Button("↻  Rejouer l'animation", id="btn-replay", classes="nav alt")
                yield Button("✕  Quitter", id="btn-quit", classes="nav alt")
            with Vertical(id="workspace"):
                with Vertical(id="form-panel"):
                    yield Static("Console de commandement", id="cmd-title")
                    yield Static("", id="cmd-desc")
                    with VerticalScroll(id="form-scroll"):
                        yield Vertical(id="form-fields")
                    with Horizontal(id="actions"):
                        yield Button("▶  Exécuter", id="btn-run", classes="run")
                        yield Button("⌫  Effacer", id="btn-clear", classes="clear")
                with Vertical(id="output-panel"):
                    yield Static("SORTIE", classes="section-title")
                    yield RichLog(id="output", markup=True, wrap=True, highlight=False,
                                  min_width=0, max_lines=2000)
        yield Static(
            " F1 Accueil · Ctrl+R Exécuter · Ctrl+L Effacer · F2 Animation · Ctrl+Q Quitter",
            id="statusline",
        )

    def on_mount(self) -> None:
        self.run_worker(self._select_command(None))

    # -- navigation --------------------------------------------------------

    @on(Button.Pressed)
    async def _on_button(self, event: Button.Pressed) -> None:
        event.stop()
        bid = event.button.id or ""
        if bid.startswith("nav-"):
            name = bid[4:]
            await self._select_command(None if name == "home" else name)
        elif bid == "btn-run":
            self.action_run_tool()
        elif bid == "btn-clear":
            self.action_clear_output()
        elif bid == "btn-replay":
            self.action_replay_splash()
        elif bid == "btn-quit":
            self.action_quit_app()

    async def _select_command(self, name: str | None) -> None:
        if name is not None and name not in self.specs:
            return
        self.current = name
        active_id = f"nav-{name if name else 'home'}"
        for button in self.query("#sidebar Button.nav"):
            button.remove_class("active")
        try:
            self.query_one(f"#{active_id}", Button).add_class("active")
        except Exception:
            pass
        container = self.query_one("#form-fields", Vertical)
        title = self.query_one("#cmd-title", Static)
        desc = self.query_one("#cmd-desc", Static)
        run_button = self.query_one("#btn-run", Button)
        await container.remove_children()

        if name is None:
            title.update("[b]Console de commandement[/b]")
            desc.update("Sélectionnez un outil à gauche, remplissez le formulaire, puis exécutez.")
            run_button.display = False
            welcome = (
                "[bold #2ef2d0]Bienvenue dans ADReach TUI[/]\n\n"
                "Audit Active Directory en lecture seule : collecte LDAP, chemins "
                "d'escalade, plan encadré et chaîne d'attaque offensive.\n\n"
                "[bold #ffd166]Démarrage rapide[/]\n"
                "  [#3aa8ff]1.[/] [b]Collecter[/] — LDAP → graphe JSON\n"
                "  [#3aa8ff]2.[/] [b]Chemins[/] — depuis un compte vers les cibles à forte valeur\n"
                "  [#3aa8ff]3.[/] [b]Exploit[/] — plan dry-run, puis confirmation explicite\n\n"
                "[bold #ffd166]Exemple hors ligne[/]\n"
                "  Chemins · --input examples/sample-domain.json · --from alice\n\n"
                "[#6f96a8]F2 rejoue l'animation braille · Ctrl+L efface la console · "
                "Ctrl+Q quitte.[/]"
            )
            await container.mount(Static(welcome, classes="home-text", markup=True))
            self.query_one("#form-scroll", VerticalScroll).scroll_home(animate=False)
            return

        spec = self.specs[name]
        title.update(f"[b]{spec.glyph}  {spec.title}[/b]  [#5e8aa0]adreach {name}[/]")
        desc.update(f"[#6f96a8]{markup_escape(spec.summary)}[/]")
        run_button.display = True
        widgets = []
        first_input = None
        for field in spec.fields:
            widget = _make_input(field)
            star = " [#ffd166]*[/]" if field.required else ""
            note = f"  [#5e8aa0]{markup_escape(field.help)}[/]" if field.help else ""
            label = f"[#7fd8e8]--{field.flag}[/]{star}{note}"
            if field.kind == "bool":
                label = f"[#ff8f6b]--{field.flag}[/]{note}"
            widgets.append(Vertical(
                Static(label, classes="field-label", markup=True),
                widget,
                classes="field",
            ))
            if first_input is None and not isinstance(widget, Switch):
                first_input = widget
        await container.mount_all(widgets)
        self.query_one("#form-scroll", VerticalScroll).scroll_home(animate=False)
        if first_input is not None:
            first_input.focus()

    # -- form reading ------------------------------------------------------

    def _read_values(self) -> dict[str, Any]:
        if self.current is None:
            return {}
        spec = self.specs[self.current]
        values: dict[str, Any] = {}
        for field in spec.fields:
            widget = self.query_one(f"#f-{field.dest}")
            if isinstance(widget, (Switch, Select)):
                values[field.dest] = widget.value
            elif isinstance(widget, Input):
                values[field.dest] = widget.value
        return values

    def action_run_tool(self) -> None:
        if self.current is None or self.running:
            return
        self.run_selected()

    def run_selected(self) -> None:
        """Validate the form and launch the selected command in a worker thread."""
        if self.current is None or self.running:
            return
        spec = self.specs[self.current]
        log = self.query_one("#output", RichLog)
        try:
            ns = namespace_from_values(spec, self._read_values())
        except ValueError as exc:
            log.write(f"[#ff4fd8]! {markup_escape(str(exc))}[/]")
            return
        self.running = True
        run_button = self.query_one("#btn-run", Button)
        run_button.disabled = True
        run_button.label = "… Exécution"
        log.write(f"[#3aa8ff]▸ adreach {spec.name} …[/]")
        self._run_tool(spec.name, ns)

    @work(thread=True, exclusive=True, group="tool")
    def _run_tool(self, name: str, ns: argparse.Namespace) -> None:
        buf = io.StringIO()
        status = "OK"
        try:
            with redirect_stdout(buf), redirect_stderr(buf):
                rc = self.specs[name].handler(ns)
            if isinstance(rc, int) and rc != 0:
                status = f"EXIT {rc}"
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
            status = "OK" if code == 0 else f"EXIT {code}"
        except Exception as exc:  # surfaced in the console, never crashes the TUI
            status = "ERREUR"
            buf.write(f"{type(exc).__name__}: {exc}")
        text = buf.getvalue()
        self.app.call_from_thread(self._finish_run, name, status, text)

    def _finish_run(self, name: str, status: str, text: str) -> None:
        self.running = False
        self.last_run = (name, status, text)
        try:
            run_button = self.query_one("#btn-run", Button)
            run_button.disabled = False
            run_button.label = "▶  Exécuter"
        except Exception:
            return
        log = self.query_one("#output", RichLog)
        accent = "#2ef2d0" if status == "OK" else "#ff4fd8"
        log.write(f"[{accent}]━━ {name} · {status} ━━[/]")
        lines = text.rstrip("\n").splitlines() or ["(aucune sortie)"]
        for line in lines:
            log.write(f"[#bfe9f5]{markup_escape(line)}[/]")

    # -- actions -----------------------------------------------------------

    def action_home(self) -> None:
        self.run_worker(self._select_command(None))

    def action_clear_output(self) -> None:
        self.query_one("#output", RichLog).clear()

    def action_replay_splash(self) -> None:
        if isinstance(self.app, AdReachApp):
            self.app.play_splash(duration=1.6)

    def action_quit_app(self) -> None:
        self.app.exit()


class AdReachApp(App[None]):
    """ADReach Textual application."""

    def __init__(self, *, animate: bool = True, duration: float = 2.1) -> None:
        super().__init__()
        self.animate = animate
        self.duration = duration

    async def on_mount(self) -> None:
        await self.push_screen(TuiScreen())
        if self.animate:
            await self.push_screen(SplashScreen(duration=self.duration))

    def play_splash(self, duration: float = 1.6) -> None:
        self.push_screen(SplashScreen(duration=duration, hold=0.25))


def run_tui(*, animate: bool | None = None, duration: float = 2.1) -> int:
    """Launch the TUI.  Returns 2 when stdio is not an interactive terminal."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("error: the TUI requires an interactive terminal (TTY)", file=sys.stderr)
        return 2
    if animate is None:
        animate = splash.should_animate()
    app = AdReachApp(animate=animate, duration=duration)
    app.run()
    return 0
