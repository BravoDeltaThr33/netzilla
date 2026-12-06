"""SETTINGS -> CREDITS: everything netzilla uses that other people made.

A screen over the tabs, opened by SETTINGS' CREDITS button or Ctrl+P
"Credits". It shows credits.SECTIONS as panels in the active theme, follows
a theme change while it is open, and closes with CLOSE or Escape. The same
list is `netzilla --credits` and the credits in both READMEs.
"""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Static

from .. import credits
from .base import ActionRow


class CreditsScreen(ModalScreen[None]):
    """The credits list, scrollable, over whatever tab was showing."""

    BINDINGS = [("escape", "close", "Close")]

    def compose(self) -> ComposeResult:
        box = Vertical(classes="credits-box", id="credits-box")
        box.border_title = "CREDITS"
        box.border_subtitle = "Esc closes · netzilla --credits prints this list"
        with box:
            with VerticalScroll(id="credits-scroll", classes="credits-scroll"):
                yield Static(credits.renderable(self.app.palette), id="credits-body")
            row = ActionRow(classes="action-row credits-actions")
            row.styles.grid_size_columns = 1
            with row:
                yield Button("CLOSE", id="credits-close", classes="action primary")

    def on_mount(self) -> None:
        # The list takes the keys first: arrows, Page Up/Down, Home/End.
        self.query_one("#credits-scroll", VerticalScroll).focus()

    def repaint(self) -> None:
        """Draw the list again in the active theme's colours."""
        try:
            self.query_one("#credits-body", Static).update(
                credits.renderable(self.app.palette))
        except Exception:
            pass

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "credits-close":
            self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)
