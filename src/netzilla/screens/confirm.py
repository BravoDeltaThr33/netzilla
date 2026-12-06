"""A modal yes-or-no question, asked before netzilla does something that
can't be taken back (THREAT's SUBMIT URL TO VT).

CANCEL has the focus when it opens, and Esc cancels, so pressing Enter or
Esc out of habit sends nothing: only choosing the confirm button does.
"""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Static

from .base import ActionRow


class ConfirmPrompt(ModalScreen[bool]):
    """Returns True only when the confirm button is chosen."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(self, title: str, note: str, confirm: str = "CONFIRM") -> None:
        super().__init__()
        self.prompt_title = title
        self.note = note
        self.confirm = confirm

    def compose(self) -> ComposeResult:
        box = Vertical(classes="confirm-box")
        box.border_title = self.prompt_title
        with box:
            yield Static(self.note, classes="confirm-note", markup=False)
            # Two equal buttons spanning the box (the same grid as a tab's).
            row = ActionRow(classes="action-row confirm-actions")
            row.styles.grid_size_columns = 2
            with row:
                yield Button(self.confirm, id="confirm-ok", classes="action primary")
                yield Button("CANCEL", id="confirm-cancel", classes="action")

    def on_mount(self) -> None:
        self.query_one("#confirm-cancel", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        self.dismiss(event.button.id == "confirm-ok")

    def action_cancel(self) -> None:
        self.dismiss(False)
