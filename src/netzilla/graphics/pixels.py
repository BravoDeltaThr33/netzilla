"""Which image protocol pixel graphs use in this run.

Everything that draws a picture asks this module, never kitty.py or sixel.py
directly, so a graph, the DASH banner and its breath work the same through
any of them: an image is uploaded (show / Canvas.upload) and the text where
it belongs is built from cells (placeholder_text / _rows / _span) — kitty's
Unicode placeholders, or the marker cells the overlay draws over (Sixel,
iTerm2 inline images, kitty-protocol direct placements: graphics/sixel.py).
"""

from __future__ import annotations

from . import kitty, sixel

KITTY = "kitty"
ITERM2 = "iterm2"
KITTY_DIRECT = "kitty-direct"
SIXEL = "sixel"
PROTOCOLS = (KITTY, ITERM2, KITTY_DIRECT, SIXEL)
_protocol = KITTY


def use(protocol: str, layered: bool = False, registers: int = 0) -> None:
    """Draw with `protocol` from now on; anything unknown means kitty. For
    the overlay's protocols, `layered` when the terminal draws images beneath
    the cells' backgrounds, `registers` its Sixel colour registers."""
    global _protocol
    _protocol = protocol if protocol in PROTOCOLS else KITTY
    if _protocol != KITTY:
        sixel.set_mode(_protocol, layered=layered, registers=registers)
    elif sixel.mode() != sixel.SIXEL_MODE or sixel.layered():
        sixel.set_mode(sixel.SIXEL_MODE)


def protocol() -> str:
    return _protocol


def overlaid() -> bool:
    """True when pictures are drawn by the overlay after each frame."""
    return _protocol != KITTY


def module():
    return kitty if _protocol == KITTY else sixel


def set_writer(writer, tmux: bool = False) -> None:
    """Point the protocol in use at the terminal; the other one is switched
    off, so nothing is ever drawn twice."""
    if _protocol != KITTY:
        sixel.set_writer(writer)
        if writer is not None:
            kitty.set_writer(None)
    else:
        kitty.set_writer(writer, tmux=tmux)
        if writer is not None:
            sixel.set_writer(None)


def active() -> bool:
    return module().active()


def Canvas():
    return module().Canvas()


def show(png, cols: int, rows: int) -> int:
    return module().show(png, cols, rows)


def delete(image_id: int) -> None:
    module().delete(image_id)


def delete_all() -> None:
    kitty.delete_all()
    sixel.delete_all()


def placeholder_text(image_id: int, cols: int, rows: int):
    return module().placeholder_text(image_id, cols, rows)


def placeholder_rows(image_id: int, cols: int, rows: int):
    return module().placeholder_rows(image_id, cols, rows)


def placeholder_span(image_id: int, row: int, first: int, last: int):
    return module().placeholder_span(image_id, row, first, last)


__all__ = ["KITTY", "ITERM2", "KITTY_DIRECT", "SIXEL", "PROTOCOLS", "use", "protocol",
           "overlaid", "module", "set_writer", "active", "Canvas", "show", "delete",
           "delete_all", "placeholder_text", "placeholder_rows", "placeholder_span"]
