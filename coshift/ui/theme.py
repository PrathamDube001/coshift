"""Terminal theme, color detection, and layout helpers for the CoShift UI.

The theme is deliberately small: a palette, a resolved color flag, and the
detected terminal width.  Rendering modules receive a :class:`Theme` so output
stays deterministic and testable without touching global terminal state.
"""

from __future__ import annotations

import os
import shutil
import sys
from dataclasses import dataclass
from typing import TextIO

RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"

_ROLE_CODES: dict[str, str] = {
    "purple": "\033[95m",
    "green": "\033[92m",
    "yellow": "\033[93m",
    "red": "\033[91m",
    "muted": "\033[90m",
    "text": "",
}

MIN_WIDTH = 40
DEFAULT_WIDTH = 80


@dataclass(frozen=True)
class Theme:
    """Resolved color and width settings for one terminal session."""

    enabled: bool = False
    width: int = DEFAULT_WIDTH

    def style(
        self,
        text: str,
        role: str = "text",
        *,
        bold: bool = False,
        dim: bool = False,
    ) -> str:
        """Apply one palette role to ``text`` when color is enabled."""
        if not self.enabled:
            return text
        codes = [_ROLE_CODES.get(role, "")]
        if bold:
            codes.append(_BOLD)
        if dim:
            codes.append(_DIM)
        prefix = "".join(code for code in codes if code)
        if not prefix:
            return text
        return f"{prefix}{text}{RESET}"

    def accent(self, text: str, *, bold: bool = False) -> str:
        """Style text with the primary CoShift purple accent."""
        return self.style(text, "purple", bold=bold)

    def ok(self, text: str, *, bold: bool = False) -> str:
        """Style text as a successful verification result."""
        return self.style(text, "green", bold=bold)

    def warn(self, text: str, *, bold: bool = False) -> str:
        """Style text as a warning or pending confirmation."""
        return self.style(text, "yellow", bold=bold)

    def error(self, text: str, *, bold: bool = False) -> str:
        """Style text as a rejection or failure."""
        return self.style(text, "red", bold=bold)

    def muted(self, text: str) -> str:
        """Style secondary information such as counts and hints."""
        return self.style(text, "muted")


def _windows_ansi_capable() -> bool:
    """Return whether the current Windows host is known to render ANSI codes."""
    return bool(
        os.environ.get("WT_SESSION")
        or os.environ.get("ANSICON")
        or os.environ.get("ConEmuANSI") == "ON"
        or os.environ.get("TERM_PROGRAM") == "vscode"
    )


def detect_color(*, force: bool = False, stream: TextIO | None = None) -> bool:
    """Decide whether ANSI color should be emitted for ``stream``.

    ``NO_COLOR`` always wins.  An explicit ``--color`` request forces color
    even when output is redirected, matching the existing CLI flag.  Otherwise
    color is enabled only for an interactive terminal that is known to support
    it; every other case falls back to plain text.
    """
    if os.environ.get("NO_COLOR"):
        return False
    if force:
        return True
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    target = stream if stream is not None else sys.stdout
    try:
        if not target.isatty():
            return False
    except (AttributeError, OSError, ValueError):
        return False
    if os.name == "nt":
        return _windows_ansi_capable()
    return True


def terminal_width() -> int:
    """Return a usable terminal width, clamped to a readable minimum."""
    try:
        columns = shutil.get_terminal_size(fallback=(DEFAULT_WIDTH, 24)).columns
    except OSError:
        return DEFAULT_WIDTH
    return max(MIN_WIDTH, columns)


def make_theme(*, force_color: bool = False) -> Theme:
    """Build the theme for the current process."""
    return Theme(enabled=detect_color(force=force_color), width=terminal_width())
