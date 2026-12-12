"""Small, reusable status indicators for CoShift screens."""

from __future__ import annotations

from coshift.ui.theme import Theme

_KIND_ROLES = {
    "ok": "green",
    "warn": "yellow",
    "error": "red",
    "muted": "muted",
}


def plural(count: int, singular: str, plural_form: str) -> str:
    """Return a simple singular or plural label."""
    return singular if count == 1 else plural_form


def render_badge(label: str, kind: str, theme: Theme) -> str:
    """Render a bracketed status badge such as ``[PASSED]``."""
    role = _KIND_ROLES.get(kind, "text")
    return theme.style(f"[{label}]", role, bold=True)


def render_pass_fail(label: str, passed: bool, theme: Theme) -> str:
    """Render ``label: [PASSED]`` or ``label: [FAILED]``."""
    kind = "ok" if passed else "error"
    badge = render_badge("PASSED" if passed else "FAILED", kind, theme)
    return f"{label}: {badge}"
