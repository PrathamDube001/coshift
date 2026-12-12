"""Readable unified-diff formatting for the CoShift UI."""

from __future__ import annotations

from coshift.ui.theme import Theme


def render_diff(diff_text: str, *, theme: Theme) -> str:
    """Colorize a unified diff while preserving its exact text.

    Added lines are green, removed lines are red, hunk headers are purple, and
    file headers are muted.  When color is disabled the diff is returned
    unchanged.
    """
    if not theme.enabled or not diff_text:
        return diff_text

    rendered: list[str] = []
    for line in diff_text.splitlines():
        if line.startswith(("+++", "---")):
            rendered.append(theme.muted(line))
        elif line.startswith("+"):
            rendered.append(theme.ok(line))
        elif line.startswith("-"):
            rendered.append(theme.error(line))
        elif line.startswith("@@"):
            rendered.append(theme.accent(line))
        else:
            rendered.append(line)

    result = "\n".join(rendered)
    if diff_text.endswith("\n"):
        result += "\n"
    return result
