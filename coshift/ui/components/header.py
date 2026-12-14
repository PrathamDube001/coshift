"""Compact CoShift branding header."""

from __future__ import annotations

from coshift.ui.theme import Theme


def render_header(
    *,
    version: str,
    platform_name: str,
    stable_count: int,
    quarantined_count: int,
    theme: Theme,
) -> str:
    """Render the compact product header with real registry counts."""
    tagline = "Deterministic Code Optimization. Zero Regressions."
    environment = f"Version {version} | {platform_name} | Static Verification"
    rules = f"{stable_count} Stable Rules | {quarantined_count} Quarantined"
    lines = [
        f"  {theme.accent('COSHIFT', bold=True)}",
        f"  {theme.muted(tagline)}",
        "",
        f"  {theme.style(environment, 'text', dim=True)}",
        f"  {theme.style(rules, 'text', dim=True)}",
    ]
    return "\n".join(lines)
