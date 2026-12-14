"""Hierarchical project tree rendering for the discovery screen.

The tree is built from an existing :class:`coshift.listing.ProjectListing`; it
never walks the filesystem and never changes discovery or selection behavior.
"""

from __future__ import annotations

from dataclasses import dataclass

from coshift.listing import DirectoryListing, ListedFile, ProjectListing
from coshift.ui.theme import Theme

DEFAULT_MAX_FILES = 200


@dataclass(frozen=True)
class ProjectTree:
    """Rendered tree lines plus how many files were shown or hidden."""

    lines: tuple[str, ...]
    shown_files: int
    hidden_files: int


@dataclass
class _Budget:
    """Remaining file-line budget while walking the listing."""

    remaining: int
    hidden: int = 0


def _marker(selected: bool, theme: Theme) -> str:
    """Return a checkbox marker that reads correctly without color."""
    if selected:
        return theme.ok("[x]", bold=True)
    return theme.muted("[ ]")


def _fit(text: str, limit: int) -> str:
    """Shorten plain text to ``limit`` characters with an ASCII ellipsis."""
    if limit <= 3 or len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _file_line(
    listed_file: ListedFile,
    *,
    depth: int,
    selected: bool,
    theme: Theme,
    show_selection: bool,
    show_identifiers: bool,
) -> str:
    """Render one file row, optionally with its checkbox and identifier.

    The interactive discovery screen keeps both decorations.  The standalone
    ``coshift tree`` command disables them so its output is a plain structure
    view rather than a selection surface.
    """
    indent = "  " * (depth + 1)
    marker = f"{_marker(selected, theme)} " if show_selection else ""
    suffix = ""
    if show_identifiers:
        suffix = f"  {theme.muted(f'#{listed_file.identifier}')}"
    reserved = len(marker) + (8 if show_identifiers else 0)
    available = theme.width - len(indent) - reserved
    name = _fit(listed_file.name, max(8, available))
    return f"{indent}{marker}{name}{suffix}"


def _render_directory(
    node: DirectoryListing,
    *,
    depth: int,
    selected_ids: frozenset[int],
    theme: Theme,
    budget: _Budget,
    lines: list[str],
    show_selection: bool,
    show_identifiers: bool,
) -> None:
    """Append one directory subtree, stopping once the budget is exhausted."""
    if node.relative_path != ".":
        indent = "  " * (depth + 1)
        lines.append(
            f"{indent}{theme.accent(_fit(node.name + '/', theme.width - len(indent)))}"
        )
        depth += 1

    for listed_file in node.direct_files:
        if budget.remaining <= 0:
            budget.hidden += 1
            continue
        budget.remaining -= 1
        lines.append(
            _file_line(
                listed_file,
                depth=depth,
                selected=listed_file.identifier in selected_ids,
                theme=theme,
                show_selection=show_selection,
                show_identifiers=show_identifiers,
            )
        )

    for child in node.children:
        if budget.remaining <= 0:
            budget.hidden += len(child.all_files)
            continue
        _render_directory(
            child,
            depth=depth,
            selected_ids=selected_ids,
            theme=theme,
            budget=budget,
            lines=lines,
            show_selection=show_selection,
            show_identifiers=show_identifiers,
        )


def render_project_tree(
    listing: ProjectListing,
    *,
    selected_ids: frozenset[int] = frozenset(),
    theme: Theme,
    max_files: int = DEFAULT_MAX_FILES,
    show_selection: bool = True,
    show_identifiers: bool = True,
) -> ProjectTree:
    """Render the listing as an indented tree of files and directories.

    At most ``max_files`` file rows are shown.  Remaining files are counted in
    ``hidden_files`` so the caller can print a bounded summary instead of
    flooding the terminal.  Identifiers remain stable, so hidden files can
    still be selected by identifier or path.

    ``show_selection`` and ``show_identifiers`` default to the interactive
    discovery presentation.  The ``coshift tree`` command disables both.
    """
    budget = _Budget(remaining=max(0, max_files))
    lines: list[str] = []
    _render_directory(
        listing.root_directory,
        depth=0,
        selected_ids=selected_ids,
        theme=theme,
        budget=budget,
        lines=lines,
        show_selection=show_selection,
        show_identifiers=show_identifiers,
    )
    shown = max(0, max_files) - max(0, budget.remaining)
    return ProjectTree(
        lines=tuple(lines),
        shown_files=shown,
        hidden_files=budget.hidden,
    )
