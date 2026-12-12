"""Deterministic, read-only listing of safely discovered Python files.

The listing layer consumes :class:`coshift.discovery.DiscoveryResult` and never
walks the filesystem itself.  It assigns stable display identifiers, groups
files by their relative directory structure, and renders display paths relative
to the discovery root.  Absolute paths are retained only for later programmatic
use by the caller.

A listing is a presentation and selection input, not authorization to read,
analyze, transform, or write a source file.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from coshift.discovery import DiscoveryIssue, DiscoveryIssueKind, DiscoveryResult


@dataclass(frozen=True)
class ListingIssue:
    """One discovery or listing problem shown with a relative display path."""

    relative_path: str
    kind: DiscoveryIssueKind
    reason: str


@dataclass(frozen=True)
class ListedFile:
    """One safely discovered file with a stable display identifier."""

    identifier: int
    relative_path: str
    path: Path

    @property
    def name(self) -> str:
        """Return the final component of the root-relative display path."""
        return PurePosixPath(self.relative_path).name


@dataclass(frozen=True)
class DirectoryListing:
    """A directory node containing direct files and nested child directories."""

    relative_path: str
    name: str
    direct_files: tuple[ListedFile, ...]
    children: tuple[DirectoryListing, ...]
    all_files: tuple[ListedFile, ...]

    @property
    def total_files(self) -> int:
        """Return the number of discovered files at or below this directory."""
        return len(self.all_files)

    def find_directory(self, relative_path: str) -> DirectoryListing | None:
        """Find a directory by its root-relative path without touching disk.

        Matching is component based and honors the host filesystem's
        case-sensitivity rules through ``os.path.normcase``.  A path such as
        ``src`` therefore never matches ``src_backup``.  Invalid, absolute, or
        escaping paths simply find no directory.
        """
        if relative_path in ("", "."):
            return self

        current = self
        for part in PurePosixPath(relative_path).parts:
            if part in ("", "."):
                continue
            if part == "..":
                return None
            normalized_part = os.path.normcase(part)
            child = next(
                (
                    candidate
                    for candidate in current.children
                    if os.path.normcase(candidate.name) == normalized_part
                ),
                None,
            )
            if child is None:
                return None
            current = child
        return current


@dataclass(frozen=True)
class ProjectListing:
    """An immutable listing of the files from one discovery result.

    ``files`` is ordered by display identifier.  ``complete`` is false when
    discovery reported filesystem errors or unsafe skipped paths, or when a
    supplied discovery file could not be represented safely inside the root.
    Intentionally excluded directories are recorded separately and never make
    the listing incomplete.

    Directory nodes are inferred only from discovered file paths.  A directory
    with no discovered Python file is not represented in the listing, so an
    empty directory cannot be selected as an empty folder without a second
    filesystem inspection.
    """

    root: Path
    project_name: str
    files: tuple[ListedFile, ...]
    root_directory: DirectoryListing
    complete: bool
    skipped: tuple[ListingIssue, ...] = ()
    errors: tuple[ListingIssue, ...] = ()
    excluded: tuple[ListingIssue, ...] = ()

    @property
    def total_files(self) -> int:
        """Return the total number of listed Python files."""
        return len(self.files)

    @property
    def relative_paths(self) -> tuple[str, ...]:
        """Return deterministic root-relative display paths."""
        return tuple(file.relative_path for file in self.files)

    def find_file(self, relative_path: str) -> ListedFile | None:
        """Find one listed file by exact root-relative path."""
        normalized_target = os.path.normcase(relative_path)
        return next(
            (
                file
                for file in self.files
                if os.path.normcase(file.relative_path) == normalized_target
            ),
            None,
        )

    def find_file_by_identifier(self, identifier: int) -> ListedFile | None:
        """Find one listed file by its positive display identifier."""
        return next(
            (file for file in self.files if file.identifier == identifier),
            None,
        )

    def find_directory(self, relative_path: str) -> DirectoryListing | None:
        """Find a directory by root-relative path without touching disk."""
        return self.root_directory.find_directory(relative_path)


@dataclass
class _PendingFile:
    """A discovered file waiting for its display identifier."""

    relative_path: str
    path: Path


@dataclass
class _MutableDirectory:
    """Build-time directory node used to construct immutable listings."""

    relative_path: str
    name: str
    files: list[_PendingFile] = field(default_factory=list)
    children: dict[str, _MutableDirectory] = field(default_factory=dict)


def _project_name(root: Path) -> str:
    """Return a display name for the project without requiring filesystem I/O."""
    name = root.name
    if name:
        return name
    return root.anchor or str(root)


def _relative_file_path(root: Path, file_path: Path) -> str | None:
    """Return a safe POSIX-style relative path, or None when it is outside root."""
    try:
        relative = file_path.relative_to(root)
    except ValueError:
        return None
    parts = relative.parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        return None
    return PurePosixPath(*parts).as_posix()


def _relative_issue_path(root: Path, issue_path: Path) -> str:
    """Return a display-safe relative path for a discovery issue."""
    try:
        relative = issue_path.relative_to(root)
    except ValueError:
        return issue_path.name or "."
    if not relative.parts:
        return "."
    return PurePosixPath(*relative.parts).as_posix()


def _listing_issue(root: Path, issue: DiscoveryIssue) -> ListingIssue:
    """Convert a discovery issue to a relative display issue."""
    return ListingIssue(
        relative_path=_relative_issue_path(root, issue.path),
        kind=issue.kind,
        reason=issue.reason,
    )


def _blocked_prefixes(
    discovery: DiscoveryResult,
) -> tuple[tuple[tuple[str, ...], DiscoveryIssue], ...]:
    """Return in-root skipped and excluded prefixes for defensive filtering."""
    blocked: list[tuple[tuple[str, ...], DiscoveryIssue]] = []
    for issue in [*discovery.skipped, *discovery.excluded]:
        relative_path = _relative_file_path(discovery.root, issue.path)
        if relative_path is None:
            continue
        parts = tuple(
            os.path.normcase(part)
            for part in PurePosixPath(relative_path).parts
        )
        if parts:
            blocked.append((parts, issue))
    return tuple(blocked)


def _blocked_by(
    relative_path: str,
    blocked: tuple[tuple[tuple[str, ...], DiscoveryIssue], ...],
) -> DiscoveryIssue | None:
    """Return the skipped or excluded issue containing a relative path."""
    file_parts = tuple(
        os.path.normcase(part) for part in PurePosixPath(relative_path).parts
    )
    for prefix, issue in blocked:
        if (
            len(file_parts) >= len(prefix)
            and file_parts[: len(prefix)] == prefix
        ):
            return issue
    return None


def _freeze_directory(
    node: _MutableDirectory,
    next_identifier: list[int],
) -> DirectoryListing:
    """Convert a mutable tree to an immutable tree with stable identifiers."""
    direct_files: list[ListedFile] = []
    for pending in sorted(node.files, key=lambda item: item.relative_path):
        next_identifier[0] += 1
        direct_files.append(
            ListedFile(
                identifier=next_identifier[0],
                relative_path=pending.relative_path,
                path=pending.path,
            )
        )

    children = tuple(
        _freeze_directory(node.children[name], next_identifier)
        for name in sorted(node.children)
    )
    all_files = list(direct_files)
    for child in children:
        all_files.extend(child.all_files)

    return DirectoryListing(
        relative_path=node.relative_path,
        name=node.name,
        direct_files=tuple(direct_files),
        children=children,
        all_files=tuple(all_files),
    )


def build_listing(discovery: DiscoveryResult) -> ProjectListing:
    """Build a deterministic listing from one discovery result.

    No filesystem traversal, stat, read, or write occurs here.  Only the paths
    already present in ``discovery.files`` become listed files.  Defensive
    lexical containment checks reject any supplied file that is not rooted
    beneath the discovery root.
    """
    root = discovery.root
    pending_files: list[_PendingFile] = []
    seen_paths: set[str] = set()
    rejected: list[ListingIssue] = []
    blocked = _blocked_prefixes(discovery)

    for file_path in discovery.files:
        relative_path = _relative_file_path(root, file_path)
        if relative_path is None:
            rejected.append(
                ListingIssue(
                    relative_path=file_path.name or ".",
                    kind=DiscoveryIssueKind.UNSAFE,
                    reason="discovered file is outside the listing root",
                )
            )
            continue
        blocking_issue = _blocked_by(relative_path, blocked)
        if blocking_issue is not None:
            label = (
                "excluded directory"
                if blocking_issue.kind is DiscoveryIssueKind.EXCLUDED
                else "unsafe skipped path"
            )
            rejected.append(
                ListingIssue(
                    relative_path=relative_path,
                    kind=blocking_issue.kind,
                    reason=(
                        "discovered file is inside an "
                        f"{label} and is not selectable"
                    ),
                )
            )
            continue
        dedupe_key = os.path.normcase(relative_path)
        if dedupe_key in seen_paths:
            continue
        seen_paths.add(dedupe_key)
        pending_files.append(
            _PendingFile(relative_path=relative_path, path=file_path)
        )

    root_name = _project_name(root)
    root_node = _MutableDirectory(relative_path=".", name=root_name)

    for pending in pending_files:
        current = root_node
        parts = PurePosixPath(pending.relative_path).parts
        for part in parts[:-1]:
            child_relative = (
                part
                if current.relative_path == "."
                else (PurePosixPath(current.relative_path) / part).as_posix()
            )
            child = current.children.get(part)
            if child is None:
                child = _MutableDirectory(
                    relative_path=child_relative,
                    name=part,
                )
                current.children[part] = child
            current = child
        current.files.append(pending)

    root_directory = _freeze_directory(root_node, [0])
    skipped = tuple(_listing_issue(root, issue) for issue in discovery.skipped)
    errors = tuple(
        [_listing_issue(root, issue) for issue in discovery.errors] + rejected
    )
    excluded = tuple(_listing_issue(root, issue) for issue in discovery.excluded)

    return ProjectListing(
        root=root,
        project_name=root_name,
        files=root_directory.all_files,
        root_directory=root_directory,
        complete=not errors and not skipped,
        skipped=skipped,
        errors=errors,
        excluded=excluded,
    )


def _plural(count: int, singular: str, plural: str) -> str:
    """Return a grammatically simple singular or plural label."""
    return singular if count == 1 else plural


def _render_directory(
    node: DirectoryListing,
    depth: int,
    lines: list[str],
) -> None:
    """Append one directory subtree to the human-readable listing."""
    is_root = node.relative_path == "."
    if is_root:
        file_depth = 0
        child_depth = 0
    else:
        lines.append(f"{'  ' * depth}{node.relative_path}/")
        file_depth = depth + 1
        child_depth = depth + 1

    for listed_file in node.direct_files:
        lines.append(
            f"{'  ' * file_depth}[{listed_file.identifier}] "
            f"{listed_file.relative_path}"
        )

    for child in node.children:
        if lines and lines[-1] != "":
            lines.append("")
        _render_directory(child, child_depth, lines)


def render_listing(listing: ProjectListing) -> str:
    """Render a deterministic, display-ready project file listing.

    File paths and issue paths are relative to the discovery root.  The only
    non-relative name shown is the project's final directory name.
    """
    total = listing.total_files
    lines = [
        "CoShift - Python Files",
        "",
        f"Project: {listing.project_name}",
        (
            f"Discovered: {total} Python "
            f"{_plural(total, 'file', 'files')}"
        ),
    ]

    if listing.complete:
        lines.append("Discovery status: complete")
    else:
        skipped = len(listing.skipped)
        errors = len(listing.errors)
        lines.append(
            "Discovery status: INCOMPLETE "
            f"({skipped} unsafe {_plural(skipped, 'path', 'paths')} skipped, "
            f"{errors} {_plural(errors, 'error', 'errors')})"
        )

    if listing.excluded:
        lines.append(
            f"Excluded directories: {len(listing.excluded)} "
            "(not selectable, not errors)"
        )

    lines.append("")
    if total == 0:
        lines.append("No Python files were discovered.")
    else:
        _render_directory(listing.root_directory, 0, lines)

    if listing.skipped:
        lines.extend(["", "Unsafe paths skipped (not selectable):"])
        for issue in listing.skipped:
            lines.append(f"  {issue.relative_path}: {issue.reason}")

    if listing.errors:
        lines.extend(["", "Discovery errors (listing may be incomplete):"])
        for issue in listing.errors:
            lines.append(f"  {issue.relative_path}: {issue.reason}")

    return "\n".join(lines).rstrip() + "\n"
