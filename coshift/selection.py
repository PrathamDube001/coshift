"""Selection parsing and resolution for a safely discovered project listing.

Selection is a pure, in-memory operation over :class:`coshift.listing.ProjectListing`.
It never walks the filesystem, reads source contents, executes code, transforms
source, or writes files.  Only files already present in the listing can be
selected.  Folder matches are component based and rooted in the listing, so
selecting ``src`` cannot select ``src_backup`` or escape the discovery root.

A selection result is not authorization to analyze or apply transformations.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum
from pathlib import PurePosixPath, PureWindowsPath

from coshift.listing import ListedFile, ProjectListing


class SelectionIssueKind(str, Enum):
    """Reason category for a rejected selection term."""

    EMPTY_TERM = "empty_term"
    MALFORMED_IDENTIFIER = "malformed_identifier"
    INVALID_IDENTIFIER = "invalid_identifier"
    INVALID_PATH = "invalid_path"
    UNKNOWN_IDENTIFIER = "unknown_identifier"
    UNKNOWN_FILE = "unknown_file"
    UNKNOWN_FOLDER = "unknown_folder"
    UNKNOWN_PATH = "unknown_path"
    NOT_A_FILE = "not_a_file"
    NOT_A_FOLDER = "not_a_folder"


@dataclass(frozen=True)
class SelectionIssue:
    """One invalid or unresolvable selection term."""

    token: str
    kind: SelectionIssueKind
    message: str


@dataclass(frozen=True)
class Selection:
    """A parsed selection request.

    An empty selection has no terms and resolves to no files.  It is never
    interpreted as ``select all``.  The parser records malformed terms while
    retaining other valid terms so callers can review a partial result.
    """

    select_all: bool = False
    identifiers: tuple[int, ...] = ()
    file_paths: tuple[str, ...] = ()
    folder_paths: tuple[str, ...] = ()
    paths: tuple[str, ...] = ()
    issues: tuple[SelectionIssue, ...] = ()

    @property
    def is_empty(self) -> bool:
        """Return whether this request contains no selection terms."""
        return not (
            self.select_all
            or self.identifiers
            or self.file_paths
            or self.folder_paths
            or self.paths
        )

    @classmethod
    def empty(cls) -> Selection:
        """Return the explicit empty selection."""
        return cls()

    @classmethod
    def all_files(cls) -> Selection:
        """Return a request that selects every listed file."""
        return cls(select_all=True)


@dataclass(frozen=True)
class SelectionResult:
    """The deterministic files selected from a listing, plus any issues."""

    files: tuple[ListedFile, ...]
    issues: tuple[SelectionIssue, ...] = ()

    @property
    def ok(self) -> bool:
        """Return whether every selection term resolved without an issue."""
        return not self.issues

    @property
    def is_empty(self) -> bool:
        """Return whether no file was selected."""
        return not self.files

    @property
    def relative_paths(self) -> tuple[str, ...]:
        """Return selected root-relative display paths in deterministic order."""
        return tuple(file.relative_path for file in self.files)


_IDENTIFIER_PATTERN = re.compile(
    r"(?:\[(?P<bracketed>[+-]?\d+)\]|#?(?P<plain>[+-]?\d+))\Z"
)
_NUMERIC_PATTERN = re.compile(r"[+-]?\d+\Z")


def _add_issue(issues: list[SelectionIssue], issue: SelectionIssue) -> None:
    """Append an issue without duplicating an identical diagnostic."""
    if issue not in issues:
        issues.append(issue)


def _issue(
    token: str,
    kind: SelectionIssueKind,
    message: str,
) -> SelectionIssue:
    """Build one selection issue."""
    return SelectionIssue(token=token, kind=kind, message=message)


def normalize_selection_path(value: str) -> str | None:
    """Normalize a user-supplied root-relative selection path.

    Returns a POSIX-style path relative to the listing root, or ``None`` when
    the value is empty, absolute, drive-qualified, or contains a ``..``
    component.  This function is lexical only and performs no filesystem I/O.
    """
    stripped = value.strip()
    if not stripped or "\x00" in stripped:
        return None

    portable = stripped.replace("\\", "/")
    if portable.startswith("/"):
        return None
    if PureWindowsPath(portable).drive:
        return None

    path = PurePosixPath(portable)
    if path.is_absolute():
        return None
    if any(part == ".." for part in path.parts):
        return None

    parts = path.parts
    if not parts:
        return "."
    return path.as_posix()


def _looks_like_identifier(token: str) -> bool:
    """Return whether a token is intended to be a displayed file identifier."""
    return (
        token.startswith("[")
        or token.endswith("]")
        or token.startswith("#")
        or _NUMERIC_PATTERN.fullmatch(token) is not None
    )


def _parse_identifier(token: str) -> int | None:
    """Parse ``1``, ``[1]``, or ``#1`` as an integer identifier."""
    match = _IDENTIFIER_PATTERN.fullmatch(token)
    if match is None:
        return None
    value = match.group("bracketed") or match.group("plain")
    return int(value)


def _tokens_from_expression(expression: str | Iterable[str]) -> list[str]:
    """Split a text expression on comma, semicolon, or newline delimiters."""
    if isinstance(expression, str):
        normalized = expression.replace("\r\n", "\n").replace("\r", "\n").strip()
        if not normalized:
            return []
        return re.split(r"[,;\n]", normalized)
    return list(expression)


def _add_path_term(
    token: str,
    value: str,
    *,
    destination: list[str],
    issues: list[SelectionIssue],
    label: str,
) -> None:
    """Validate and append one file or folder path term."""
    if not value.strip():
        _add_issue(
            issues,
            _issue(
                token,
                SelectionIssueKind.INVALID_PATH,
                f"Missing {label} path.",
            ),
        )
        return
    normalized = normalize_selection_path(value)
    if normalized is None:
        _add_issue(
            issues,
            _issue(
                token,
                SelectionIssueKind.INVALID_PATH,
                (
                    f"{label.capitalize()} path must be relative to the "
                    "listing root and must not contain '..': "
                    f"{value!r}"
                ),
            ),
        )
        return
    destination.append(normalized)


def parse_selection(expression: str | Iterable[str]) -> Selection:
    """Parse a textual or iterable selection request.

    Supported terms:

    - ``1``, ``[1]``, or ``#1`` selects a displayed file identifier.
    - ``file:src/app.py`` or ``f:src/app.py`` selects an exact relative file.
    - ``folder:src``, ``dir:src``, or ``d:src`` selects a folder.
    - A bare relative path selects an exact file when one matches, otherwise a
      folder when one matches.
    - ``all`` selects every listed file.

    Multiple terms are separated by commas, semicolons, or newlines.  A path
    may contain spaces and Unicode; commas and semicolons inside a path must be
    supplied as a separate iterable item rather than in a delimited string.
    An empty expression is an explicit empty selection, not ``select all``.
    """
    issues: list[SelectionIssue] = []
    identifiers: list[int] = []
    file_paths: list[str] = []
    folder_paths: list[str] = []
    paths: list[str] = []
    select_all = False

    for raw_token in _tokens_from_expression(expression):
        token = raw_token.strip()
        if not token:
            _add_issue(
                issues,
                _issue(
                    "",
                    SelectionIssueKind.EMPTY_TERM,
                    "Empty selection term.",
                ),
            )
            continue

        folded = token.casefold()
        if folded == "all":
            select_all = True
            continue

        if _looks_like_identifier(token):
            identifier = _parse_identifier(token)
            if identifier is None:
                _add_issue(
                    issues,
                    _issue(
                        token,
                        SelectionIssueKind.MALFORMED_IDENTIFIER,
                        f"Malformed file identifier: {token}",
                    ),
                )
            elif identifier <= 0:
                _add_issue(
                    issues,
                    _issue(
                        token,
                        SelectionIssueKind.INVALID_IDENTIFIER,
                        f"File identifiers must be positive integers: {token}",
                    ),
                )
            else:
                if identifier not in identifiers:
                    identifiers.append(identifier)
            continue

        if folded.startswith("file:") or folded.startswith("f:"):
            prefix_length = 5 if folded.startswith("file:") else 2
            _add_path_term(
                token,
                token[prefix_length:],
                destination=file_paths,
                issues=issues,
                label="file",
            )
            continue

        if (
            folded.startswith("folder:")
            or folded.startswith("dir:")
            or folded.startswith("d:")
        ):
            if folded.startswith("folder:"):
                prefix_length = 7
            elif folded.startswith("dir:"):
                prefix_length = 4
            else:
                prefix_length = 2
            _add_path_term(
                token,
                token[prefix_length:],
                destination=folder_paths,
                issues=issues,
                label="folder",
            )
            continue

        _add_path_term(
            token,
            token,
            destination=paths,
            issues=issues,
            label="selection",
        )

    return Selection(
        select_all=select_all,
        identifiers=tuple(identifiers),
        file_paths=tuple(dict.fromkeys(file_paths)),
        folder_paths=tuple(dict.fromkeys(folder_paths)),
        paths=tuple(dict.fromkeys(paths)),
        issues=tuple(issues),
    )


def _resolve_file_path(
    listing: ProjectListing,
    path: str,
    issues: list[SelectionIssue],
) -> ListedFile | None:
    """Resolve one explicit file path against the listing."""
    file = listing.find_file(path)
    if file is not None:
        return file
    if listing.find_directory(path) is not None:
        _add_issue(
            issues,
            _issue(
                path,
                SelectionIssueKind.NOT_A_FILE,
                f"Path is a discovered folder, not a file: {path}",
            ),
        )
    else:
        _add_issue(
            issues,
            _issue(
                path,
                SelectionIssueKind.UNKNOWN_FILE,
                f"No discovered Python file matches: {path}",
            ),
        )
    return None


def _resolve_folder_path(
    listing: ProjectListing,
    path: str,
    issues: list[SelectionIssue],
) -> tuple[ListedFile, ...]:
    """Resolve one explicit folder path to all listed files below it."""
    directory = listing.find_directory(path)
    if directory is not None:
        return directory.all_files
    if listing.find_file(path) is not None:
        _add_issue(
            issues,
            _issue(
                path,
                SelectionIssueKind.NOT_A_FOLDER,
                f"Path is a discovered file, not a folder: {path}",
            ),
        )
    else:
        _add_issue(
            issues,
            _issue(
                path,
                SelectionIssueKind.UNKNOWN_FOLDER,
                f"No discovered folder matches: {path}",
            ),
        )
    return ()


def resolve_selection(
    listing: ProjectListing,
    selection: Selection,
) -> SelectionResult:
    """Resolve a parsed selection against an existing project listing.

    Resolution is read-only and in-memory.  Invalid terms are reported without
    selecting any fallback files.  Duplicate selections are collapsed, and the
    result preserves the listing's deterministic display order.
    """
    issues = list(selection.issues)
    selected_ids: set[int] = set()

    if selection.select_all:
        selected_ids.update(file.identifier for file in listing.files)

    for identifier in selection.identifiers:
        file = listing.find_file_by_identifier(identifier)
        if file is None:
            _add_issue(
                issues,
                _issue(
                    f"[{identifier}]",
                    SelectionIssueKind.UNKNOWN_IDENTIFIER,
                    f"No discovered file has identifier [{identifier}].",
                ),
            )
        else:
            selected_ids.add(file.identifier)

    for path in selection.file_paths:
        file = _resolve_file_path(listing, path, issues)
        if file is not None:
            selected_ids.add(file.identifier)

    for path in selection.folder_paths:
        selected_ids.update(
            file.identifier for file in _resolve_folder_path(listing, path, issues)
        )

    for path in selection.paths:
        file = listing.find_file(path)
        if file is not None:
            selected_ids.add(file.identifier)
            continue
        directory = listing.find_directory(path)
        if directory is not None:
            selected_ids.update(file.identifier for file in directory.all_files)
            continue
        _add_issue(
            issues,
            _issue(
                path,
                SelectionIssueKind.UNKNOWN_PATH,
                f"No discovered file or folder matches: {path}",
            ),
        )

    selected_files = tuple(
        file for file in listing.files if file.identifier in selected_ids
    )
    return SelectionResult(files=selected_files, issues=tuple(issues))


def select_files(
    listing: ProjectListing,
    expression: str | Iterable[str],
) -> SelectionResult:
    """Parse and resolve a selection in one read-only call."""
    return resolve_selection(listing, parse_selection(expression))
