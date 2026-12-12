"""Explicit confirmation decision layer for a selected project file set.

Confirmation is intentionally a pure, in-memory decision over an existing
:class:`coshift.listing.ProjectListing` and :class:`coshift.selection.SelectionResult`.
It does not traverse the filesystem, read source contents, execute source, write
files, invoke subprocesses, or perform transformations.

A successful result authorizes only future *analysis* of the confirmed
discovery-time file list.  It does not authorize ``apply``, writes, source
execution, dynamic verification, isolation operations, or rule-policy changes.

Confirmation also does not prove that files are unchanged since discovery.  It
records approval of the discovered snapshot only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from coshift.listing import ListedFile, ProjectListing
from coshift.selection import SelectionResult


class ConfirmationStatus(str, Enum):
    """Outcome of evaluating one confirmation request."""

    CONFIRMED = "confirmed"
    DECLINED = "declined"
    AWAITING_CONFIRMATION = "awaiting_confirmation"
    INVALID_RESPONSE = "invalid_response"
    INVALID_SELECTION = "invalid_selection"
    EMPTY_SELECTION = "empty_selection"
    INCOMPLETE_DISCOVERY_REQUIRING_ACKNOWLEDGMENT = (
        "incomplete_discovery_requiring_acknowledgment"
    )


class ConfirmationNotApprovedError(RuntimeError):
    """Raised when approved files are requested without complete approval."""


@dataclass(frozen=True)
class ConfirmationResult:
    """Immutable snapshot of a confirmation decision.

    User-facing snapshot fields intentionally contain only relative paths and
    aggregate issue counts.  Raw filesystem paths are available only through
    :meth:`approved_files`, which refuses to return anything unless every
    confirmation condition succeeded.
    """

    status: ConfirmationStatus
    project_name: str
    selected_relative_paths: tuple[str, ...]
    discovery_complete: bool
    incomplete_discovery_acknowledged: bool
    explanation: str
    selection_issue_count: int = 0
    discovery_error_count: int = 0
    discovery_skipped_count: int = 0
    _approved_files: tuple[ListedFile, ...] = field(
        default=(),
        repr=False,
    )

    @property
    def selected_count(self) -> int:
        """Return the number of unique selected files in the snapshot."""
        return len(self.selected_relative_paths)

    @property
    def is_confirmed(self) -> bool:
        """Return whether the confirmation status is ``CONFIRMED``."""
        return self.status is ConfirmationStatus.CONFIRMED

    @property
    def requires_incomplete_discovery_acknowledgment(self) -> bool:
        """Return whether an incomplete-discovery acknowledgment is still missing."""
        return (
            not self.discovery_complete
            and not self.incomplete_discovery_acknowledged
        )

    @property
    def can_proceed(self) -> bool:
        """Return whether future analysis may proceed for this exact file set.

        This is true only for a fully confirmed, non-empty selection whose
        discovery was complete or whose incomplete discovery was explicitly
        acknowledged.
        """
        return (
            self.is_confirmed
            and bool(self.selected_relative_paths)
            and bool(self._approved_files)
            and (
                self.discovery_complete
                or self.incomplete_discovery_acknowledged
            )
        )

    @property
    def reason(self) -> str:
        """Return the human-readable explanation for this decision."""
        return self.explanation

    def approved_files(self) -> tuple[ListedFile, ...]:
        """Return the exact approved listing files, or fail closed.

        Callers must use this accessor instead of analyzing an unconfirmed
        ``SelectionResult.files`` collection directly.
        """
        if not self.can_proceed:
            raise ConfirmationNotApprovedError(
                "Analysis is not authorized: confirmation status is "
                f"{self.status.value}."
            )
        return self._approved_files


class _ResponseDecision(Enum):
    """Normalized interpretation of a confirmation response."""

    AFFIRMATIVE = "affirmative"
    DECLINED = "declined"
    AWAITING = "awaiting"
    INVALID = "invalid"


@dataclass(frozen=True)
class _SelectionCheck:
    """Validated selected files and membership result."""

    files: tuple[ListedFile, ...]
    invalid_membership: bool


def _response_decision(response: str) -> _ResponseDecision:
    """Interpret only explicit ``y``/``yes`` and ``n``/``no`` responses."""
    normalized = response.strip().casefold()
    if not normalized:
        return _ResponseDecision.AWAITING
    if normalized in {"y", "yes"}:
        return _ResponseDecision.AFFIRMATIVE
    if normalized in {"n", "no"}:
        return _ResponseDecision.DECLINED
    return _ResponseDecision.INVALID


def _effective_discovery_complete(listing: ProjectListing) -> bool:
    """Return completeness conservatively from the listing's full status."""
    return listing.complete and not listing.errors and not listing.skipped


def _validate_selection(
    listing: ProjectListing,
    selection: SelectionResult,
) -> _SelectionCheck:
    """Validate membership and return selected files in listing order."""
    listing_by_identifier = {
        listed_file.identifier: listed_file for listed_file in listing.files
    }
    selected_identifiers: set[int] = set()
    invalid_membership = False

    for selected_file in selection.files:
        listed_file = listing_by_identifier.get(selected_file.identifier)
        if (
            listed_file is None
            or listed_file.relative_path != selected_file.relative_path
            or listed_file.path != selected_file.path
        ):
            invalid_membership = True
            continue
        selected_identifiers.add(listed_file.identifier)

    selected_files = tuple(
        listed_file
        for listed_file in listing.files
        if listed_file.identifier in selected_identifiers
    )
    return _SelectionCheck(
        files=selected_files,
        invalid_membership=invalid_membership,
    )


def _file_plural(count: int) -> str:
    """Return a simple count-aware file label."""
    return "file" if count == 1 else "files"


def _incomplete_detail(error_count: int, skipped_count: int) -> str:
    """Return relative-count-only detail about incomplete discovery."""
    return (
        f"{error_count} discovery "
        f"{'error' if error_count == 1 else 'errors'}, "
        f"{skipped_count} unsafe path"
        f"{'' if skipped_count == 1 else 's'} skipped"
    )


def evaluate_confirmation(
    listing: ProjectListing,
    selection: SelectionResult,
    response: str,
    *,
    incomplete_discovery_acknowledged: bool = False,
) -> ConfirmationResult:
    """Evaluate explicit confirmation for a selected file set.

    Selection validity is checked before any response can authorize analysis.
    A ``SelectionResult`` with any issue is rejected atomically, even when it
    also contains a valid partial selection.  Duplicate selected files are
    collapsed and the resulting snapshot follows the listing's deterministic
    order.

    Empty responses and whitespace-only responses remain awaiting confirmation.
    Only ``y`` or ``yes`` (case-insensitive, surrounding whitespace ignored)
    approve.  ``n`` or ``no`` decline.  Other non-empty responses are invalid.

    If discovery was incomplete, a separate explicit acknowledgment is required
    in addition to an affirmative response.  ``incomplete_discovery_acknowledged``
    must be the actual boolean ``True``; arbitrary truthy values do not count.
    """
    discovery_complete = _effective_discovery_complete(listing)
    acknowledged = (
        not discovery_complete
        and incomplete_discovery_acknowledged is True
    )
    selection_check = _validate_selection(listing, selection)
    selected_files = selection_check.files
    selected_relative_paths = tuple(
        listed_file.relative_path for listed_file in selected_files
    )
    selected_count = len(selected_files)
    error_count = len(listing.errors)
    skipped_count = len(listing.skipped)
    approved_files: tuple[ListedFile, ...] = ()

    if not selection.ok or selection_check.invalid_membership:
        status = ConfirmationStatus.INVALID_SELECTION
        reasons: list[str] = []
        if not selection.ok:
            reasons.append("one or more selection terms were invalid")
        if selection_check.invalid_membership:
            reasons.append(
                "one or more selected files are not part of the supplied listing"
            )
        explanation = (
            "The selection is invalid because "
            + " and ".join(reasons)
            + ". No analysis is authorized."
        )
    elif selected_count == 0:
        status = ConfirmationStatus.EMPTY_SELECTION
        explanation = (
            "The selection is empty; no files would be analyzed and confirmation "
            "cannot proceed."
        )
    else:
        decision = _response_decision(response)
        if decision is _ResponseDecision.INVALID:
            status = ConfirmationStatus.INVALID_RESPONSE
            explanation = (
                "The confirmation response was not recognized. Use 'y' or 'yes' "
                "to approve, or 'n' or 'no' to decline. No analysis is authorized."
            )
        elif decision is _ResponseDecision.DECLINED:
            status = ConfirmationStatus.DECLINED
            explanation = (
                "The confirmation response explicitly declined analysis. "
                "No analysis is authorized."
            )
        elif decision is _ResponseDecision.AWAITING:
            status = ConfirmationStatus.AWAITING_CONFIRMATION
            explanation = (
                "No explicit confirmation response was provided. Analysis remains "
                "unapproved."
            )
            if not discovery_complete and not acknowledged:
                explanation += (
                    " Discovery is incomplete; explicit acknowledgment is also "
                    "required."
                )
        elif not discovery_complete and not acknowledged:
            status = (
                ConfirmationStatus.INCOMPLETE_DISCOVERY_REQUIRING_ACKNOWLEDGMENT
            )
            explanation = (
                "Discovery is incomplete "
                f"({_incomplete_detail(error_count, skipped_count)}) and no "
                "acknowledgment was provided. Some paths could not be inspected; "
                "confirmation cannot proceed without explicit acknowledgment."
            )
        else:
            status = ConfirmationStatus.CONFIRMED
            approved_files = selected_files
            explanation = (
                f"Confirmed analysis of {selected_count} selected "
                f"{_file_plural(selected_count)}. "
                "This approval authorizes analysis only; it does not authorize "
                "applying transformations, writing files, or executing source code."
            )
            if discovery_complete:
                explanation += " Discovery was complete."
            else:
                explanation += (
                    " Discovery was incomplete "
                    f"({_incomplete_detail(error_count, skipped_count)}) and was "
                    "explicitly acknowledged; some paths could not be inspected, "
                    "so the selected files are not presented as the entire project."
                )

    return ConfirmationResult(
        status=status,
        project_name=listing.project_name,
        selected_relative_paths=selected_relative_paths,
        discovery_complete=discovery_complete,
        incomplete_discovery_acknowledged=acknowledged,
        explanation=explanation,
        selection_issue_count=len(selection.issues),
        discovery_error_count=error_count,
        discovery_skipped_count=skipped_count,
        _approved_files=approved_files,
    )
