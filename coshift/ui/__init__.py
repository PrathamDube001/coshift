"""Presentation layer for the CoShift CLI.

Modules here render strings from real application data.  They do not discover
files, parse source, apply policy, transform code, verify evidence, or write
files.
"""

from __future__ import annotations

from coshift.ui.components.header import render_header
from coshift.ui.components.project_tree import (
    DEFAULT_MAX_FILES,
    ProjectTree,
    render_project_tree,
)
from coshift.ui.components.status import render_badge, render_pass_fail
from coshift.ui.formatters.diff import render_diff
from coshift.ui.screens.analysis import (
    AnalysisSummaryData,
    ScanFileSummary,
    ScanSummaryData,
    render_analysis_screen,
    render_scan_screen,
)
from coshift.ui.screens.discovery import (
    render_discovery_screen,
    render_tree_screen,
)
from coshift.ui.screens.review import (
    ReviewCandidate,
    render_apply_summary,
    render_candidate,
    render_completion,
    render_review_screen,
)
from coshift.ui.theme import Theme, detect_color, make_theme, terminal_width

__all__ = [
    "AnalysisSummaryData",
    "DEFAULT_MAX_FILES",
    "ProjectTree",
    "ReviewCandidate",
    "ScanFileSummary",
    "ScanSummaryData",
    "Theme",
    "detect_color",
    "make_theme",
    "render_analysis_screen",
    "render_apply_summary",
    "render_badge",
    "render_candidate",
    "render_completion",
    "render_diff",
    "render_discovery_screen",
    "render_header",
    "render_pass_fail",
    "render_project_tree",
    "render_review_screen",
    "render_scan_screen",
    "render_tree_screen",
    "terminal_width",
]
