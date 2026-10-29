"""Code preview module.

This module renders diffs and human-readable explanations for proposals that
passed safety and static structural checks. It does not claim runtime or formal
semantic equivalence.
"""

import difflib
import json
from kimiko.models import AnalysisResult, OptimizationProposal, SafetyHazard


class PreviewGenerator:
    """Generates human-readable previews and reports of proposed optimizations."""

    # ANSI color codes
    GREEN = "\033[32m"
    RED = "\033[31m"
    YELLOW = "\033[33m"
    CYAN = "\033[36m"
    RESET = "\033[0m"

    def _colorize(self, text: str, color: str, enabled: bool) -> str:
        """Apply color if enabled."""
        if not enabled:
            return text
        return f"{color}{text}{self.RESET}"

    def generate_unified_diff(
        self, result: AnalysisResult, context_lines: int = 3
    ) -> str:
        """Generate a unified diff between original and transformed source."""
        if result.original_source == result.transformed_source:
            return ""
        if not result.safe_proposals:
            return ""

        original_lines = result.original_source.splitlines(keepends=True)
        transformed_lines = result.transformed_source.splitlines(keepends=True)

        diff = difflib.unified_diff(
            original_lines,
            transformed_lines,
            fromfile=f"a/{result.file_path}",
            tofile=f"b/{result.file_path}",
            n=context_lines,
        )

        return "".join(diff)

    def format_proposal_preview(
        self, proposal: OptimizationProposal, color: bool = False
    ) -> str:
        """Format a detailed preview block for a single OptimizationProposal."""
        lines = []

        # Determine status badge
        if proposal.is_safe and proposal.verified:
            status = "SAFE + STATIC CHECKS"
            status_color = self.GREEN
        elif not proposal.is_safe:
            status = "BLOCKED (UNSAFE)"
            status_color = self.RED
        else:  # is_safe and not verified
            status = "ROLLED BACK (STATIC CHECK FAILED)"
            status_color = self.YELLOW

        badge = self._colorize(f"[{status}]", status_color, color)

        # Header
        header = self._colorize(
            f"Line {proposal.lineno} [{proposal.rule_id.value}] {proposal.description} {badge}",
            self.CYAN,
            color,
        )
        lines.append(header)

        if proposal.is_safe and proposal.verified:
            # Safe & statically verified
            orig_label = self._colorize("- Original:", self.RED, color)
            trans_label = self._colorize("+ Transformed:", self.GREEN, color)

            lines.append(orig_label)
            lines.append(self._indent(proposal.original_code, "  "))
            lines.append("")
            lines.append(trans_label)
            lines.append(self._indent(proposal.transformed_code, "  "))
            lines.append("")
            lines.append(f"Static checks: {proposal.verification_notes}")

        elif not proposal.is_safe:
            # Blocked (unsafe)
            lines.append("Original:")
            lines.append(self._indent(proposal.original_code, "  "))
            lines.append("")
            lines.append("Hazards:")
            for hazard in proposal.hazards:
                hazard_str = (
                    f"[!] {hazard.hazard_type}: {hazard.description} (line {hazard.lineno})"
                )
                lines.append(f"  {self._colorize(hazard_str, self.RED, color)}")

        else:
            # Rolled back (not statically approved)
            lines.append("Original:")
            lines.append(self._indent(proposal.original_code, "  "))
            lines.append("")
            lines.append(f"Rollback Reason: {proposal.verification_notes}")

        return "\n".join(lines)

    def format_analysis_report(
        self,
        result: AnalysisResult,
        show_diff: bool = True,
        show_blocked: bool = True,
        color: bool = False,
    ) -> str:
        """Generate a complete human-readable report for an AnalysisResult."""
        lines = []

        # File header
        file_header = self._colorize(f"File: {result.file_path}", self.CYAN, color)
        lines.append(file_header)

        # Summary counts
        total = len(result.proposals)
        safe_verified = len(result.safe_proposals)
        # Blocked includes unsafe + safe but not statically approved
        blocked_count = len([p for p in result.proposals if not (p.is_safe and p.verified)])

        summary = (
            f"Total candidates: {total}, "
            f"Safe + Static Checks: {safe_verified}, "
            f"Blocked/Not Statically Verified: {blocked_count}"
        )
        lines.append(summary)
        lines.append("")

        # Safe proposals that passed static structural checks
        if result.safe_proposals:
            section_title = self._colorize(
                "--- Safe + Static-Check Proposals ---", self.GREEN, color
            )
            lines.append(section_title)
            lines.append("")
            for proposal in result.safe_proposals:
                lines.append(self.format_proposal_preview(proposal, color=color))
                lines.append("")

        # Blocked/not statically verified proposals
        if show_blocked:
            blocked_proposals = [
                p for p in result.proposals if not (p.is_safe and p.verified)
            ]
            if blocked_proposals:
                section_title = self._colorize(
                    "--- Blocked / Not Statically Verified Proposals ---",
                    self.RED,
                    color,
                )
                lines.append(section_title)
                lines.append("")
                for proposal in blocked_proposals:
                    lines.append(self.format_proposal_preview(proposal, color=color))
                    lines.append("")

        # Unified diff
        if show_diff:
            diff = self.generate_unified_diff(result)
            if diff:
                diff_title = self._colorize("--- Unified Diff ---", self.CYAN, color)
                lines.append(diff_title)
                lines.append("")
                lines.append(diff.rstrip())
            else:
                no_changes = self._colorize(
                    "No changes proposed (original behavior and source preserved).",
                    self.YELLOW,
                    color,
                )
                lines.append(no_changes)

        return "\n".join(lines)

    def format_json_report(self, result: AnalysisResult) -> str:
        """Generate a JSON report for an AnalysisResult."""
        diff = self.generate_unified_diff(result)

        proposals_data = []
        for proposal in result.proposals:
            hazards_data = [
                {
                    "hazard_type": h.hazard_type,
                    "description": h.description,
                    "lineno": h.lineno,
                }
                for h in proposal.hazards
            ]

            proposals_data.append({
                "rule_id": proposal.rule_id.value,
                "description": proposal.description,
                "lineno": proposal.lineno,
                "original_code": proposal.original_code,
                "transformed_code": proposal.transformed_code,
                "is_safe": proposal.is_safe,
                "verified": proposal.verified,
                "verification_scope": "static-structural-only",
                "verification_notes": proposal.verification_notes,
                "hazards": hazards_data,
            })

        report = {
            "file_path": result.file_path,
            "verification_scope": "static-structural-only",
            "has_changes": bool(result.safe_proposals and result.original_source != result.transformed_source),
            "summary": {
                "total_candidates": len(result.proposals),
                "safe_verified_count": len(result.safe_proposals),
                "blocked_count": len([p for p in result.proposals if not (p.is_safe and p.verified)]),
            },
            "proposals": proposals_data,
            "unified_diff": diff,
        }

        return json.dumps(report, indent=2)

    def _indent(self, text: str, prefix: str) -> str:
        """Indent each line of text with prefix."""
        return "\n".join(prefix + line for line in text.splitlines())