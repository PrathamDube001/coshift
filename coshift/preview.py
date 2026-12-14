"""Code preview module.

This module renders diffs and human-readable explanations for verified
optimization proposals.
"""

import difflib
import json

from coshift.models import (
    AnalysisResult,
    OptimizationProposal,
    PolicyStatus,
    VerificationMode,
)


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

    @staticmethod
    def _rule_label(rule_id: object) -> str:
        """Return a display label without assuming the value is a RuleID."""
        return str(getattr(rule_id, "value", rule_id))

    @staticmethod
    def _enum_label(value: object) -> str:
        """Return a display label for an enum-like value."""
        return str(getattr(value, "value", value))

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

        # Determine status badge. A policy block is distinct from a safety
        # hazard or a verification failure.
        if proposal.is_applicable:
            status = "SAFE & VERIFIED (STATIC)"
            status_color = self.GREEN
        elif not proposal.is_safe or proposal.hazards:
            status = "BLOCKED (UNSAFE)"
            status_color = self.RED
        elif proposal.policy_status is not PolicyStatus.ALLOWED or proposal.policy_reason:
            status = "DISABLED (POLICY)"
            status_color = self.YELLOW
        elif proposal.verification_mode is VerificationMode.DYNAMIC:
            status = "BLOCKED (DYNAMIC UNAVAILABLE)"
            status_color = self.YELLOW
        elif proposal.verification_mode is not VerificationMode.STATIC:
            status = "BLOCKED (VERIFICATION MODE)"
            status_color = self.YELLOW
        else:  # is_safe and not verified
            status = "ROLLED BACK (UNVERIFIED)"
            status_color = self.YELLOW

        badge = self._colorize(f"[{status}]", status_color, color)

        # Header
        header = self._colorize(
            f"Line {proposal.lineno} [{self._rule_label(proposal.rule_id)}] "
            f"{proposal.description} {badge}",
            self.CYAN,
            color,
        )
        lines.append(header)

        if proposal.is_applicable:
            # Safe & verified
            orig_label = self._colorize("- Original:", self.RED, color)
            trans_label = self._colorize("+ Transformed:", self.GREEN, color)

            lines.append(orig_label)
            lines.append(self._indent(proposal.original_code, "  "))
            lines.append("")
            lines.append(trans_label)
            lines.append(self._indent(proposal.transformed_code, "  "))
            lines.append("")
            lines.append(f"Verification: {proposal.verification_notes}")
            lines.append(f"Verification mode: {self._enum_label(proposal.verification_mode)}")

        elif not proposal.is_safe or proposal.hazards:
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
            if proposal.policy_reason:
                lines.append("")
                lines.append(f"Policy: {proposal.policy_reason}")

        elif proposal.policy_status is not PolicyStatus.ALLOWED or proposal.policy_reason:
            # Disabled or quarantined by policy.
            lines.append("Original:")
            lines.append(self._indent(proposal.original_code, "  "))
            lines.append("")
            lines.append(f"Policy Decision: {proposal.policy_reason}")
            lines.append(f"Policy status: {self._enum_label(proposal.policy_status)}")
            lines.append("Source is unchanged.")

        else:
            # Rolled back (unverified), including unavailable verification modes.
            lines.append("Original:")
            lines.append(self._indent(proposal.original_code, "  "))
            lines.append("")
            lines.append(f"Rollback Reason: {proposal.verification_notes}")
            mode = getattr(
                proposal.verification_mode,
                "value",
                proposal.verification_mode,
            )
            lines.append(f"Verification mode: {mode}")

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
        # Blocked includes unsafe, unverified, and policy-blocked proposals.
        blocked_count = len(result.blocked_proposals)

        summary = (
            f"Total candidates: {total}, "
            f"Safe & Verified: {safe_verified}, "
            f"Blocked/Unverified: {blocked_count}"
        )
        lines.append(summary)
        lines.append("")

        # Safe & verified proposals
        if result.safe_proposals:
            section_title = self._colorize("--- Safe & Verified Proposals ---", self.GREEN, color)
            lines.append(section_title)
            lines.append("")
            for proposal in result.safe_proposals:
                lines.append(self.format_proposal_preview(proposal, color=color))
                lines.append("")

        # Blocked/unverified proposals
        if show_blocked:
            blocked_proposals = result.blocked_proposals
            if blocked_proposals:
                section_title = self._colorize(
                    "--- Blocked / Unverified Proposals ---", self.RED, color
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
                "rule_id": getattr(
                    proposal.rule_id, "value", str(proposal.rule_id)
                ),
                "description": proposal.description,
                "lineno": proposal.lineno,
                "original_code": proposal.original_code,
                "transformed_code": proposal.transformed_code,
                "is_safe": proposal.is_safe,
                "verified": proposal.verified,
                "applicable": proposal.is_applicable,
                "verification_mode": getattr(
                    proposal.verification_mode,
                    "value",
                    str(proposal.verification_mode),
                ),
                "verification_notes": proposal.verification_notes,
                "policy_status": getattr(
                    proposal.policy_status,
                    "value",
                    str(proposal.policy_status),
                ),
                "policy_reason": proposal.policy_reason,
                "hazards": hazards_data,
            })

        report = {
            "file_path": result.file_path,
            "has_changes": bool(
                result.safe_proposals
                and result.original_source != result.transformed_source
            ),
            "summary": {
                "total_candidates": len(result.proposals),
                "safe_verified_count": len(result.safe_proposals),
                "blocked_count": len(result.blocked_proposals),
                "disabled_by_policy_count": len(
                    [
                        p
                        for p in result.proposals
                        if p.policy_status
                        in (
                            PolicyStatus.RULE_DISABLED,
                            PolicyStatus.RULE_QUARANTINED,
                            PolicyStatus.UNKNOWN_RULE,
                        )
                    ]
                ),
                "policy_blocked_count": len(
                    [
                        p
                        for p in result.proposals
                        if p.policy_reason
                        or p.policy_status is not PolicyStatus.ALLOWED
                    ]
                ),
            },
            "proposals": proposals_data,
            "unified_diff": diff,
        }

        return json.dumps(report, indent=2)

    def _indent(self, text: str, prefix: str) -> str:
        """Indent each line of text with prefix."""
        return "\n".join(prefix + line for line in text.splitlines())
