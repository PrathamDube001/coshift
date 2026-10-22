from __future__ import annotations

import ast
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class RuleID(Enum):
    """Enumeration of supported optimization rules."""

    LOOP_TO_COMP = "loop_to_comprehension"
    DICT_GET = "dict_get_default"
    LIST_TO_SET_IN = "list_to_set_in"
    SET_COMP = "set_comprehension"
    DICT_COMP = "dict_comprehension"
    ANY_ALL_LOOP = "any_all_loop"
    IDENTITY_COMPARE = "identity_compare"


@dataclass(frozen=True)
class SafetyHazard:
    """Represents a safety hazard detected during analysis."""

    hazard_type: str
    description: str
    lineno: int


@dataclass
class CandidatePattern:
    """Represents a detected optimization opportunity in the AST."""

    rule_id: RuleID
    lineno: int
    end_lineno: int
    original_code: str
    target_variable: str
    node: ast.AST = field(repr=False)
    parent: ast.AST | None = field(default=None, repr=False)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class OptimizationProposal:
    """Represents a proposed code optimization with safety and verification status."""

    rule_id: RuleID
    description: str
    lineno: int
    original_code: str
    transformed_code: str
    is_safe: bool = False
    hazards: list[SafetyHazard] = field(default_factory=list)
    # True means safety and static structural checks passed. Kimiko does not
    # execute submitted source, so this is not a runtime equivalence proof.
    verified: bool = False
    verification_notes: str = ""
    target_variable: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class AnalysisResult:
    """Holds the complete analysis result for a source file."""

    file_path: str
    original_source: str
    transformed_source: str
    proposals: list[OptimizationProposal] = field(default_factory=list)

    @property
    def safe_proposals(self) -> list[OptimizationProposal]:
        """Return proposals that passed safety and static structural checks."""
        return [p for p in self.proposals if p.is_safe and p.verified]

    @property
    def blocked_proposals(self) -> list[OptimizationProposal]:
        """Return proposals that are either unsafe or not verified."""
        return [p for p in self.proposals if not (p.is_safe and p.verified)]