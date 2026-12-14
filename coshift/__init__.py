"""CoShift - Conservative Python code analysis and optimization tool.

Core principle: "Correctness first, optimization second. Never make code shorter
at the cost of changing its intended behavior."
"""

from coshift.analyzer import CodeAnalyzer
from coshift.models import (
    AnalysisResult,
    CandidatePattern,
    OptimizationProposal,
    PolicyStatus,
    RuleID,
    RuleMaturity,
    SafetyHazard,
    VerificationEvidence,
    VerificationMode,
)
from coshift.policy import PolicyDecision, PolicyViolation, RulePolicy
from coshift.preview import PreviewGenerator
from coshift.rules import RULE_SPECS, RuleSpec, get_rule_spec, iter_rule_specs
from coshift.safety import SafetyAnalyzer
from coshift.transformer import CodeTransformer
from coshift.verifier import EquivalenceVerifier, VerificationResult

__version__ = "0.1.0"

__all__ = [
    "RuleID",
    "RuleMaturity",
    "VerificationMode",
    "PolicyStatus",
    "SafetyHazard",
    "VerificationEvidence",
    "CandidatePattern",
    "OptimizationProposal",
    "AnalysisResult",
    "RuleSpec",
    "RULE_SPECS",
    "get_rule_spec",
    "iter_rule_specs",
    "RulePolicy",
    "PolicyDecision",
    "PolicyViolation",
    "CodeAnalyzer",
    "SafetyAnalyzer",
    "CodeTransformer",
    "EquivalenceVerifier",
    "VerificationResult",
    "PreviewGenerator",
    "analyze_code",
]


def analyze_code(
    source_code: str,
    file_path: str = "<string>",
    *,
    policy: RulePolicy | None = None,
) -> AnalysisResult:
    """Analyze Python source code and return optimization proposals.

    ``LOOP_TO_COMP``, ``LIST_TO_SET_IN``, ``SET_COMP``, ``DICT_COMP``, and
    ``ANY_ALL_LOOP`` are production-qualified and enabled by default.  The other
    two registered rules remain quarantined and cannot be enabled until their
    proof obligations are satisfied.  Analysis and diagnostics still run for
    quarantined rules; only transformation, verification, and application are
    gated.

    Args:
        source_code: The Python source code to analyze.
        file_path: Optional path for the source file (used in reports).
        policy: Optional explicit rule policy.

    Returns:
        AnalysisResult containing proposals, transformed source, and metadata.
    """
    transformer = CodeTransformer(policy=policy)
    return transformer.transform_source(source_code, file_path)
