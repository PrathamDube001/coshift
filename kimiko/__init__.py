"""Kimiko - Conservative Python code analysis and optimization tool.

Core principle: "Correctness first, optimization second. Never make code shorter
at the cost of changing its intended behavior."
"""

from kimiko.analyzer import CodeAnalyzer
from kimiko.models import (
    AnalysisResult,
    CandidatePattern,
    OptimizationProposal,
    RuleID,
    SafetyHazard,
)
from kimiko.preview import PreviewGenerator
from kimiko.safety import SafetyAnalyzer
from kimiko.transformer import CodeTransformer
from kimiko.verifier import EquivalenceVerifier


__version__ = "0.1.0"

__all__ = [
    "RuleID",
    "SafetyHazard",
    "CandidatePattern",
    "OptimizationProposal",
    "AnalysisResult",
    "CodeAnalyzer",
    "SafetyAnalyzer",
    "CodeTransformer",
    "EquivalenceVerifier",
    "PreviewGenerator",
    "analyze_code",
]


def analyze_code(source_code: str, file_path: str = "<string>") -> AnalysisResult:
    """Analyze Python source code and return optimization proposals.

    Args:
        source_code: The Python source code to analyze.
        file_path: Optional path for the source file (used in reports).

    Returns:
        AnalysisResult containing proposals, transformed source, and metadata.
    """
    transformer = CodeTransformer()
    return transformer.transform_source(source_code, file_path)