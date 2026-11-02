"""Import-boundary and M0-regression tests for the M1.1 isolation layer.

The checks use AST inspection and public behavior rather than searching for
substrings in source files.  They do not execute analyzed source.
"""

from __future__ import annotations

import argparse
import ast
from pathlib import Path

import kimiko
from kimiko.cli import build_parser
from kimiko.models import (
    OptimizationProposal,
    PolicyStatus,
    RuleID,
    RuleMaturity,
    VerificationEvidence,
    VerificationMode,
)
from kimiko.policy import RulePolicy
from kimiko.rules import iter_rule_specs
from kimiko.transformer import CodeTransformer

_CORE_FILES = sorted(Path(kimiko.__file__).parent.glob("*.py"))
_ISOLATION_FILES = sorted(
    (Path(kimiko.__file__).parent / "isolation").glob("*.py")
)
_EXECUTION_MODULES = frozenset({"subprocess", "ctypes", "multiprocessing"})
_FORBIDDEN_CALL_NAMES = frozenset({"exec", "eval"})
_FORBIDDEN_ATTRIBUTE_CALLS = frozenset(
    {"system", "popen", "execv", "execve", "spawnv", "spawnve", "fork"}
)


def _parse(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _imports(tree: ast.Module) -> list[tuple[str, int]]:
    imports: list[tuple[str, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend((alias.name, 0) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imports.append((node.module or "", node.level))
    return imports


def test_core_modules_do_not_import_isolation_or_execution_modules() -> None:
    violations: list[str] = []
    for path in _CORE_FILES:
        for module, level in _imports(_parse(path)):
            if level:
                continue
            if module == "kimiko.isolation" or module.startswith("kimiko.isolation."):
                violations.append(f"{path.name}: imports {module}")
            root_module = module.split(".", 1)[0]
            if root_module in _EXECUTION_MODULES:
                violations.append(f"{path.name}: imports {module}")
    assert violations == []


def test_isolation_package_does_not_import_other_kimiko_subsystems() -> None:
    violations: list[str] = []
    for path in _ISOLATION_FILES:
        for module, level in _imports(_parse(path)):
            if level:
                continue
            if module.startswith("kimiko.") and not (
                module == "kimiko.isolation"
                or module.startswith("kimiko.isolation.")
            ):
                violations.append(f"{path.name}: imports {module}")
            root_module = module.split(".", 1)[0]
            if root_module in _EXECUTION_MODULES:
                violations.append(f"{path.name}: imports {module}")
    assert violations == []


def test_core_and_isolation_do_not_call_exec_or_eval() -> None:
    violations: list[str] = []
    for path in (*_CORE_FILES, *_ISOLATION_FILES):
        for node in ast.walk(_parse(path)):
            if not isinstance(node, ast.Call):
                continue
            if isinstance(node.func, ast.Name) and node.func.id in _FORBIDDEN_CALL_NAMES:
                violations.append(f"{path.name}: calls {node.func.id}")
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in _FORBIDDEN_ATTRIBUTE_CALLS
            ):
                violations.append(f"{path.name}: calls .{node.func.attr}")
    assert violations == []


def test_cli_has_no_dynamic_command_or_flag() -> None:
    parser = build_parser()
    subparser_actions = [
        action
        for action in parser._actions
        if isinstance(action, argparse._SubParsersAction)
    ]
    assert len(subparser_actions) == 1
    choices = subparser_actions[0].choices
    assert set(choices) == {"check", "diff", "apply", "rules"}

    for parser_action in parser._actions:
        for option in parser_action.option_strings:
            assert "dynamic" not in option.lower()

    for name, subparser in choices.items():
        for action in subparser._actions:
            for option in action.option_strings:
                assert "dynamic" not in option.lower(), (name, option)


def test_normal_cli_dependency_does_not_reference_isolation() -> None:
    cli_path = Path(kimiko.__file__).parent / "cli.py"
    tree = _parse(cli_path)
    for module, level in _imports(tree):
        if not level:
            assert module != "kimiko.isolation"
            assert not module.startswith("kimiko.isolation.")
    source = cli_path.read_text(encoding="utf-8")
    assert "DynamicVerificationGate" not in source
    assert "NullIsolationBackend" not in source


def test_all_seven_rules_remain_quarantined() -> None:
    specs = iter_rule_specs()
    assert len(specs) == 7
    policy = RulePolicy.default()
    for spec in specs:
        assert spec.maturity is RuleMaturity.QUARANTINED
        assert spec.default_enabled is False
        decision = policy.evaluate_rule(spec.rule_id)
        assert decision.allowed is False
        assert decision.status is PolicyStatus.RULE_QUARANTINED


def test_dynamic_verification_remains_rejected_by_policy() -> None:
    policy = RulePolicy.default()
    for spec in iter_rule_specs():
        decision = policy.evaluate_verification(
            spec.rule_id, VerificationMode.DYNAMIC
        )
        assert decision.allowed is False


def test_dynamic_evidence_cannot_authorize_application() -> None:
    original = "for x in values:\n    pass\n"
    transformed = "[x for x in values]\n"
    proposal = OptimizationProposal(
        rule_id=RuleID.LOOP_TO_COMP,
        description="test-only proposal",
        lineno=1,
        original_code="for x in values:\n    pass",
        transformed_code="[x for x in values]",
        is_safe=True,
        verified=True,
        policy_status=PolicyStatus.ALLOWED,
        policy_reason="",
        verification_mode=VerificationMode.STATIC,
    )
    evidence = VerificationEvidence._issue(
        rule_id=proposal.rule_id,
        original_source=original,
        transformed_source=transformed,
        lineno=proposal.lineno,
        end_lineno=2,
        original_code=proposal.original_code,
        transformed_code=proposal.transformed_code,
        target_variable="",
        hazards=(),
        policy_status=PolicyStatus.ALLOWED,
        policy_reason="",
        verification_mode=VerificationMode.DYNAMIC,
        notes="dynamic evidence must not authorize application",
    )
    proposal.evidence = evidence
    assert proposal.is_applicable is False
    assert evidence.validates(proposal, original, transformed) is False


def test_transform_source_keeps_quarantined_source_unchanged() -> None:
    source = (
        "items = []\n"
        "for value in values:\n"
        "    items.append(value)\n"
    )
    result = CodeTransformer().transform_source(source)
    assert result.transformed_source == source
    assert result.safe_proposals == []
    assert all(not proposal.is_applicable for proposal in result.proposals)


def test_transform_source_does_not_execute_analyzed_source(tmp_path: Path) -> None:
    sentinel = tmp_path / "executed-sentinel"
    source = f"open({str(sentinel)!r}, 'w').write('executed')\n"
    result = CodeTransformer().transform_source(source)
    assert result.transformed_source == source
    assert not sentinel.exists()


def test_static_evidence_remains_the_application_authority() -> None:
    original = "for x in values:\n    pass\n"
    transformed = "[x for x in values]\n"
    proposal = OptimizationProposal(
        rule_id=RuleID.LOOP_TO_COMP,
        description="test-only proposal",
        lineno=1,
        original_code="for x in values:\n    pass",
        transformed_code="[x for x in values]",
        policy_status=PolicyStatus.ALLOWED,
        policy_reason="",
        verification_mode=VerificationMode.STATIC,
    )
    evidence = VerificationEvidence._issue(
        rule_id=proposal.rule_id,
        original_source=original,
        transformed_source=transformed,
        lineno=proposal.lineno,
        end_lineno=2,
        original_code=proposal.original_code,
        transformed_code=proposal.transformed_code,
        target_variable="",
        hazards=(),
        policy_status=PolicyStatus.ALLOWED,
        policy_reason="",
        verification_mode=VerificationMode.STATIC,
        notes="static evidence",
    )
    proposal.evidence = evidence
    assert proposal.is_applicable is True
    assert evidence.validates(proposal, original, transformed) is True
