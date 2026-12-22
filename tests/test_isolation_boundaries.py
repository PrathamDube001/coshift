"""Import-boundary and M0-regression tests for the M1.1 isolation layer.

The checks use AST inspection and public behavior rather than searching for
substrings in source files.  They do not execute analyzed source.
"""

from __future__ import annotations

import argparse
import ast
from pathlib import Path

import coshift
from coshift.cli import build_parser
from coshift.models import (
    OptimizationProposal,
    PolicyStatus,
    RuleID,
    RuleMaturity,
    VerificationMode,
)
from coshift.policy import RulePolicy
from coshift.rules import iter_rule_specs
from coshift.transformer import CodeTransformer
from tests.helpers import issue_test_evidence

_PACKAGE_NAME = coshift.__name__
_PACKAGE_PREFIX = f"{_PACKAGE_NAME}."
_ISOLATION_PACKAGE = f"{_PACKAGE_NAME}.isolation"
_ISOLATION_ROOT = Path(coshift.__file__).parent / "isolation"
_CORE_FILES = sorted(Path(coshift.__file__).parent.glob("*.py"))
_ISOLATION_FILES = sorted(_ISOLATION_ROOT.rglob("*.py"))
assert _PACKAGE_PREFIX, "imported package name must not be empty"
assert _CORE_FILES, "core package files were not found"
assert _ISOLATION_FILES, "isolation package files were not found"
_EXECUTION_MODULES = frozenset({"subprocess", "ctypes", "multiprocessing"})
_DYNAMIC_LOADER_MODULES = frozenset({"importlib", "runpy"})
_FORBIDDEN_CALL_NAMES = frozenset({"exec", "eval", "__import__"})
_FORBIDDEN_ATTRIBUTE_CALLS = frozenset(
    {
        "system",
        "popen",
        "startfile",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "posix_spawn",
        "posix_spawnp",
        "fork",
        "forkpty",
        "Popen",
        "run",
        "call",
        "check_call",
        "check_output",
        "getoutput",
        "getstatusoutput",
        "which",
        "WinDLL",
        "windll",
        "oledll",
        "CDLL",
        "LoadLibrary",
        "LoadLibraryEx",
        "GetProcAddress",
        "CreateProcess",
        "CreateProcessA",
        "CreateProcessW",
        "CreateProcessAsUser",
        "CreateProcessWithTokenW",
        "CreateProcessWithLogonW",
        "ShellExecute",
        "ShellExecuteA",
        "ShellExecuteW",
        "CreateJobObject",
        "CreateJobObjectA",
        "CreateJobObjectW",
        "CreateRestrictedToken",
        "SetTokenInformation",
        "AdjustTokenPrivileges",
        "ImpersonateLoggedOnUser",
        "CreateAppContainerProfile",
        "DeleteAppContainerProfile",
        "OpenProcess",
        "OpenProcessToken",
    }
)
_DYNAMIC_ATTRIBUTE_LOOKUPS = frozenset({"getattr", "setattr", "hasattr", "attrgetter"})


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


def _qualified_name(node: ast.AST, aliases: dict[str, str]) -> str:
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = _qualified_name(node.value, aliases)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _constant_string(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _constant_string(node.left)
        right = _constant_string(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def _scan_tree(tree: ast.Module, filename: str) -> list[str]:
    """Find direct, aliased, and obvious dynamic execution primitives.

    This is intentionally AST-only. It cannot prove the absence of names
    assembled at runtime through arbitrary reflection; see the module docstring
    and the M1.4.1 report for that limitation.
    """
    violations: list[str] = []
    aliases: dict[str, str] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_module = alias.name.split(".", 1)[0]
                if root_module in _EXECUTION_MODULES:
                    violations.append(
                        f"{filename}:{node.lineno}: imports prohibited module {alias.name}"
                    )
                if root_module in _DYNAMIC_LOADER_MODULES:
                    violations.append(
                        f"{filename}:{node.lineno}: imports dynamic loader {alias.name}"
                    )
                bound_name = alias.asname or root_module
                aliases[bound_name] = alias.name
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            root_module = module.split(".", 1)[0]
            if node.level == 0 and root_module in _EXECUTION_MODULES:
                violations.append(
                    f"{filename}:{node.lineno}: imports from prohibited module {module}"
                )
            if node.level == 0 and root_module in _DYNAMIC_LOADER_MODULES:
                violations.append(
                    f"{filename}:{node.lineno}: imports from dynamic loader {module}"
                )
            for alias in node.names:
                if alias.name == "*" and root_module in (
                    _EXECUTION_MODULES | _DYNAMIC_LOADER_MODULES | {"os", "builtins"}
                ):
                    violations.append(
                        f"{filename}:{node.lineno}: wildcard import from {module}"
                    )
                if root_module in {"os", "builtins"} and (
                    alias.name in _FORBIDDEN_CALL_NAMES
                    or alias.name in _FORBIDDEN_ATTRIBUTE_CALLS
                ):
                    violations.append(
                        f"{filename}:{node.lineno}: imports execution primitive "
                        f"{module}.{alias.name}"
                    )
                bound_name = alias.asname or alias.name
                aliases[bound_name] = (
                    f"{module}.{alias.name}" if module else alias.name
                )

    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in _FORBIDDEN_CALL_NAMES:
            violations.append(f"{filename}:{node.lineno}: references {node.id}")
        elif isinstance(node, ast.Attribute) and node.attr in _FORBIDDEN_CALL_NAMES:
            violations.append(f"{filename}:{node.lineno}: references .{node.attr}")

        if not isinstance(node, ast.Call):
            continue
        qualified = _qualified_name(node.func, aliases)
        if not qualified:
            continue
        root_module = qualified.split(".", 1)[0]
        final_name = qualified.rsplit(".", 1)[-1]
        if final_name in _FORBIDDEN_CALL_NAMES or qualified in _FORBIDDEN_CALL_NAMES:
            violations.append(f"{filename}:{node.lineno}: calls {qualified}")
        if final_name in _FORBIDDEN_ATTRIBUTE_CALLS:
            violations.append(f"{filename}:{node.lineno}: calls execution attribute {qualified}")
        if root_module in _EXECUTION_MODULES:
            violations.append(f"{filename}:{node.lineno}: calls into prohibited module {qualified}")
        if root_module in _DYNAMIC_LOADER_MODULES or "importlib" in qualified:
            violations.append(f"{filename}:{node.lineno}: dynamic import call {qualified}")
        if final_name in _DYNAMIC_ATTRIBUTE_LOOKUPS:
            for argument in node.args[1:2]:
                looked_up = _constant_string(argument)
                if looked_up in _FORBIDDEN_CALL_NAMES or looked_up in _FORBIDDEN_ATTRIBUTE_CALLS:
                    violations.append(
                        f"{filename}:{node.lineno}: dynamic lookup of execution primitive "
                        f"{looked_up!r}"
                    )
    return violations


def _scan_source(source: str, filename: str = "<memory>") -> list[str]:
    return _scan_tree(ast.parse(source, filename=filename), filename)


def _scan_isolation_package() -> list[str]:
    violations: list[str] = []
    for path in _ISOLATION_FILES:
        violations.extend(_scan_tree(_parse(path), path.as_posix()))
    return violations


def test_core_modules_do_not_import_isolation_or_execution_modules() -> None:
    violations: list[str] = []
    for path in _CORE_FILES:
        for module, level in _imports(_parse(path)):
            if level:
                continue
            if module == _ISOLATION_PACKAGE or module.startswith(
                f"{_ISOLATION_PACKAGE}."
            ):
                violations.append(f"{path.name}: imports {module}")
            root_module = module.split(".", 1)[0]
            if root_module in _EXECUTION_MODULES:
                violations.append(f"{path.name}: imports {module}")
    assert violations == []


def test_isolation_package_does_not_import_other_package_subsystems() -> None:
    violations: list[str] = []
    for path in _ISOLATION_FILES:
        for module, level in _imports(_parse(path)):
            if level:
                continue
            if module.startswith(_PACKAGE_PREFIX) and not (
                module == _ISOLATION_PACKAGE
                or module.startswith(f"{_ISOLATION_PACKAGE}.")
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


def test_isolation_package_has_no_execution_primitives() -> None:
    assert _scan_isolation_package() == []


def test_boundary_scanner_detects_legacy_m1_4_bypass() -> None:
    legacy_source = """
import os
ctypes = __import__("ctypes")
subprocess = __import__("subprocess")
subprocess.run(["powershell", "-Command", "Get-WindowsOptionalFeature"], check=False)
ctypes.windll.advapi32.CreateAppContainerProfile("x", "x", "x", None, 0, None, 0, None)
import importlib
importlib.import_module("subprocess")
from os import system as shell
shell("whoami")
def wrapper():
    return __import__("subprocess").Popen(["wsl", "--status"])
"""
    violations = _scan_source(legacy_source, "<legacy-m1.4>")
    rendered = "\n".join(violations)
    assert "prohibited module" in rendered
    assert "dynamic loader" in rendered
    assert "__import__" in rendered
    assert "importlib.import_module" in rendered
    assert "os.system" in rendered
    assert "CreateAppContainerProfile" in rendered
    assert "subprocess.run" in rendered


def test_boundary_scanner_detects_aliases_and_obvious_wrappers() -> None:
    source = """
import subprocess as sp
sp.Popen(["wsl", "--status"])
import ctypes as c
c.windll.kernel32.CreateJobObjectW(None, None)
from os import system as shell
shell("whoami")
from importlib import import_module as load
load("multiprocessing")
import builtins
loader = builtins.__import__
opener = getattr(__import__("os"), "sys" + "tem")
import runpy
runpy.run_module("subprocess")
import shutil
shutil.which("docker")
"""
    violations = _scan_source(source, "<aliases>")
    rendered = "\n".join(violations)
    assert "prohibited module subprocess" in rendered
    assert "Popen" in rendered
    assert "prohibited module ctypes" in rendered
    assert "CreateJobObjectW" in rendered
    assert "imports execution primitive os.system" in rendered
    assert "dynamic loader importlib" in rendered
    assert "dynamic import call importlib.import_module" in rendered
    assert "dynamic loader runpy" in rendered
    assert "execution attribute shutil.which" in rendered
    assert "references __import__" in rendered
    assert "dynamic lookup of execution primitive 'system'" in rendered


def test_boundary_scanner_does_not_flag_docstring_mentions() -> None:
    source = '''
"""A docstring may discuss external processes without executing one."""
def harmless() -> None:
    return None
'''
    assert _scan_source(source, "<docstring>") == []


def test_cli_has_no_dynamic_command_or_flag() -> None:
    parser = build_parser()
    subparser_actions = [
        action
        for action in parser._actions
        if isinstance(action, argparse._SubParsersAction)
    ]
    assert len(subparser_actions) == 1
    choices = subparser_actions[0].choices
    assert set(choices) == {
        "tree",
        "scan",
        "review",
        "interactive",
        "check",
        "lint",
        "typecheck",
        "tester",
        "diff",
        "apply",
        "rules",
    }

    for parser_action in parser._actions:
        for option in parser_action.option_strings:
            assert "dynamic" not in option.lower()

    for name, subparser in choices.items():
        for action in subparser._actions:
            for option in action.option_strings:
                assert "dynamic" not in option.lower(), (name, option)


def test_normal_cli_dependency_does_not_reference_isolation() -> None:
    cli_path = Path(coshift.__file__).parent / "cli.py"
    tree = _parse(cli_path)
    for module, level in _imports(tree):
        if not level:
            assert module != _ISOLATION_PACKAGE
            assert not module.startswith(f"{_ISOLATION_PACKAGE}.")
    source = cli_path.read_text(encoding="utf-8")
    assert "DynamicVerificationGate" not in source
    assert "NullIsolationBackend" not in source


def test_qualified_rules_are_promoted() -> None:
    qualified = {
        RuleID.LOOP_TO_COMP,
        RuleID.LIST_TO_SET_IN,
        RuleID.SET_COMP,
        RuleID.DICT_COMP,
        RuleID.ANY_ALL_LOOP,
    }
    for rule_id in qualified:
        spec = next(
            spec for spec in iter_rule_specs() if spec.rule_id is rule_id
        )
        assert spec.maturity is RuleMaturity.STABLE
        assert spec.default_enabled is True

        decision = RulePolicy.default().evaluate_rule(rule_id)
        assert decision.allowed is True
        assert decision.status is PolicyStatus.ALLOWED


def test_remaining_rules_remain_quarantined() -> None:
    qualified = {
        RuleID.LOOP_TO_COMP,
        RuleID.LIST_TO_SET_IN,
        RuleID.SET_COMP,
        RuleID.DICT_COMP,
        RuleID.ANY_ALL_LOOP,
    }
    specs = iter_rule_specs()
    assert len(specs) == 7
    policy = RulePolicy.default()
    for spec in specs:
        if spec.rule_id in qualified:
            continue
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
    evidence = issue_test_evidence(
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
    evidence = issue_test_evidence(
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
