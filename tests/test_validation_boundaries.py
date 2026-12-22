"""Architectural boundary tests for the validation subsystem.

Subprocess execution is isolated to ``coshift/validation/runner.py``.
Top-level core modules remain free of execution imports, validation code does
not import the optimization engine, CLI, or isolation subsystem, and
importing non-runner validation modules must not eagerly load ``subprocess``.
"""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

import coshift

_PACKAGE_NAME = coshift.__name__
_PACKAGE_ROOT = Path(coshift.__file__).parent
_CORE_FILES = sorted(_PACKAGE_ROOT.glob("*.py"))
_VALIDATION_ROOT = _PACKAGE_ROOT / "validation"
_VALIDATION_FILES = sorted(_VALIDATION_ROOT.rglob("*.py"))
_ISOLATION_FILES = sorted((_PACKAGE_ROOT / "isolation").rglob("*.py"))
_ALL_PACKAGE_FILES = sorted(_PACKAGE_ROOT.rglob("*.py"))
_VALIDATION_PACKAGE = f"{_PACKAGE_NAME}.validation"
_DISCOVERY_MODULE = f"{_PACKAGE_NAME}.discovery"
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
_FORBIDDEN_DYNAMIC_LOOKUPS = (
    _FORBIDDEN_CALL_NAMES
    | _FORBIDDEN_ATTRIBUTE_CALLS
    | {"Popen", "run", "call", "check_call", "check_output", "import_module"}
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


def _relative(path: Path) -> str:
    return path.relative_to(_PACKAGE_ROOT).as_posix()


def _is_validation_module(module: str) -> bool:
    return module == _VALIDATION_PACKAGE or module.startswith(
        f"{_VALIDATION_PACKAGE}."
    )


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


def _scan_tree(
    tree: ast.Module,
    filename: str,
    *,
    allow_subprocess: bool = False,
) -> list[str]:
    """Find direct, aliased, and obvious dynamic execution primitives.

    This is intentionally AST-only.  It cannot prove the absence of names
    assembled entirely at runtime through arbitrary reflection.
    """
    violations: list[str] = []
    aliases: dict[str, str] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_module = alias.name.split(".", 1)[0]
                if root_module in _EXECUTION_MODULES and not (
                    root_module == "subprocess" and allow_subprocess
                ):
                    violations.append(
                        f"{filename}:{node.lineno}: imports prohibited module "
                        f"{alias.name}"
                    )
                if root_module in _DYNAMIC_LOADER_MODULES:
                    violations.append(
                        f"{filename}:{node.lineno}: imports dynamic loader "
                        f"{alias.name}"
                    )
                bound_name = alias.asname or root_module
                aliases[bound_name] = alias.name
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            root_module = module.split(".", 1)[0]
            if node.level == 0 and root_module in _EXECUTION_MODULES and not (
                root_module == "subprocess" and allow_subprocess
            ):
                violations.append(
                    f"{filename}:{node.lineno}: imports from prohibited module "
                    f"{module}"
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

        for keyword in node.keywords:
            if keyword.arg != "shell":
                continue
            if not (
                isinstance(keyword.value, ast.Constant)
                and keyword.value.value is False
            ):
                violations.append(f"{filename}:{node.lineno}: shell keyword is not False")

        qualified = _qualified_name(node.func, aliases)
        if not qualified:
            continue
        root_module = qualified.split(".", 1)[0]
        final_name = qualified.rsplit(".", 1)[-1]
        if final_name in _FORBIDDEN_CALL_NAMES or qualified in _FORBIDDEN_CALL_NAMES:
            violations.append(f"{filename}:{node.lineno}: calls {qualified}")
        if final_name in _FORBIDDEN_ATTRIBUTE_CALLS:
            violations.append(
                f"{filename}:{node.lineno}: calls execution attribute {qualified}"
            )
        if root_module in _EXECUTION_MODULES:
            if not (
                root_module == "subprocess"
                and allow_subprocess
                and final_name == "Popen"
            ):
                violations.append(
                    f"{filename}:{node.lineno}: calls into prohibited module "
                    f"{qualified}"
                )
        if root_module in _DYNAMIC_LOADER_MODULES or "importlib" in qualified:
            violations.append(
                f"{filename}:{node.lineno}: dynamic import call {qualified}"
            )
        if final_name in _DYNAMIC_ATTRIBUTE_LOOKUPS:
            for argument in node.args[1:2]:
                looked_up = _constant_string(argument)
                if looked_up in _FORBIDDEN_DYNAMIC_LOOKUPS:
                    violations.append(
                        f"{filename}:{node.lineno}: dynamic lookup of execution "
                        f"primitive {looked_up!r}"
                    )
    return violations


def _scan_source(
    source: str,
    filename: str = "<memory>",
    *,
    allow_subprocess: bool = False,
) -> list[str]:
    return _scan_tree(
        ast.parse(source, filename=filename),
        filename,
        allow_subprocess=allow_subprocess,
    )


def _scan_file(path: Path) -> list[str]:
    relative = _relative(path)
    return _scan_tree(
        _parse(path),
        relative,
        allow_subprocess=relative == "validation/runner.py",
    )


def test_validation_foundation_modules_exist() -> None:
    relative_paths = {_relative(path) for path in _VALIDATION_FILES}

    assert "validation/models.py" in relative_paths
    assert "validation/tools.py" in relative_paths
    assert "validation/runner.py" in relative_paths
    assert "validation/engine.py" in relative_paths
    assert "validation/reporting.py" in relative_paths


def test_reporting_module_has_strict_import_boundary() -> None:
    reporting = _VALIDATION_ROOT / "reporting.py"
    assert reporting.exists()
    modules = {
        module
        for module, level in _imports(_parse(reporting))
        if not level
    }

    assert "subprocess" not in modules
    assert "ctypes" not in modules
    assert "multiprocessing" not in modules
    assert "coshift.validation.runner" not in modules
    for module in modules:
        if module.startswith("coshift."):
            assert (
                module.startswith("coshift.validation.")
                or module == _DISCOVERY_MODULE
            ), f"reporting.py imports forbidden module {module}"
        else:
            root_module = module.split(".", 1)[0]
            assert root_module in sys.stdlib_module_names, (
                f"reporting.py imports non-stdlib module {module}"
            )


def test_runner_may_import_subprocess_but_not_ctypes_or_multiprocessing() -> None:
    runner_tree = _parse(_VALIDATION_ROOT / "runner.py")
    roots = {
        module.split(".", 1)[0]
        for module, level in _imports(runner_tree)
        if not level
    }

    assert "subprocess" in roots
    assert "ctypes" not in roots
    assert "multiprocessing" not in roots


def test_subprocess_imports_only_in_validation_runner() -> None:
    violations: list[str] = []
    runner_imports_subprocess = False

    for path in _ALL_PACKAGE_FILES:
        for module, level in _imports(_parse(path)):
            if level:
                continue
            if module.split(".", 1)[0] != "subprocess":
                continue
            if _relative(path) == "validation/runner.py":
                runner_imports_subprocess = True
            else:
                violations.append(f"{_relative(path)}: imports {module}")

    assert violations == []
    assert runner_imports_subprocess is True


def test_validation_non_runner_files_do_not_import_execution_modules() -> None:
    violations: list[str] = []
    for path in _VALIDATION_FILES:
        if _relative(path) == "validation/runner.py":
            continue
        for module, level in _imports(_parse(path)):
            if level:
                continue
            root_module = module.split(".", 1)[0]
            if root_module in _EXECUTION_MODULES:
                violations.append(f"{_relative(path)}: imports {module}")

    assert violations == []


def test_validation_package_does_not_import_optimization_or_isolation() -> None:
    allowed_roots = set(sys.stdlib_module_names) | {"coshift"}
    violations: list[str] = []

    for path in _VALIDATION_FILES:
        for module, level in _imports(_parse(path)):
            if level:
                continue
            root_module = module.split(".", 1)[0]
            if root_module not in allowed_roots:
                violations.append(f"{_relative(path)}: imports {module}")
                continue
            if root_module != "coshift":
                continue
            allowed = (
                _is_validation_module(module)
                or module == _DISCOVERY_MODULE
                or module.startswith(f"{_DISCOVERY_MODULE}.")
            )
            if not allowed:
                violations.append(f"{_relative(path)}: imports {module}")

    assert violations == []


def test_core_modules_do_not_import_validation_or_execution_modules() -> None:
    violations: list[str] = []
    for path in _CORE_FILES:
        for module, level in _imports(_parse(path)):
            if level:
                continue
            if module.split(".", 1)[0] in _EXECUTION_MODULES:
                violations.append(f"{path.name}: imports {module}")
            if path.name != "cli.py" and _is_validation_module(module):
                violations.append(f"{path.name}: imports {module}")

    assert violations == []


def test_isolation_package_does_not_import_validation() -> None:
    violations: list[str] = []
    for path in _ISOLATION_FILES:
        for module, level in _imports(_parse(path)):
            if level:
                continue
            if module == "coshift" or _is_validation_module(module):
                violations.append(f"{_relative(path)}: imports {module}")

    assert violations == []


def test_validation_scanner_reports_no_violations() -> None:
    violations: list[str] = []
    for path in _VALIDATION_FILES:
        violations.extend(_scan_file(path))

    assert violations == []


def test_validation_runner_popen_uses_shell_false() -> None:
    tree = _parse(_VALIDATION_ROOT / "runner.py")
    popen_calls: list[ast.Call] = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if (isinstance(func, ast.Attribute) and func.attr == "Popen") or (
            isinstance(func, ast.Name) and func.id == "Popen"
        ):
            popen_calls.append(node)

    assert popen_calls
    for call in popen_calls:
        shell_keywords = [
            keyword for keyword in call.keywords if keyword.arg == "shell"
        ]
        assert len(shell_keywords) == 1
        value = shell_keywords[0].value
        assert isinstance(value, ast.Constant)
        assert value.value is False


def test_boundary_scanner_detects_synthetic_bypass() -> None:
    synthetic_bypass = """
import os
import runpy
import ctypes as ct
import subprocess as sp
import importlib
from os import system as shell
from importlib import import_module as load
loader = __import__("subprocess")
sp.Popen(["cmd"], shell=True)
ct.windll.kernel32.CreateProcessW(None, None, None, None, False, 0, None, None, None, None)
importlib.import_module("multiprocessing")
runpy.run_module("subprocess")
load("subprocess")
shell("whoami")
opener = getattr(__import__("os"), "sys" + "tem")
"""
    violations = _scan_source(synthetic_bypass, "<synthetic-bypass>")
    rendered = "\n".join(violations)

    assert violations
    assert "prohibited module subprocess" in rendered
    assert "prohibited module ctypes" in rendered
    assert "dynamic loader importlib" in rendered
    assert "dynamic loader runpy" in rendered
    assert "imports execution primitive os.system" in rendered
    assert "calls __import__" in rendered
    assert "shell keyword is not False" in rendered
    assert "CreateProcessW" in rendered
    assert "dynamic import call importlib.import_module" in rendered
    assert "dynamic lookup of execution primitive 'system'" in rendered


def test_boundary_scanner_allows_runner_subprocess_only() -> None:
    allowed = """
import subprocess
def launch(argv):
    return subprocess.Popen(argv, shell=False)
"""
    assert _scan_source(allowed, "<runner>", allow_subprocess=True) == []

    forbidden = """
import subprocess
import ctypes
subprocess.Popen(["cmd"], shell=True)
"""
    violations = _scan_source(forbidden, "<runner>", allow_subprocess=True)
    rendered = "\n".join(violations)
    assert "prohibited module ctypes" in rendered
    assert "shell keyword is not False" in rendered


def test_validation_package_exports_exclude_raw_run_process() -> None:
    import coshift.validation as validation

    assert "run_process" not in validation.__all__
    assert not hasattr(validation, "run_process")
    assert "run_tool" in validation.__all__
    assert callable(validation.run_tool)


def test_non_runner_imports_do_not_load_runner_or_subprocess() -> None:
    for module_name in (
        "coshift.validation.models",
        "coshift.validation.tools",
        "coshift.validation.engine",
        "coshift.validation.reporting",
        "coshift.validation",
    ):
        probe = (
            "import sys\n"
            f"import {module_name}\n"
            "loaded = [name for name in "
            "('subprocess', 'coshift.validation.runner') if name in sys.modules]\n"
            "if loaded:\n"
            "    print(','.join(loaded))\n"
            "    raise SystemExit(1)\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", probe],
            cwd=_PACKAGE_ROOT.parent,
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, (
            f"{module_name} loaded forbidden modules: {result.stdout}"
            f"{result.stderr}"
        )
