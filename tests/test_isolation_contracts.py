"""Adversarial tests for the M1.1 isolation contracts.

These tests construct invalid configurations and results directly.  They do not
start processes, create sandbox leases, or execute analyzed source.
"""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from coshift.isolation.contracts import (
    MAX_ARG_COUNT,
    MAX_HOST_INPUT_BYTES,
    MAX_INPUT_FILE_BYTES,
    MAX_INPUT_FILE_COUNT,
    MAX_MEMORY_BYTES,
    MAX_OUTPUT_BYTES,
    MAX_PROCESS_COUNT,
    MAX_STDIN_BYTES,
    MAX_TOTAL_INPUT_BYTES,
    MAX_WALL_SECONDS,
    BackendCapabilities,
    BackendKind,
    ExecutionLimits,
    ExecutionStatus,
    SandboxConfig,
    SandboxFileObservation,
    SandboxInputFile,
    SandboxResult,
    _read_regular_file,
    acquire_host_source_file,
    validate_host_source_path,
)
from coshift.isolation.errors import ContractValidationError, HostInputError


def _digest(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _config(**overrides: object) -> SandboxConfig:
    base = SandboxConfig(
        backend_id="test-backend",
        backend_version="1.0.0",
        image_digest=_digest("image"),
        runtime_digest=_digest("runtime"),
        argv=("python", "main.py"),
        run_id="run-1",
    )
    return replace(base, **overrides)


def _capabilities(**overrides: object) -> BackendCapabilities:
    base = BackendCapabilities(
        backend_id="test-backend",
        backend_version="1.0.0",
        kind=BackendKind.VM,
        available=True,
        filesystem_isolation=True,
        network_isolation=True,
        process_isolation=True,
        resource_limits=True,
        kernel_isolation=True,
        supports_attestation=True,
        attestation_digest=_digest("attestation"),
        probe_report_digest=_digest("probe"),
        capability_profile_digest=_digest("capabilities"),
    )
    return replace(base, **overrides)


def _result(**overrides: object) -> SandboxResult:
    stdout = b"ok\n"
    base = SandboxResult(
        status=ExecutionStatus.COMPLETED,
        exit_code=0,
        signal=None,
        stdout=stdout,
        stderr=b"",
        stdout_digest=hashlib.sha256(stdout).hexdigest(),
        stderr_digest=hashlib.sha256(b"").hexdigest(),
        truncated=False,
        timed_out=False,
        oom=False,
        cleanup_ok=True,
        backend_fingerprint=_digest("backend"),
        config_digest=_digest("config"),
        files=(),
        error="",
    )
    return replace(base, **overrides)


def test_valid_contracts_are_immutable() -> None:
    limits = ExecutionLimits()
    config = _config()
    assert limits.memory_bytes > 0
    assert config.network is False
    with pytest.raises(FrozenInstanceError):
        limits.cpu_seconds = 1  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        config.network = False  # type: ignore[misc]


@pytest.mark.parametrize(
    ("field_name", "value"),
    [
        ("wall_seconds", 0),
        ("wall_seconds", -1),
        ("wall_seconds", MAX_WALL_SECONDS + 1),
        ("wall_seconds", float("nan")),
        ("wall_seconds", float("inf")),
        ("cpu_seconds", 0),
        ("cpu_seconds", 31),
        ("cpu_seconds", True),
        ("memory_bytes", 0),
        ("memory_bytes", 1),
        ("memory_bytes", MAX_MEMORY_BYTES + 1),
        ("process_count", 0),
        ("process_count", MAX_PROCESS_COUNT + 1),
        ("file_size_bytes", 0),
        ("output_bytes", 0),
        ("open_files", 0),
        ("stack_bytes", 0),
    ],
)
def test_execution_limits_reject_invalid_values(field_name: str, value: object) -> None:
    with pytest.raises(ContractValidationError):
        ExecutionLimits(**{field_name: value})  # type: ignore[arg-type]


def test_execution_limits_accept_documented_maximums() -> None:
    limits = ExecutionLimits(
        wall_seconds=MAX_WALL_SECONDS,
        cpu_seconds=30,
        memory_bytes=MAX_MEMORY_BYTES,
        process_count=MAX_PROCESS_COUNT,
        file_size_bytes=64 * 1024 * 1024,
        output_bytes=MAX_OUTPUT_BYTES,
        open_files=256,
        stack_bytes=16 * 1024 * 1024,
    )
    limits.validate()


def test_config_rejects_network_access() -> None:
    with pytest.raises(ContractValidationError, match="network"):
        _config(network=True)


def test_config_rejects_disabled_no_new_privs() -> None:
    with pytest.raises(ContractValidationError, match="no_new_privs"):
        _config(no_new_privs=False)


def test_config_rejects_additional_capabilities() -> None:
    with pytest.raises(ContractValidationError, match="capabilities"):
        _config(capabilities=frozenset({"internetClient"}))


def test_config_requires_workspace_to_be_writable() -> None:
    with pytest.raises(ContractValidationError, match="workspace"):
        _config(writable_paths=("other",))


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "/etc/passwd",
        "\\Windows\\System32",
        "C:/Windows/System32",
        "C:\\Windows\\System32",
        "\\\\server\\share\\file",
        "../secret.py",
        "work/../../secret.py",
        "work//file.py",
        "./file.py",
        "work/./file.py",
        "work/",
        "work\\file.py",
        "CON",
        "work/AUX.txt",
        "work/COM1.log",
        "work/trailing.",
        "work/trailing ",
        "work/bad:name",
        "work/bad*name",
        "work/\x00name",
    ],
)
def test_input_file_rejects_unsafe_guest_paths(bad_path: str) -> None:
    with pytest.raises(ContractValidationError):
        SandboxInputFile(path=bad_path, content=b"x")


def test_input_file_accepts_relative_guest_path() -> None:
    input_file = SandboxInputFile(path="work/pkg/data.txt", content=b"hello")
    assert input_file.path == "work/pkg/data.txt"


def test_host_source_path_accepts_regular_file(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    source = root / "input.py"
    source.write_text("print('analysis only')\n", encoding="utf-8")
    assert validate_host_source_path("input.py", root=root) == source.resolve()


def test_host_source_path_rejects_outside_root(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("x", encoding="utf-8")
    with pytest.raises(ContractValidationError, match="escapes"):
        validate_host_source_path(outside, root=root)


def test_host_source_path_rejects_traversal(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / "sub").mkdir()
    (root / "input.py").write_text("x", encoding="utf-8")
    with pytest.raises(ContractValidationError, match="traversal|escapes"):
        validate_host_source_path("sub/../input.py", root=root)


def test_host_source_path_rejects_missing_file(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    with pytest.raises(ContractValidationError):
        validate_host_source_path("missing.py", root=root)


def test_host_source_path_rejects_directory(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / "directory").mkdir()
    with pytest.raises(ContractValidationError, match="regular file"):
        validate_host_source_path("directory", root=root)


def test_host_source_path_rejects_symlink(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    target = root / "target.py"
    target.write_text("x", encoding="utf-8")
    link = root / "link.py"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is unavailable on this host")
    with pytest.raises(ContractValidationError, match="symlink|reparse"):
        validate_host_source_path(link, root=root)


def test_host_source_path_rejects_reparse_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "root"
    root.mkdir()
    source = root / "input.py"
    source.write_text("x", encoding="utf-8")
    real_lstat = os.lstat
    target_key = os.path.normcase(os.path.abspath(source))
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

    def fake_lstat(path: object) -> object:
        key = os.path.normcase(os.path.abspath(os.fspath(path)))
        if key == target_key:
            return SimpleNamespace(
                st_mode=stat.S_IFREG | 0o644,
                st_file_attributes=reparse_flag,
            )
        return real_lstat(path)

    monkeypatch.setattr("coshift.isolation.contracts.os.lstat", fake_lstat)
    with pytest.raises(ContractValidationError, match="symlink|reparse"):
        validate_host_source_path(source, root=root)


def test_input_file_count_is_bounded() -> None:
    files = tuple(
        SandboxInputFile(path=f"work/file-{index}.txt", content=b"x")
        for index in range(MAX_INPUT_FILE_COUNT + 1)
    )
    with pytest.raises(ContractValidationError, match="input_files"):
        _config(input_files=files)


def test_individual_input_file_size_is_bounded() -> None:
    with pytest.raises(ContractValidationError, match="content"):
        SandboxInputFile(path="work/large.bin", content=b"x" * (MAX_INPUT_FILE_BYTES + 1))


def test_total_input_size_is_bounded() -> None:
    chunk = b"x" * (3 * 1024 * 1024)
    files = tuple(
        SandboxInputFile(path=f"work/large-{index}.bin", content=chunk)
        for index in range(3)
    )
    assert sum(len(item.content) for item in files) > MAX_TOTAL_INPUT_BYTES
    with pytest.raises(ContractValidationError, match="total input"):
        _config(input_files=files)


def test_stdin_size_is_bounded() -> None:
    with pytest.raises(ContractValidationError, match="stdin"):
        _config(stdin=b"x" * (MAX_STDIN_BYTES + 1))


def test_duplicate_input_paths_are_rejected() -> None:
    with pytest.raises(ContractValidationError, match="duplicate input"):
        _config(
            input_files=(
                SandboxInputFile(path="work/same.txt", content=b"a"),
                SandboxInputFile(path="work/same.txt", content=b"b"),
            )
        )


def test_input_file_mode_rejects_special_bits() -> None:
    with pytest.raises(ContractValidationError, match="mode"):
        SandboxInputFile(path="work/script.py", content=b"x", mode=0o4755)


@pytest.mark.parametrize(
    "bad_env",
    [
        (("AWS_SECRET_ACCESS_KEY", "secret"),),
        (("PYTHONPATH", "host/path"),),
        (("PYTHONHASHSEED", "0"), ("PYTHONHASHSEED", "1")),
        (("BAD-NAME", "value"),),
        (("TZ", "UTC\x00"),),
        # Control characters in values
        (("LANG", "en\x01US"),),
        (("LC_ALL", "en\x1fUS"),),
        (("TZ", "UTC\nEST"),),
        (("TZ", "UTC\r"),),
        (("TZ", "UTC\t"),),
        (("PYTHONHASHSEED", "0\x1f"),),
        # Empty variable name
        (("", "value"),),
        # Invalid variable name
        (("INVALID NAME", "value"),),
        (("1INVALID", "value"),),
    ],
)
def test_environment_rejects_unknown_or_malformed_entries(
    bad_env: tuple[tuple[str, str], ...],
) -> None:
    with pytest.raises(ContractValidationError):
        _config(env=bad_env)


def test_environment_does_not_inherit_host_environment() -> None:
    config = _config()
    assert config.env == ()
    assert all(name not in dict(config.env) for name in ("PATH", "HOME", "USER"))


@pytest.mark.parametrize("bad_argv", [(), ("python", "\x00bad"), ("",)])
def test_argv_rejects_malformed_values(bad_argv: tuple[str, ...]) -> None:
    with pytest.raises(ContractValidationError):
        _config(argv=bad_argv)


def test_argv_count_is_bounded() -> None:
    # Empty argv should be rejected
    with pytest.raises(ContractValidationError, match="argv"):
        _config(argv=())
    # One argument is valid
    _config(argv=("python",))
    # Maximum allowed count is accepted
    max_args = tuple(f"arg-{index}" for index in range(MAX_ARG_COUNT))
    _config(argv=max_args)
    # One argument beyond the limit is rejected
    too_many_args = tuple(f"arg-{index}" for index in range(MAX_ARG_COUNT + 1))
    with pytest.raises(ContractValidationError, match="argv"):
        _config(argv=too_many_args)


@pytest.mark.parametrize(
    "bad_backend_id", ["", "UPPER", "1bad", "bad/id", "bad id", "bad@id"]
)
def test_invalid_backend_identifiers_are_rejected(bad_backend_id: str) -> None:
    with pytest.raises(ContractValidationError, match="backend_id"):
        _config(backend_id=bad_backend_id)


@pytest.mark.parametrize("bad_version", ["", "/bad", "bad version", "bad\nversion"])
def test_invalid_backend_versions_are_rejected(bad_version: str) -> None:
    with pytest.raises(ContractValidationError, match="backend_version"):
        _config(backend_version=bad_version)


@pytest.mark.parametrize(
    "bad_digest",
    ["", "a" * 63, "a" * 65, "A" * 64, "g" * 64, " " + "a" * 64],
)
def test_malformed_digests_are_rejected(bad_digest: str) -> None:
    with pytest.raises(ContractValidationError, match="digest"):
        _config(image_digest=bad_digest)


def test_malformed_seccomp_digest_is_rejected() -> None:
    with pytest.raises(ContractValidationError, match="seccomp"):
        _config(seccomp_profile_digest="not-a-digest")


def test_capabilities_unavailable_requires_reason() -> None:
    with pytest.raises(ContractValidationError, match="unavailable_reason"):
        BackendCapabilities(
            backend_id="test-backend",
            backend_version="1.0.0",
            kind=BackendKind.NONE,
            available=False,
        )


def test_capabilities_available_requires_full_isolation() -> None:
    with pytest.raises(ContractValidationError, match="filesystem"):
        _capabilities(filesystem_isolation=False)


def test_capabilities_available_requires_profile_digest() -> None:
    with pytest.raises(ContractValidationError, match="capability_profile"):
        _capabilities(capability_profile_digest="")


def test_capabilities_available_rejects_reason() -> None:
    with pytest.raises(ContractValidationError, match="unavailable_reason"):
        _capabilities(unavailable_reason="contradiction")


def test_capabilities_attestation_digest_must_be_consistent() -> None:
    with pytest.raises(ContractValidationError, match="attestation"):
        _capabilities(attestation_digest="")
    with pytest.raises(ContractValidationError, match="attestation"):
        _capabilities(supports_attestation=False, attestation_digest=_digest("a"))


def test_valid_completed_result() -> None:
    result = _result()
    assert result.status is ExecutionStatus.COMPLETED
    assert result.cleanup_ok is True


def test_result_rejects_digest_mismatch() -> None:
    with pytest.raises(ContractValidationError, match="stdout_digest"):
        _result(stdout_digest=_digest("wrong"))


def test_result_rejects_inconsistent_status_flags() -> None:
    with pytest.raises(
        ContractValidationError, match="failure flags|truncated|OUTPUT_LIMIT"
    ):
        _result(truncated=True)
    with pytest.raises(
        ContractValidationError, match="failure flags|timed_out|TIMEOUT"
    ):
        _result(timed_out=True)
    with pytest.raises(ContractValidationError, match="failure flags|oom|OOM"):
        _result(oom=True)
    with pytest.raises(ContractValidationError, match="cleanup"):
        _result(cleanup_ok=False)
    with pytest.raises(ContractValidationError, match="error"):
        _result(error="contradiction")


def test_result_requires_exit_identity_for_completed_status() -> None:
    with pytest.raises(ContractValidationError, match="exit code or signal"):
        _result(exit_code=None, signal=None)
    with pytest.raises(ContractValidationError, match="both"):
        _result(exit_code=0, signal=9)


def test_failed_result_requires_error_and_matching_flag() -> None:
    with pytest.raises(ContractValidationError, match="error"):
        _result(status=ExecutionStatus.TIMEOUT, exit_code=None, error="")
    with pytest.raises(ContractValidationError, match="timed_out"):
        _result(status=ExecutionStatus.TIMEOUT, exit_code=None, error="timeout")
    with pytest.raises(ContractValidationError, match="oom"):
        _result(status=ExecutionStatus.OOM, exit_code=None, error="oom")
    with pytest.raises(ContractValidationError, match="cleanup"):
        _result(
            status=ExecutionStatus.CLEANUP_FAILED,
            exit_code=None,
            cleanup_ok=True,
            error="cleanup",
        )


def test_result_rejects_unsafe_file_observations() -> None:
    with pytest.raises(ContractValidationError):
        _result(
            files=(
                SandboxFileObservation(
                    path="work/../escape.py",
                    size_bytes=1,
                    digest=_digest("file"),
                ),
            )
        )
    with pytest.raises(ContractValidationError, match="duplicate"):
        observation = SandboxFileObservation(
            path="work/output.txt",
            size_bytes=1,
            digest=_digest("file"),
        )
        _result(files=(observation, observation))


def test_result_rejects_oversized_streams() -> None:
    with pytest.raises(ContractValidationError, match="stdout"):
        _result(stdout=b"x" * (4 * 1024 * 1024 + 1))


def test_result_rejects_invalid_status_type() -> None:
    with pytest.raises(ContractValidationError, match="status"):
        _result(status="completed")


def test_host_source_path_does_not_resolve_symlink_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "root"
    root.mkdir()
    source = root / "input.py"
    source.write_text("x", encoding="utf-8")
    with patch("coshift.isolation.contracts.os.lstat", wraps=os.lstat):
        assert validate_host_source_path(source, root=root) == source.resolve()


# --- Additional guest path validation tests ---

def test_sandbox_input_file_rejects_empty_path() -> None:
    """Empty string path is rejected."""
    with pytest.raises(ContractValidationError):
        SandboxInputFile(path="", content=b"x")


def test_sandbox_input_file_rejects_whitespace_only_path() -> None:
    """Whitespace-only path is rejected."""
    with pytest.raises(ContractValidationError):
        SandboxInputFile(path="   ", content=b"x")
    with pytest.raises(ContractValidationError):
        SandboxInputFile(path="\t\n", content=b"x")


def test_sandbox_input_file_rejects_parent_traversal() -> None:
    """Parent directory traversal is rejected."""
    with pytest.raises(ContractValidationError):
        SandboxInputFile(path="../escape.py", content=b"x")
    with pytest.raises(ContractValidationError):
        SandboxInputFile(path="work/../../escape.py", content=b"x")


def test_sandbox_input_file_rejects_backslash_traversal() -> None:
    """Backslash traversal is rejected."""
    with pytest.raises(ContractValidationError):
        SandboxInputFile(path="work\\..\\escape.py", content=b"x")


def test_sandbox_input_file_rejects_nul_character() -> None:
    """NUL character in path is rejected."""
    with pytest.raises(ContractValidationError):
        SandboxInputFile(path="work/\x00escape.py", content=b"x")


def test_sandbox_input_file_rejects_control_characters() -> None:
    """Control characters in path are rejected."""
    with pytest.raises(ContractValidationError):
        SandboxInputFile(path="work/\x01file.py", content=b"x")
    with pytest.raises(ContractValidationError):
        SandboxInputFile(path="work/\x1fdata.txt", content=b"x")


def test_sandbox_input_file_rejects_invalid_separators() -> None:
    """Invalid path separators are rejected."""
    with pytest.raises(ContractValidationError):
        SandboxInputFile(path="work\\file.py", content=b"x")
    with pytest.raises(ContractValidationError):
        SandboxInputFile(path="work\\sub\\file.py", content=b"x")


def test_sandbox_input_file_rejects_windows_reserved_names() -> None:
    """Windows reserved device names are rejected."""
    with pytest.raises(ContractValidationError):
        SandboxInputFile(path="CON", content=b"x")
    with pytest.raises(ContractValidationError):
        SandboxInputFile(path="work/AUX.txt", content=b"x")
    with pytest.raises(ContractValidationError):
        SandboxInputFile(path="work/COM1.log", content=b"x")


def test_sandbox_input_file_rejects_trailing_dots_and_spaces() -> None:
    """Trailing dots and spaces are rejected."""
    with pytest.raises(ContractValidationError):
        SandboxInputFile(path="work/trailing.", content=b"x")
    with pytest.raises(ContractValidationError):
        SandboxInputFile(path="work/trailing ", content=b"x")


def test_sandbox_input_file_rejects_workspace_escape() -> None:
    """Paths outside the fixed workspace are rejected."""
    with pytest.raises(ContractValidationError):
        SandboxInputFile(path="etc/passwd", content=b"x")
    with pytest.raises(ContractValidationError):
        SandboxInputFile(path="other/data.txt", content=b"x")
    with pytest.raises(ContractValidationError):
        SandboxInputFile(path="work/../other/data.txt", content=b"x")


def test_sandbox_file_observation_rejects_empty_path() -> None:
    """Empty string path is rejected for file observations."""
    with pytest.raises(ContractValidationError):
        SandboxFileObservation(path="", size_bytes=1, digest="a" * 64)


def test_sandbox_file_observation_rejects_workspace_escape() -> None:
    """File observations outside the fixed workspace are rejected."""
    with pytest.raises(ContractValidationError):
        SandboxFileObservation(path="../escape.py", size_bytes=1, digest="a" * 64)
    with pytest.raises(ContractValidationError):
        SandboxFileObservation(path="other/data.txt", size_bytes=1, digest="a" * 64)


def test_sandbox_config_rejects_workspace_escape() -> None:
    """Workspace outside the fixed guest workspace is rejected."""
    with pytest.raises(ContractValidationError):
        _config(workspace="other")
    with pytest.raises(ContractValidationError):
        _config(workspace="work/../other")


def test_sandbox_config_rejects_writable_paths_outside_workspace() -> None:
    """Writable paths outside the fixed guest workspace are rejected."""
    with pytest.raises(ContractValidationError):
        _config(writable_paths=("other",))
    with pytest.raises(ContractValidationError):
        _config(writable_paths=("work/../other",))
    with pytest.raises(ContractValidationError):
        _config(writable_paths=("other/data",))


# --- Host-input security regression tests ---

def test_acquire_host_source_file_rejects_symlink(tmp_path: Path) -> None:
    """Symlink in host input path is rejected."""
    if os.name != "posix":
        pytest.skip("atomic no-follow acquisition only available on POSIX")
    trust_root = Path(tmp_path) / "root"
    trust_root.mkdir()
    target = trust_root / "target.txt"
    target.write_text("content", encoding="utf-8")
    link = trust_root / "link.txt"
    link.symlink_to(target)
    with pytest.raises(HostInputError, match="symlink|reparse"):
        acquire_host_source_file("link.txt", root=trust_root)


def test_acquire_host_source_file_rejects_reparse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reparse point in host input path is rejected."""
    if os.name != "posix":
        pytest.skip("atomic no-follow acquisition only available on POSIX")
    root = Path(tmp_path) / "root"
    root.mkdir()
    source = root / "input.txt"
    source.write_text("content", encoding="utf-8")
    real_lstat = os.lstat
    target_key = os.path.normcase(os.path.abspath(source))
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

    def fake_lstat(path: object) -> object:
        key = os.path.normcase(os.path.abspath(os.fspath(path)))
        if key == target_key:
            return SimpleNamespace(
                st_mode=stat.S_IFREG | 0o644,
                st_file_attributes=reparse_flag,
            )
        return real_lstat(path)

    monkeypatch.setattr("coshift.isolation.contracts.os.lstat", fake_lstat)
    with pytest.raises(HostInputError, match="symlink|reparse"):
        acquire_host_source_file("input.txt", root=root)


def test_acquire_host_source_file_rejects_directory(tmp_path: Path) -> None:
    """Directory is rejected as host input."""
    if os.name != "posix":
        pytest.skip("atomic no-follow acquisition only available on POSIX")
    root = Path(tmp_path) / "root"
    root.mkdir()
    dir_path = root / "directory"
    dir_path.mkdir()
    with pytest.raises(HostInputError, match="not a regular file"):
        acquire_host_source_file("directory", root=root)


def test_acquire_host_source_file_rejects_oversized_file(tmp_path: Path) -> None:
    """Oversized file is rejected."""
    if os.name != "posix":
        pytest.skip("atomic no-follow acquisition only available on POSIX")
    root = Path(tmp_path) / "root"
    root.mkdir()
    source = root / "large.txt"
    source.write_bytes(b"x" * (MAX_HOST_INPUT_BYTES + 1))
    with pytest.raises(HostInputError, match="exceeds maximum"):
        acquire_host_source_file("large.txt", root=root)


def test_acquire_host_source_file_rejects_absolute_path(tmp_path: Path) -> None:
    """Absolute path is rejected."""
    if os.name != "posix":
        pytest.skip("atomic no-follow acquisition only available on POSIX")
    root = Path(tmp_path) / "root"
    root.mkdir()
    source = root / "input.txt"
    source.write_text("content", encoding="utf-8")
    with pytest.raises(HostInputError, match="relative"):
        acquire_host_source_file(os.path.abspath(source), root=root)


def test_acquire_host_source_file_rejects_path_traversal(tmp_path: Path) -> None:
    """Path traversal is rejected."""
    if os.name != "posix":
        pytest.skip("atomic no-follow acquisition only available on POSIX")
    root = Path(tmp_path) / "root"
    root.mkdir()
    (root / "sub").mkdir()
    source = root / "input.txt"
    source.write_text("content", encoding="utf-8")
    with pytest.raises(HostInputError):
        acquire_host_source_file("sub/../input.txt", root=root)


def test_acquire_host_source_file_digest_correctness(tmp_path: Path) -> None:
    """Acquired file digest matches content."""
    if os.name != "posix":
        pytest.skip("atomic no-follow acquisition only available on POSIX")
    root = Path(tmp_path) / "root"
    root.mkdir()
    source = root / "input.txt"
    content = b"test content for digest verification"
    source.write_bytes(content)
    acquired = acquire_host_source_file("input.txt", root=root)
    expected_digest = hashlib.sha256(content).hexdigest()
    assert acquired.digest == expected_digest
    assert acquired.content == content


def test_read_regular_file_rejects_symlink(tmp_path: Path) -> None:
    """_read_regular_file rejects symlinks."""
    if os.name != "posix":
        pytest.skip("atomic no-follow read only available on POSIX")
    root = Path(tmp_path) / "root"
    root.mkdir()
    target = root / "target.txt"
    target.write_text("content", encoding="utf-8")
    link = root / "link.txt"
    link.symlink_to(target)
    with pytest.raises(HostInputError, match="symlink|reparse"):
        _read_regular_file(link, max_bytes=1000)


def test_read_regular_file_rejects_directory(tmp_path: Path) -> None:
    """_read_regular_file rejects directories."""
    if os.name != "posix":
        pytest.skip("atomic no-follow read only available on POSIX")
    root = Path(tmp_path) / "root"
    root.mkdir()
    dir_path = root / "directory"
    dir_path.mkdir()
    with pytest.raises(HostInputError, match="not a regular file"):
        _read_regular_file(dir_path, max_bytes=1000)


def test_read_regular_file_rejects_oversized_file(tmp_path: Path) -> None:
    """_read_regular_file rejects oversized files."""
    if os.name != "posix":
        pytest.skip("atomic no-follow read only available on POSIX")
    root = Path(tmp_path) / "root"
    root.mkdir()
    source = root / "large.txt"
    source.write_bytes(b"x" * 10000)
    with pytest.raises(HostInputError, match="exceeds maximum"):
        _read_regular_file(source, max_bytes=1000)
