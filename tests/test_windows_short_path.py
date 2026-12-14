"""Windows 8.3 short-path regression tests for Apply and the writer.

These tests exercise the confirmed defect where a single-file Apply requested
through a Windows short path (for example ``C:\\Users\\MYLAPY~1\\...``) failed
with "Destination is outside the trusted root" even though the destination and
the canonical trusted root named the same file.
"""

from __future__ import annotations

import argparse
import ctypes
import os
from pathlib import Path

import pytest

import coshift.cli as cli
import coshift.writer as writer

SOURCE = "result = []\nfor x in (1, 2, 3):\n    result.append(x * 2)\n"
TRANSFORMED = "result = [x * 2 for x in (1, 2, 3)]\n"

pytestmark = pytest.mark.skipif(
    os.name != "nt", reason="Windows 8.3 short paths are Windows-specific"
)


def _short_path(path: Path) -> Path | None:
    """Return the Windows 8.3 short form of ``path``, or ``None``."""
    get_short_path = ctypes.windll.kernel32.GetShortPathNameW
    length = int(get_short_path(str(path), None, 0))
    if length == 0:
        return None
    buffer = ctypes.create_unicode_buffer(length)
    written = int(get_short_path(str(path), buffer, length))
    if written == 0:
        return None
    return Path(buffer.value)


def _short_project(tmp_path: Path) -> tuple[Path, Path]:
    """Create a project with a long directory name and return (root, short source).

    The directory name contains a space and exceeds 8.3 limits so that NTFS
    assigns a distinct short name.  The test skips when the volume does not
    generate 8.3 aliases.
    """
    root = tmp_path / "Long Project Directory"
    root.mkdir()
    source = root / "main.py"
    source.write_text(SOURCE, encoding="utf-8")

    short_source = _short_path(source)
    if short_source is None or os.path.normcase(os.fspath(short_source)) == (
        os.path.normcase(os.fspath(source))
    ):
        pytest.skip("8.3 short names are unavailable on this volume")

    assert short_source.resolve(strict=True) == source.resolve(strict=True)
    return root, short_source


def _apply_args(path: Path, *, backup: bool = False) -> argparse.Namespace:
    return argparse.Namespace(
        path=str(path),
        dry_run=False,
        backup=backup,
        enable_rule=[],
        color=False,
    )


class TestShortPathWriter:
    def test_short_destination_is_contained_by_canonical_root(
        self, tmp_path: Path
    ) -> None:
        root, short_source = _short_project(tmp_path)

        relative = writer.trusted_relative_path(root, short_source)

        assert relative == Path("main.py")

    def test_short_destination_write_updates_intended_file(
        self, tmp_path: Path
    ) -> None:
        root, short_source = _short_project(tmp_path)

        writer.write_atomic_text(short_source, TRANSFORMED, trusted_root=root)

        assert (root / "main.py").read_text(encoding="utf-8") == TRANSFORMED

    def test_out_of_root_destination_is_still_rejected(
        self, tmp_path: Path
    ) -> None:
        root, _ = _short_project(tmp_path)
        outside = tmp_path / "outside.py"
        outside.write_text(SOURCE, encoding="utf-8")

        with pytest.raises(OSError, match="outside the trusted root"):
            writer.write_atomic_text(outside, TRANSFORMED, trusted_root=root)

        assert outside.read_text(encoding="utf-8") == SOURCE
        with pytest.raises(OSError, match="outside the trusted root"):
            writer.trusted_relative_path(root, outside)


class TestShortPathApply:
    def test_single_file_apply_through_short_path(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        root, short_source = _short_project(tmp_path)
        monkeypatch.setattr(cli, "_read_response", lambda prompt: "y")

        exit_code = cli.cmd_apply(_apply_args(short_source))

        assert exit_code == 0
        assert (root / "main.py").read_text(encoding="utf-8") == TRANSFORMED
        assert not (root / ".kimiko").exists()

    def test_single_file_apply_with_backup_through_short_path(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        root, short_source = _short_project(tmp_path)
        monkeypatch.setattr(cli, "_read_response", lambda prompt: "y")

        exit_code = cli.cmd_apply(_apply_args(short_source, backup=True))

        assert exit_code == 0
        assert (root / "main.py").read_text(encoding="utf-8") == TRANSFORMED
        backup = root / ".kimiko" / "backups" / "main.py.bak"
        assert backup.read_text(encoding="utf-8") == SOURCE

    def test_long_path_single_file_apply_still_works(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        root, _ = _short_project(tmp_path)
        long_source = root / "main.py"
        monkeypatch.setattr(cli, "_read_response", lambda prompt: "y")

        exit_code = cli.cmd_apply(_apply_args(long_source))

        assert exit_code == 0
        assert long_source.read_text(encoding="utf-8") == TRANSFORMED

    def test_directory_apply_still_works(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        root, _ = _short_project(tmp_path)
        monkeypatch.setattr(cli, "_read_response", lambda prompt: "y")

        exit_code = cli.cmd_apply(_apply_args(root))

        assert exit_code == 0
        assert (root / "main.py").read_text(encoding="utf-8") == TRANSFORMED
