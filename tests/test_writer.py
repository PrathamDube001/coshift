"""Regression tests for atomic file replacement and preservation metadata."""

from __future__ import annotations

import codecs
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from kimiko.writer import read_text_file, write_atomic_text


class TestReadTextFile:
    def test_preserves_utf8_bom(self, tmp_path: Path):
        path = tmp_path / "bom.py"
        path.write_bytes(codecs.BOM_UTF8 + b"x = 1\r\n")

        content = read_text_file(path)

        assert content.text == "x = 1\r\n"
        assert content.bom == codecs.BOM_UTF8
        assert content.newline == "\r\n"
        assert content.final_newline is True

    def test_detects_crlf_and_missing_final_newline(self, tmp_path: Path):
        path = tmp_path / "crlf.py"
        path.write_bytes(b"x = 1\r\ny = 2")

        content = read_text_file(path)

        assert content.newline == "\r\n"
        assert content.final_newline is False

    def test_detects_lf_and_lone_cr(self, tmp_path: Path):
        lf = tmp_path / "lf.py"
        lf.write_bytes(b"x = 1\ny = 2\n")
        assert read_text_file(lf).newline == "\n"

        cr = tmp_path / "cr.py"
        cr.write_bytes(b"x = 1\ry = 2")
        assert read_text_file(cr).newline == "\r"

    def test_rejects_non_utf8(self, tmp_path: Path):
        path = tmp_path / "binary.py"
        path.write_bytes(b"\xff\xfe\x00\x00")
        with pytest.raises(UnicodeDecodeError):
            read_text_file(path)


class TestWriteAtomicText:
    def test_preserves_bom_and_newlines(self, tmp_path: Path):
        path = tmp_path / "sample.py"
        path.write_bytes(codecs.BOM_UTF8 + b"x = 1\r\n")
        metadata = read_text_file(path)

        write_atomic_text(path, "x = 2\r\n", metadata)

        raw = path.read_bytes()
        assert raw.startswith(codecs.BOM_UTF8)
        assert raw.endswith(b"x = 2\r\n")
        assert b"\r\n" in raw
        assert b"\n\n" not in raw

    def test_does_not_add_bom_when_original_had_none(self, tmp_path: Path):
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        write_atomic_text(path, "x = 2\n", metadata)

        assert not path.read_bytes().startswith(codecs.BOM_UTF8)

    def test_rejects_symlinked_destination(self, tmp_path: Path):
        target = tmp_path / "target.py"
        target.write_bytes(b"x = 1\n")
        link = tmp_path / "link.py"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            pytest.skip("symlink creation is not permitted on this platform")

        with pytest.raises(OSError, match="symlink"):
            write_atomic_text(link, "x = 2\n")

        assert target.read_bytes() == b"x = 1\n"
        assert link.read_bytes() == b"x = 1\n"

    def test_symlink_check_is_enforced_before_any_write(self, tmp_path: Path):
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        with patch.object(Path, "is_symlink", return_value=True):
            with pytest.raises(OSError, match="symlink"):
                write_atomic_text(path, "x = 2\n")
        assert path.read_bytes() == b"x = 1\n"

    def test_failed_replace_leaves_original_and_cleans_temporary(self, tmp_path: Path):
        path = tmp_path / "sample.py"
        original = b"x = 1\n"
        path.write_bytes(original)
        metadata = read_text_file(path)

        with patch("kimiko.writer.os.replace", side_effect=OSError("replace failed")):
            with pytest.raises(OSError, match="replace failed"):
                write_atomic_text(path, "x = 2\n", metadata)

        assert path.read_bytes() == original
        leftovers = list(tmp_path.glob("*.kimiko.tmp"))
        assert leftovers == []

    def test_missing_parent_rejected(self, tmp_path: Path):
        path = tmp_path / "missing" / "sample.py"
        with pytest.raises(OSError, match="directory"):
            write_atomic_text(path, "x = 1\n")

    def test_permission_bits_are_preserved_where_supported(self, tmp_path: Path):
        if os.name == "nt":
            pytest.skip("POSIX mode bits are not meaningful on Windows")
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        os.chmod(path, 0o640)
        metadata = read_text_file(path)

        write_atomic_text(path, "x = 2\n", metadata)

        assert (path.stat().st_mode & 0o777) == 0o640
