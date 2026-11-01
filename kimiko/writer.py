"""Filesystem read/write helpers for the CLI.

The apply path uses a temporary file in the destination directory, flushes and
fsyncs it, then atomically replaces the destination.  UTF-8 BOMs and file
permissions are preserved.  Symlinked destination files are rejected rather
than followed.  This is not a general filesystem sandbox or a defense against
a hostile process racing the replacement.
"""

from __future__ import annotations

import codecs
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class FileContent:
    """Decoded file text plus preservation metadata."""

    text: str
    encoding: str
    bom: bytes
    newline: str
    final_newline: bool
    mode: int


def read_text_file(path: Path) -> FileContent:
    """Read a UTF-8 Python source file without normalizing newlines."""
    data = path.read_bytes()
    bom = codecs.BOM_UTF8 if data.startswith(codecs.BOM_UTF8) else b""
    payload = data[len(bom):] if bom else data
    text = payload.decode("utf-8")
    if "\r\n" in text:
        newline = "\r\n"
    elif "\n" in text:
        newline = "\n"
    elif "\r" in text:
        newline = "\r"
    else:
        newline = "\n"
    return FileContent(
        text=text,
        encoding="utf-8",
        bom=bom,
        newline=newline,
        final_newline=text.endswith(("\n", "\r")),
        mode=path.stat().st_mode & 0o7777,
    )


def write_atomic_text(path: Path, text: str, metadata: FileContent | None = None) -> None:
    """Atomically replace ``path`` with UTF-8 text.

    The temporary file lives in the destination directory so ``os.replace`` is
    atomic on the same filesystem.  On any failure the temporary file is
    removed and the original destination is left untouched.
    """
    if path.is_symlink():
        raise OSError(f"Refusing to write through symlink: {path}")
    parent = path.parent
    if not parent.exists():
        raise OSError(f"Destination directory does not exist: {parent}")

    encoding = metadata.encoding if metadata is not None else "utf-8"
    if encoding not in ("utf-8", "utf-8-sig"):
        raise OSError(f"Unsupported destination encoding: {encoding}")
    bom = metadata.bom if metadata is not None else b""
    mode = metadata.mode if metadata is not None else (path.stat().st_mode & 0o7777)

    encoded = text.encode("utf-8")
    if bom and not encoded.startswith(bom):
        encoded = bom + encoded
    elif not bom and encoded.startswith(codecs.BOM_UTF8):
        # A source file read as utf-8 without BOM must not silently acquire one.
        encoded = encoded[len(codecs.BOM_UTF8):]

    fd = -1
    temporary_name: str | None = None
    try:
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".kimiko.tmp", dir=str(parent)
        )
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temporary_name, mode)
        except OSError:
            # Permission preservation is best-effort on platforms that do not
            # support POSIX mode bits; the write itself still must succeed.
            pass
        os.replace(temporary_name, path)
        temporary_name = None
    finally:
        if fd != -1:
            os.close(fd)
        if temporary_name is not None:
            try:
                os.unlink(temporary_name)
            except OSError:
                pass
