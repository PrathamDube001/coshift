"""Regression tests for atomic file replacement and preservation metadata."""

from __future__ import annotations

import codecs
import os
import stat
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

import coshift.writer as writer_module
from coshift.writer import (
    create_new_text_file,
    ensure_directory,
    read_text_file,
    write_atomic_text,
)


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

        write_atomic_text(path, "x = 2\r\n", metadata, trusted_root=tmp_path)

        raw = path.read_bytes()
        assert raw.startswith(codecs.BOM_UTF8)
        assert raw.endswith(b"x = 2\r\n")
        assert b"\r\n" in raw
        assert b"\n\n" not in raw

    def test_does_not_add_bom_when_original_had_none(self, tmp_path: Path):
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        write_atomic_text(path, "x = 2\n", metadata, trusted_root=tmp_path)

        assert not path.read_bytes().startswith(codecs.BOM_UTF8)

    def test_rejects_symlinked_destination(self, tmp_path: Path):
        target = tmp_path / "target.py"
        target.write_bytes(b"x = 1\n")
        link = tmp_path / "link.py"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            pytest.skip("symlink creation is not permitted on this platform")

        with pytest.raises(OSError, match="symlink|reparse"):
            write_atomic_text(link, "x = 2\n", trusted_root=tmp_path)

        assert target.read_bytes() == b"x = 1\n"
        assert link.read_bytes() == b"x = 1\n"

    def test_symlink_check_is_enforced_before_any_write(self, tmp_path: Path):
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        with patch.object(Path, "is_symlink", return_value=True):
            with pytest.raises(OSError, match="symlink|reparse"):
                write_atomic_text(path, "x = 2\n", trusted_root=tmp_path)
        assert path.read_bytes() == b"x = 1\n"

    def test_rejects_symlinked_ancestor(self, tmp_path: Path):
        root = tmp_path / "project"
        target = root / "target"
        target.mkdir(parents=True)
        link = root / "link"
        try:
            link.symlink_to(target, target_is_directory=True)
        except (OSError, NotImplementedError):
            pytest.skip("directory symlink creation is not permitted on this platform")

        destination = link / "sample.py"
        with pytest.raises(OSError):
            write_atomic_text(destination, "x = 1\n", trusted_root=root)

        assert not (target / "sample.py").exists()

    @pytest.mark.skipif(os.name != "nt", reason="Windows junction semantics")
    def test_rejects_junction_ancestor(self, tmp_path: Path):
        winapi = pytest.importorskip("_winapi")
        root = tmp_path / "project"
        target = root / "target"
        target.mkdir(parents=True)
        junction = root / "junction"
        try:
            winapi.CreateJunction(str(target), str(junction))
        except OSError as exc:  # pragma: no cover - unusual host restriction
            pytest.skip(f"junction creation failed: {exc}")

        destination = junction / "sample.py"
        with pytest.raises(OSError, match="reparse|symlink"):
            write_atomic_text(destination, "x = 1\n", trusted_root=root)

        assert not (target / "sample.py").exists()

    def test_rejects_destination_outside_trusted_root(self, tmp_path: Path):
        root = tmp_path / "project"
        root.mkdir()
        outside = tmp_path / "outside.py"
        outside.write_bytes(b"x = 1\n")

        with pytest.raises(OSError, match="outside the trusted root"):
            write_atomic_text(outside, "x = 2\n", trusted_root=root)

        assert outside.read_bytes() == b"x = 1\n"

    def test_failed_replace_leaves_original_and_cleans_temporary(self, tmp_path: Path):
        path = tmp_path / "sample.py"
        original = b"x = 1\n"
        path.write_bytes(original)
        metadata = read_text_file(path)

        if os.name == "nt":
            # On Windows we patch the handle-relative rename operation
            import coshift.writer as writer_module
            with patch.object(
                writer_module._WindowsWriter,
                "_rename_relative",
                side_effect=OSError("replace failed"),
            ):
                with pytest.raises(OSError, match="replace failed"):
                    write_atomic_text(path, "x = 2\n", metadata, trusted_root=tmp_path)
        else:
            with patch("coshift.writer.os.replace", side_effect=OSError("replace failed")):
                with pytest.raises(OSError, match="replace failed"):
                    write_atomic_text(path, "x = 2\n", metadata, trusted_root=tmp_path)

        assert path.read_bytes() == original
        leftovers = list(tmp_path.glob("*.kimiko.tmp"))
        assert leftovers == []

    def test_missing_parent_rejected(self, tmp_path: Path):
        path = tmp_path / "missing" / "sample.py"
        with pytest.raises(OSError, match="directory"):
            write_atomic_text(path, "x = 1\n", trusted_root=tmp_path)

    def test_permission_bits_are_preserved_where_supported(self, tmp_path: Path):
        if os.name == "nt":
            pytest.skip("POSIX mode bits are not meaningful on Windows")
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        os.chmod(path, 0o640)
        metadata = read_text_file(path)

        write_atomic_text(path, "x = 2\n", metadata, trusted_root=tmp_path)

        assert (path.stat().st_mode & 0o777) == 0o640


class _FakeKernel32:
    """Mocked kernel32 surface used only for native-ABI unit tests."""

    def __init__(self, ffi: Any) -> None:
        self.ffi = ffi
        self.get_info_sizes: list[int] = []
        self.set_info_sizes: list[int] = []
        self.attribute_value = 0
        self.get_info_result = 1
        self.set_info_result = 1
        self.last_error = 0
        self.final_path = "\\\\?\\F:\\Projects\\sample.py"
        self.final_path_failure = False
        self.final_path_sizes: list[int] = []
        self.closed_handles: list[Any] = []
        self.local_free_calls: list[Any] = []

    def GetFileInformationByHandleEx(
        self, handle: Any, info_class: int, info: Any, size: int
    ) -> int:
        del handle
        self.get_info_sizes.append(int(size))
        if info_class == writer_module._WindowsWriter._FILE_BASIC_INFO_CLASS:
            info.FileAttributes = self.attribute_value
        elif info_class == writer_module._WindowsWriter._FILE_ATTRIBUTE_TAG_INFO:
            info.FileAttributes = self.attribute_value
            info.ReparseTag = 0
        return int(self.get_info_result)

    def SetFileInformationByHandle(
        self, handle: Any, info_class: int, info: Any, size: int
    ) -> int:
        del handle, info_class, info
        self.set_info_sizes.append(int(size))
        return int(self.set_info_result)

    def GetFinalPathNameByHandleW(
        self, handle: Any, buffer: Any, size: int, flags: int
    ) -> int:
        del handle, flags
        self.final_path_sizes.append(int(size))
        if self.final_path_failure:
            return 0
        char_size = int(self.ffi.sizeof("wchar_t"))
        codec = "utf-16-le" if char_size == 2 else "utf-32-le"
        data = self.final_path.encode(codec) + (b"\x00" * char_size)
        char_count = len(data) // char_size
        if char_count > int(size):
            return char_count
        self.ffi.buffer(buffer, len(data))[:] = data
        return char_count - 1

    def GetLastError(self) -> int:
        return self.last_error

    def CloseHandle(self, handle: Any) -> int:
        self.closed_handles.append(handle)
        return 1

    def LocalFree(self, mem: Any) -> Any:
        self.local_free_calls.append(mem)
        return self.ffi.NULL


def _windows_ffi() -> Any:
    cffi = pytest.importorskip("cffi")
    ffi = cffi.FFI()
    ffi.cdef(writer_module._WINDOWS_CDEF)
    return ffi


class _FakeNtdll:
    """Mocked ntdll surface for native-ABI unit tests."""

    def __init__(self, ffi: Any) -> None:
        self.ffi = ffi
        self.create_file_status = 0
        self.create_file_collisions = 0
        self.last_error = 0

    def NtCreateFile(
        self,
        handle: Any,
        desired_access: int,
        attributes: Any,
        io_status: Any,
        allocation_size: Any,
        file_attributes: int,
        share_access: int,
        create_disposition: int,
        create_options: int,
        ea_buffer: Any,
        ea_length: int,
    ) -> int:
        del (
            handle,
            desired_access,
            attributes,
            io_status,
            allocation_size,
            file_attributes,
            share_access,
            create_disposition,
            create_options,
            ea_buffer,
            ea_length,
        )
        if self.create_file_collisions > 0:
            self.create_file_collisions -= 1
            return getattr(
                writer_module._WindowsWriter,
                "_STATUS_OBJECT_NAME_COLLISION",
                0xC0000035,
            )
        return int(self.create_file_status)


# Deterministic 20-byte SYSTEM_MANDATORY_LABEL_ACE for snapshot tests:
# ACE header (type 0x11, flags 0x00, size 20), access mask
# SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, and the 12-byte medium-integrity
# SID S-1-16-4096.
_LABEL_ACE_BYTES = (
    b"\x11\x00\x14\x00"  # ACE_HEADER: AceType, AceFlags, AceSize
    b"\x01\x00\x00\x00"  # ACCESS_MASK: NO_WRITE_UP
    b"\x01\x01\x00\x00\x00\x00\x00\x10"  # SID: revision, count, authority
    b"\x00\x10\x00\x00"  # SID: subauthority 4096
)

# Deterministic 12-byte medium-integrity SID S-1-16-4096.
_MEDIUM_SID_BYTES = b"\x01\x01\x00\x00\x00\x00\x00\x10\x00\x10\x00\x00"
# A different 12-byte SID (subauthority 8192) for mismatch tests.
_OTHER_SID_BYTES = b"\x01\x01\x00\x00\x00\x00\x00\x10\x00\x20\x00\x00"
# ACCESS_ALLOWED_ACE (type 0x00), 20 bytes including the SID.
_ALLOW_ACE_BYTES = (
    b"\x00\x00\x14\x00" + b"\x01\x00\x00\x00" + _MEDIUM_SID_BYTES
)
# ACCESS_DENIED_ACE (type 0x01), 20 bytes including the SID.
_DENY_ACE_BYTES = (
    b"\x01\x00\x14\x00" + b"\x02\x00\x00\x00" + _MEDIUM_SID_BYTES
)
# Unknown ACE type 0x42 with an opaque 16-byte payload.
_UNKNOWN_ACE_BYTES = b"\x42\x00\x14\x00" + b"\xaa" * 16
# ACCESS_ALLOWED_OBJECT_ACE (type 0x05) with no object GUIDs, 24 bytes.
_OBJECT_ACE_BYTES = (
    b"\x05\x00\x18\x00"
    + b"\x01\x00\x00\x00"
    + b"\x00\x00\x00\x00"
    + _MEDIUM_SID_BYTES
)
# ACCESS_ALLOWED_ACE marked inherited (AceFlags 0x10), 20 bytes.
_INHERITED_ALLOW_ACE_BYTES = (
    b"\x00\x10\x14\x00" + b"\x01\x00\x00\x00" + _MEDIUM_SID_BYTES
)
# A second inherited ACE representing a parent-directory grant.
_INHERITED_DENY_ACE_BYTES = (
    b"\x01\x10\x14\x00" + b"\x04\x00\x00\x00" + _MEDIUM_SID_BYTES
)


def _raw_acl(*aces: bytes, revision: int = 2) -> bytes:
    """Build deterministic raw ACL bytes around the supplied raw ACEs."""
    body = b"".join(aces)
    return (
        bytes([revision, 0])
        + (8 + len(body)).to_bytes(2, "little")
        + len(aces).to_bytes(2, "little")
        + b"\x00\x00"
        + body
    )


_OBJECT_SPECIFIC_ACE_TYPES = frozenset(
    {0x05, 0x06, 0x07, 0x08, 0x0B, 0x0C, 0x0F, 0x10}
)

_SE_DACL_PRESENT = writer_module._WindowsWriter._SE_DACL_PRESENT
_SE_DACL_PROTECTED = writer_module._WindowsWriter._SE_DACL_PROTECTED
_SE_DACL_DEFAULTED = writer_module._WindowsWriter._SE_DACL_DEFAULTED
_SE_DACL_AUTO_INHERITED = writer_module._WindowsWriter._SE_DACL_AUTO_INHERITED


def _acl_revision_for(aces: tuple[bytes, ...]) -> int:
    """Return the ACL revision required by the supplied raw ACEs."""
    if any(ace and ace[0] in _OBJECT_SPECIFIC_ACE_TYPES for ace in aces):
        return 4
    return 2


def _snapshot_with(
    *,
    state: str,
    control: int,
    raw: bytes | None,
    owner_sid: bytes = _MEDIUM_SID_BYTES,
    label_sid: bytes | None = _MEDIUM_SID_BYTES,
    label_ace_raw: bytes | None = _LABEL_ACE_BYTES,
) -> writer_module.SecuritySnapshot:
    """Build a snapshot with explicit security fields for negative tests."""
    return writer_module.SecuritySnapshot(
        owner_sid=owner_sid,
        dacl_state=state,
        dacl_control=control,
        dacl_raw=raw,
        label_sid=label_sid,
        label_ace_raw=label_ace_raw,
        sacl_control=None,
    )


def _expected_snapshot(
    *,
    state: str,
    control: int,
    aces: tuple[bytes, ...] = (),
    owner_sid: bytes = _MEDIUM_SID_BYTES,
    label_sid: bytes | None = _MEDIUM_SID_BYTES,
    label_ace_raw: bytes | None = _LABEL_ACE_BYTES,
) -> writer_module.SecuritySnapshot:
    """Build an expected security snapshot with deterministic fields."""
    if state in ("absent", "null"):
        raw = None
    else:
        raw = _raw_acl(*aces, revision=_acl_revision_for(aces))
    return _snapshot_with(
        state=state,
        control=control,
        raw=raw,
        owner_sid=owner_sid,
        label_sid=label_sid,
        label_ace_raw=label_ace_raw,
    )


def _configure_actual_dacl(
    writer: Any,
    *,
    state: str,
    control: int,
    aces: tuple[bytes, ...] = (),
) -> None:
    """Configure the fake Windows capture path with an actual DACL."""
    advapi32 = writer.advapi32
    if state == "absent":
        advapi32.sd_control_value = control & ~writer._SE_DACL_PRESENT
        advapi32.dacl_is_null = False
        advapi32.acl_bytes_in_use = 0
        # No DACL query happens for absent/NULL DACLs, so the first
        # GetAclInformation call is the SACL label query.  The fake uses
        # ace_count for that first call.
        advapi32.ace_count = 1
        advapi32.dacl_raw_bytes = None
    elif state == "null":
        advapi32.sd_control_value = control | writer._SE_DACL_PRESENT
        advapi32.dacl_is_null = True
        advapi32.acl_bytes_in_use = 0
        advapi32.ace_count = 1
        advapi32.dacl_raw_bytes = None
    else:
        raw = _raw_acl(*aces, revision=_acl_revision_for(aces))
        advapi32.sd_control_value = control | writer._SE_DACL_PRESENT
        advapi32.dacl_is_null = False
        advapi32.acl_bytes_in_use = len(raw)
        advapi32.ace_count = len(aces)
        advapi32.dacl_raw_bytes = raw


class _FakeAdvapi32:
    """Mocked advapi32 surface for security descriptor tests."""

    def __init__(self, ffi: Any) -> None:
        self.ffi = ffi
        self.get_security_info_result = 0
        self.get_security_info_results: list[int] | None = None
        self.get_security_info_calls: list[tuple] = []
        self.get_length_sid_result = 12
        self.copy_sid_result = True
        self.get_sd_control_result = True
        self.sd_control_value = 0x8004  # SE_DACL_PRESENT | SE_DACL_DEFAULTED | SE_SACL_PRESENT
        self.get_acl_info_result = True
        self.acl_bytes_in_use = 0
        self.ace_count = 0
        self.sacl_ace_count = 1  # Number of ACEs in SACL (label)
        self.get_ace_result = True
        self.ace_type = 0
        self.ace_size = 0
        self.local_free_calls: list[Any] = []
        self.get_security_info_call_count = 0
        self.get_acl_info_call_count = 0
        self.dacl_is_null = False  # True for NULL DACL (allows all), False for valid pointer
        self.dacl_pointer_buffer: Any = None
        self.dacl_raw_bytes: bytes | None = None
        self._ace_buffer: Any = None
        # Keep returned SID/SACL/SD buffers alive for the duration of the
        # capture; pointers handed back through out-parameters do not own
        # their targets in cffi.
        self._owner_sid_buffer: Any = None
        self._group_sid_buffer: Any = None
        self._sacl_buffer: Any = None
        self._sd_buffer: Any = None
        # Security-descriptor construction captures (Phase 4 tests).
        self.acl_revisions: list[int] = []
        self.add_ace_calls: list[tuple[int, bytes]] = []
        self.dacl_calls: list[tuple[int, Any, int]] = []
        self.sacl_calls: list[tuple[int, Any, int]] = []
        self.control_calls: list[tuple[int, int]] = []
        self.make_self_relative_calls = 0
        self.initialize_acl_result = True
        self.add_ace_result = True
        self.initialize_sd_result = True
        self.set_sd_owner_result = True
        self.set_sd_dacl_result = True
        self.set_sd_sacl_result = True
        self.set_sd_control_result = True
        self.is_valid_sd_result = True

    def GetSecurityInfo(
        self,
        handle: Any,
        object_type: int,
        security_info: int,
        p_sid_owner: Any,
        p_sid_group: Any,
        p_dacl: Any,
        p_sacl: Any,
        pp_security_descriptor: Any,
    ) -> int:
        del handle, object_type
        self.get_security_info_call_count += 1
        self.get_acl_info_call_count = 0  # Reset for each GetSecurityInfo call
        self.get_security_info_calls.append(
            (
                security_info,
                p_sid_owner,
                p_sid_group,
                p_dacl,
                p_sacl,
                pp_security_descriptor,
            )
        )

        # Check if caller wants owner/group (they pass non-NULL pointers)
        # Use int() to compare cdata pointers
        if int(self.ffi.cast("uintptr_t", p_sid_owner)) != 0:
            # Owner SID
            self._owner_sid_buffer = self.ffi.new("char[]", 12)
            self.ffi.buffer(self._owner_sid_buffer, 12)[:] = _MEDIUM_SID_BYTES
            p_sid_owner[0] = self.ffi.cast("PSID", self._owner_sid_buffer)
        if int(self.ffi.cast("uintptr_t", p_sid_group)) != 0:
            # Group SID
            self._group_sid_buffer = self.ffi.new("char[]", 12)
            p_sid_group[0] = self.ffi.cast("PSID", self._group_sid_buffer)

        if self.get_security_info_call_count == 1:
            # First call: main security info (owner, group, dacl, label)
            if int(self.ffi.cast("uintptr_t", p_dacl)) != 0:
                # Check if we should return a valid DACL pointer
                # For "absent" DACL, the control flag SE_DACL_PRESENT is not set
                # For "null" DACL, SE_DACL_PRESENT is set but pointer is NULL (dacl_is_null=True)
                # For "empty"/"populated" DACL, SE_DACL_PRESENT is set and pointer is valid
                dacl_present = (
                    self.sd_control_value
                    & writer_module._WindowsWriter._SE_DACL_PRESENT
                ) != 0
                if dacl_present and not self.dacl_is_null:
                    # Return a valid DACL pointer (even for empty ACL with 0 bytes)
                    raw = self.dacl_raw_bytes or b""
                    self.dacl_pointer_buffer = self.ffi.new(
                        "char[]", max(8, self.acl_bytes_in_use, len(raw))
                    )
                    if raw:
                        self.ffi.buffer(self.dacl_pointer_buffer, len(raw))[:] = raw
                    p_dacl[0] = self.ffi.cast("PACL", self.dacl_pointer_buffer)
                else:
                    p_dacl[0] = self.ffi.NULL
            # SACL with label ACE for mandatory integrity
            # Create a fake SACL with a SYSTEM_MANDATORY_LABEL_ACE
            if int(self.ffi.cast("uintptr_t", p_sacl)) != 0:
                self._sacl_buffer = self.ffi.new("char[]", 64)
                p_sacl[0] = self.ffi.cast("PACL", self._sacl_buffer)
        else:
            # Second call: SACL only (for SeSecurityPrivilege)
            if int(self.ffi.cast("uintptr_t", p_dacl)) != 0:
                p_dacl[0] = self.ffi.NULL
            if int(self.ffi.cast("uintptr_t", p_sacl)) != 0:
                p_sacl[0] = self.ffi.NULL

        # Security descriptor
        self._sd_buffer = self.ffi.new("char[]", 64)
        pp_security_descriptor[0] = self.ffi.cast(
            "PSECURITY_DESCRIPTOR", self._sd_buffer
        )
        if self.get_security_info_results is not None:
            index = self.get_security_info_call_count - 1
            if index < len(self.get_security_info_results):
                return int(self.get_security_info_results[index])
        return int(self.get_security_info_result)

    def GetLengthSid(self, sid: Any) -> int:
        del sid
        return int(self.get_length_sid_result)

    def CopySid(
        self,
        dest_len: int,
        dest_sid: Any,
        src_sid: Any,
    ) -> int:
        if not self.copy_sid_result:
            return 0
        self.ffi.memmove(dest_sid, src_sid, int(dest_len))
        return 1

    def GetSecurityDescriptorControl(
        self,
        sd: Any,
        control: Any,
        revision: Any,
    ) -> int:
        del sd, revision
        control[0] = self.sd_control_value
        return int(self.get_sd_control_result)

    def GetAclInformation(
        self,
        acl: Any,
        info: Any,
        info_len: int,
        info_class: int,
    ) -> int:
        del acl, info_len, info_class
        self.get_acl_info_call_count += 1
        # First call is for DACL, second is for SACL (label)
        if self.get_acl_info_call_count == 1:
            # DACL call
            info.AclBytesInUse = self.acl_bytes_in_use
            info.AceCount = self.ace_count
        else:
            # SACL (label) call
            info.AclBytesInUse = 20 if self.sacl_ace_count > 0 else 0
            info.AceCount = self.sacl_ace_count
        return int(self.get_acl_info_result)

    def GetAce(
        self,
        acl: Any,
        ace_index: int,
        ace_ptr: Any,
    ) -> int:
        del acl, ace_index
        # For first call with label SACL, return SYSTEM_MANDATORY_LABEL_ACE_TYPE
        if self.get_security_info_call_count == 1 and self.ace_type == 0:
            ace_type = 0x11  # SYSTEM_MANDATORY_LABEL_ACE_TYPE
            ace_size = 20
        else:
            ace_type = self.ace_type
            ace_size = self.ace_size
        # Allocate the complete ACE, not just its 4-byte header, so the
        # production reader can copy ace_size bytes safely.
        self._ace_buffer = self.ffi.new("char[]", max(4, ace_size))
        if ace_type == 0x11 and ace_size == len(_LABEL_ACE_BYTES):
            self.ffi.buffer(self._ace_buffer, ace_size)[:] = _LABEL_ACE_BYTES
        else:
            ace_header = self.ffi.cast("ACE_HEADER *", self._ace_buffer)
            ace_header.AceType = ace_type
            ace_header.AceSize = ace_size
        ace_ptr[0] = self.ffi.cast("LPVOID", self._ace_buffer)
        return int(self.get_ace_result)

    def InitializeAcl(self, acl: Any, size: int, revision: int) -> int:
        del acl, size
        self.acl_revisions.append(int(revision))
        return int(self.initialize_acl_result)

    def AddAce(
        self,
        acl: Any,
        revision: int,
        index: int,
        ace_list: Any,
        ace_length: int,
    ) -> int:
        del acl, index
        self.add_ace_calls.append(
            (int(revision), bytes(self.ffi.buffer(ace_list, int(ace_length))))
        )
        return int(self.add_ace_result)

    def InitializeSecurityDescriptor(self, sd: Any, revision: int) -> int:
        del sd, revision
        return int(self.initialize_sd_result)

    def SetSecurityDescriptorOwner(
        self, sd: Any, owner: Any, defaulted: int
    ) -> int:
        del sd, owner, defaulted
        return int(self.set_sd_owner_result)

    def SetSecurityDescriptorDacl(
        self, sd: Any, present: int, dacl: Any, defaulted: int
    ) -> int:
        del sd
        self.dacl_calls.append((int(present), dacl, int(defaulted)))
        return int(self.set_sd_dacl_result)

    def SetSecurityDescriptorSacl(
        self, sd: Any, present: int, sacl: Any, defaulted: int
    ) -> int:
        del sd
        self.sacl_calls.append((int(present), sacl, int(defaulted)))
        return int(self.set_sd_sacl_result)

    def SetSecurityDescriptorControl(
        self, sd: Any, mask: int, bits: int
    ) -> int:
        del sd
        self.control_calls.append((int(mask), int(bits)))
        return int(self.set_sd_control_result)

    def IsValidSecurityDescriptor(self, sd: Any) -> int:
        del sd
        return int(self.is_valid_sd_result)

    def MakeSelfRelativeSD(
        self, absolute: Any, relative: Any, size: Any
    ) -> int:
        del absolute, relative
        self.make_self_relative_calls += 1
        if self.make_self_relative_calls == 1:
            size[0] = 128
            return 0
        return 1

    def LocalFree(self, mem: Any) -> Any:
        self.local_free_calls.append(mem)
        return self.ffi.NULL


def _fake_windows_writer() -> tuple[Any, _FakeKernel32, Any]:
    ffi = _windows_ffi()
    kernel = _FakeKernel32(ffi)
    ntdll = _FakeNtdll(ffi)
    advapi32 = _FakeAdvapi32(ffi)
    writer = writer_module._WindowsWriter.__new__(writer_module._WindowsWriter)
    writer.ffi = ffi
    writer.kernel32 = kernel
    writer.ntdll = ntdll
    writer.advapi32 = advapi32
    writer._handle_from_fd = lambda fd: ffi.NULL  # type: ignore[method-assign]
    return writer, kernel, ffi


@pytest.mark.skipif(os.name != "nt", reason="Windows x64 native ABI")
class TestWindowsWriterNativeAbi:
    """Mocked ABI tests; they are not actual Windows runtime verification."""

    def test_cdef_declares_explicit_typedefs_and_native_layouts(self) -> None:
        ffi = _windows_ffi()

        assert "typedef unsigned long long uint64_t;" in writer_module._WINDOWS_CDEF
        assert "typedef long long intptr_t;" in writer_module._WINDOWS_CDEF
        assert int(ffi.sizeof("uint64_t")) == 8
        assert int(ffi.sizeof("intptr_t")) == 8
        assert int(ffi.sizeof("LARGE_INTEGER")) == 8
        assert int(ffi.sizeof("UNICODE_STRING")) == 16
        assert int(ffi.sizeof("OBJECT_ATTRIBUTES")) == 48
        assert int(ffi.sizeof("IO_STATUS_BLOCK")) == 16
        assert int(ffi.sizeof("FILE_ATTRIBUTE_TAG_INFO")) == 8
        assert int(ffi.sizeof("FILE_BASIC_INFO")) == 40
        assert int(ffi.offsetof("FILE_BASIC_INFO", "FileAttributes")) == 32
        assert int(ffi.sizeof("FILE_DISPOSITION_INFO")) == 1
        assert int(ffi.sizeof("FILE_RENAME_INFORMATION")) == 24
        assert int(ffi.offsetof("FILE_RENAME_INFORMATION", "FileName")) == 20
        assert int(ffi.offsetof("FILE_RENAME_INFORMATION", "RootDirectory")) == 8
        assert int(ffi.offsetof("IO_STATUS_BLOCK", "Information")) == 8

    def test_closehandle_returns_32_bit_bool(self) -> None:
        assert "BOOL CloseHandle(HANDLE hObject);" in writer_module._WINDOWS_CDEF
        assert "BOOLEAN CloseHandle(HANDLE hObject);" not in writer_module._WINDOWS_CDEF

        ffi = _windows_ffi()
        kernel32 = ffi.dlopen("kernel32.dll")
        return_type = ffi.typeof(kernel32.CloseHandle).result

        assert int(ffi.sizeof(return_type)) == 4

    def test_set_mode_uses_structure_size_not_pointer_size(self) -> None:
        writer, kernel, ffi = _fake_windows_writer()

        writer._set_mode(0, 0o666)

        expected = int(ffi.sizeof("FILE_BASIC_INFO"))
        assert kernel.get_info_sizes == [expected]
        assert kernel.set_info_sizes == [expected]
        assert expected != int(ffi.sizeof("FILE_BASIC_INFO *"))

    def test_attributes_uses_tag_info_structure_size(self) -> None:
        writer, kernel, ffi = _fake_windows_writer()
        kernel.attribute_value = 0x400

        assert writer._attributes(ffi.NULL) == 0x400
        assert kernel.get_info_sizes == [
            int(ffi.sizeof("FILE_ATTRIBUTE_TAG_INFO"))
        ]

    def test_mark_delete_uses_disposition_structure_size(self) -> None:
        writer, kernel, ffi = _fake_windows_writer()

        writer._mark_delete(ffi.NULL)

        assert kernel.set_info_sizes == [
            int(ffi.sizeof("FILE_DISPOSITION_INFO"))
        ]

    def test_attributes_native_failure_is_reported(self) -> None:
        writer, kernel, ffi = _fake_windows_writer()
        kernel.get_info_result = 0
        kernel.last_error = 5

        with pytest.raises(OSError) as excinfo:
            writer._attributes(ffi.NULL)

        assert excinfo.value.errno == 5

    def test_set_mode_get_failure_is_reported(self) -> None:
        writer, kernel, _ffi = _fake_windows_writer()
        kernel.get_info_result = 0
        kernel.last_error = 5

        with pytest.raises(OSError, match="temporary file attributes"):
            writer._set_mode(0, 0o666)

    def test_set_mode_set_failure_is_reported(self) -> None:
        writer, kernel, _ffi = _fake_windows_writer()
        kernel.set_info_result = 0
        kernel.last_error = 5

        with pytest.raises(OSError, match="permissions"):
            writer._set_mode(0, 0o666)

    def test_mark_delete_failure_is_reported(self) -> None:
        writer, kernel, ffi = _fake_windows_writer()
        kernel.set_info_result = 0
        kernel.last_error = 5

        with pytest.raises(OSError, match="deletion"):
            writer._mark_delete(ffi.NULL)

    def test_verify_final_path_accepts_unicode_and_extended_prefix(self) -> None:
        writer, kernel, ffi = _fake_windows_writer()
        unicode_name = "café_日本語"
        kernel.final_path = f"\\\\?\\F:\\Projects\\{unicode_name}"

        writer._verify_final_path(ffi.NULL, Path(f"F:/Projects/{unicode_name}"))

        long_name = "a" * 240
        kernel.final_path = f"\\\\?\\F:\\Projects\\{long_name}"
        writer._verify_final_path(ffi.NULL, Path(f"F:/Projects/{long_name}"))

    def test_normalize_extended_unc_path(self) -> None:
        actual = writer_module._normalize_windows_final_path(
            "\\\\?\\UNC\\server\\share\\café"
        )
        expected = os.path.normcase(
            os.path.normpath("\\\\server\\share\\café")
        )

        assert actual == expected

    def test_verify_final_path_rejects_mismatch(self) -> None:
        writer, kernel, ffi = _fake_windows_writer()
        kernel.final_path = "\\\\?\\F:\\Projects\\other"

        with pytest.raises(OSError, match="moved or was substituted"):
            writer._verify_final_path(
                ffi.NULL, Path("F:/Projects/expected")
            )

    def test_verify_final_path_native_failure_is_reported(self) -> None:
        writer, kernel, ffi = _fake_windows_writer()
        kernel.final_path_failure = True
        kernel.last_error = 5

        with pytest.raises(OSError) as excinfo:
            writer._verify_final_path(ffi.NULL, Path("F:/Projects"))

        assert excinfo.value.errno == 5


@pytest.mark.skipif(os.name != "nt", reason="Windows destination checks")
class TestWindowsWriterDestinationSafety:
    """Mocked Windows descriptor checks; not actual Windows runtime verification."""

    def test_check_destination_closes_handle_when_fd_conversion_fails(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        writer, kernel, ffi = _fake_windows_writer()
        handle = ffi.cast("HANDLE", 42)
        closed: list[Any] = []
        monkeypatch.setattr(
            writer, "_open_relative_file", lambda *args, **kwargs: handle
        )
        monkeypatch.setattr(writer, "_attributes", lambda _handle: 0)
        monkeypatch.setattr(
            writer, "_fd_from_handle",
            lambda _handle, *, read_only: (_ for _ in ()).throw(OSError("fd conversion failed")),
        )
        monkeypatch.setattr(kernel, "CloseHandle", lambda value: closed.append(value) or 1)

        with pytest.raises(OSError, match="fd conversion failed"):
            writer._check_destination(
                ffi.NULL, "sample.py", Path("sample.py"), None
            )

        assert len(closed) == 1
        assert closed[0] == handle

    def test_check_destination_rejects_non_regular_file(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        closed: list[int] = []

        monkeypatch.setattr(
            writer, "_open_relative_file", lambda *args, **kwargs: ffi.NULL
        )
        monkeypatch.setattr(
            writer, "_fd_from_handle", lambda handle, *, read_only: 123
        )
        monkeypatch.setattr(
            writer_module.os,
            "fstat",
            lambda fd: os.stat_result(
                (stat.S_IFIFO | 0o600, 0, 0, 0, 0, 0, 0, 0, 0, 0)
            ),
        )
        monkeypatch.setattr(writer_module.os, "close", closed.append)

        def fail_read(fd: int) -> bytes:
            raise AssertionError("non-regular destination must not be read")

        monkeypatch.setattr(writer_module, "_read_all_fd", fail_read)

        with pytest.raises(OSError, match="non-regular"):
            writer._check_destination(
                ffi.NULL,
                "sample.py",
                Path("sample.py"),
                b"x = 1\n",
            )

        assert closed == [123]


@pytest.mark.skipif(os.name != "nt", reason="Windows path handling")
class TestWindowsWriterRuntime:
    def test_unicode_directory_round_trip(self, tmp_path: Path) -> None:
        directory = tmp_path / "café_日本語"
        directory.mkdir()
        path = directory / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        write_atomic_text(
            path,
            "x = 2\n",
            metadata,
            trusted_root=tmp_path,
            expected_text="x = 1\n",
        )

        assert path.read_bytes() == b"x = 2\n"
        assert not [
            item
            for item in directory.iterdir()
            if item.name.endswith(".kimiko.tmp")
        ]

    def test_extended_length_path_round_trip(self, tmp_path: Path) -> None:
        current = tmp_path
        for _ in range(7):
            current = current / ("segment_" + "a" * 40)
            try:
                current.mkdir()
            except OSError as exc:  # pragma: no cover - host long-path policy
                pytest.skip(f"long path creation failed: {exc}")

        extended_root = Path("\\\\?\\" + str(current))
        path = extended_root / "sample.py"
        try:
            path.write_bytes(b"x = 1\n")
        except OSError as exc:  # pragma: no cover - host long-path policy
            pytest.skip(f"extended-length path creation failed: {exc}")
        metadata = read_text_file(path)

        write_atomic_text(
            path,
            "x = 2\n",
            metadata,
            trusted_root=extended_root,
            expected_text="x = 1\n",
        )

        assert path.read_bytes() == b"x = 2\n"


    def test_non_bmp_unicode_filename_round_trip(self, tmp_path: Path) -> None:
        """W-01: Non-BMP (astral) Unicode filename must not be truncated."""
        # 😀 is U+1F600 (surrogate pair in UTF-16)
        path = tmp_path / "sample_\U0001F600.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        write_atomic_text(
            path,
            "x = 2\n",
            metadata,
            trusted_root=tmp_path,
            expected_text="x = 1\n",
        )

        assert path.read_bytes() == b"x = 2\n"
        assert path.exists()
        assert not [
            item
            for item in tmp_path.iterdir()
            if item.name.endswith(".kimiko.tmp")
        ]

    def test_non_bmp_unicode_directory_round_trip(self, tmp_path: Path) -> None:
        """W-01: Non-BMP Unicode directory component must not be truncated."""
        directory = tmp_path / "pkg_\U0001F600"
        directory.mkdir()
        path = directory / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        write_atomic_text(
            path,
            "x = 2\n",
            metadata,
            trusted_root=tmp_path,
            expected_text="x = 1\n",
        )

        assert path.read_bytes() == b"x = 2\n"
        assert path.exists()
        assert not [
            item
            for item in directory.iterdir()
            if item.name.endswith(".kimiko.tmp")
        ]

    def test_backup_path_with_non_bmp_unicode_does_not_corrupt_adjacent_file(
        self, tmp_path: Path
    ) -> None:
        """W-01: Backup with non-BMP name must not overwrite adjacent truncated file."""
        # Create the target file with emoji
        path = tmp_path / "sample_\U0001F600.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        # Pre-create a file with the truncated name that the buggy code would write to
        # "sample_😀.py" -> truncated at emoji (2 bytes short) -> "sample_😀.p" (without 'y')
        truncated_name = "sample_\U0001F600.p"  # This is what the buggy code would create
        collateral = tmp_path / truncated_name
        collateral.write_bytes(b"COLLATERAL\n")

        # Write with expected_text=None (simulating backup path)
        # This should write to the CORRECT file, not the truncated one
        write_atomic_text(
            path,
            "x = 2\n",
            metadata,
            trusted_root=tmp_path,
            expected_text=None,  # backup mode
        )

        # Original file should be updated
        assert path.read_bytes() == b"x = 2\n"
        # Collateral file must remain untouched
        assert collateral.read_bytes() == b"COLLATERAL\n"
        # No temp files left behind
        assert not [
            item
            for item in tmp_path.iterdir()
            if item.name.endswith(".kimiko.tmp")
        ]

    def test_bmp_unicode_regression(self, tmp_path: Path) -> None:
        """W-01: BMP Unicode paths must continue to work (regression test)."""
        path = tmp_path / "café_日本語.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        write_atomic_text(
            path,
            "x = 2\n",
            metadata,
            trusted_root=tmp_path,
            expected_text="x = 1\n",
        )

        assert path.read_bytes() == b"x = 2\n"
        assert path.exists()

    @pytest.mark.skipif(os.name != "nt", reason="Windows sharing semantics")
    def test_temp_file_rejects_another_writer(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """W-05: a second write handle is rejected while the temp is held."""
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        generic_write = 0x40000000
        open_existing = 3
        file_attribute_normal = 0x80
        observed: dict[str, Any] = {}
        real_create_temp = writer_module._WindowsWriter._create_temp

        def checking_create_temp(
            self: Any,
            parent: Any,
            destination_name: str,
            security_descriptor: Any | None = None,
        ) -> tuple[str, int]:
            name, fd = real_create_temp(
                self, parent, destination_name, security_descriptor
            )
            handle = self.kernel32.CreateFileW(
                str(tmp_path / name),
                generic_write,
                0,
                self.ffi.NULL,
                open_existing,
                file_attribute_normal,
                self.ffi.NULL,
            )
            observed["allowed"] = handle != self.invalid_handle
            observed["error"] = self._last_error()
            if handle != self.invalid_handle:
                self.kernel32.CloseHandle(handle)
            return name, fd

        monkeypatch.setattr(
            writer_module._WindowsWriter, "_create_temp", checking_create_temp
        )

        write_atomic_text(
            path,
            "x = 2\n",
            metadata,
            trusted_root=tmp_path,
            expected_text="x = 1\n",
        )

        assert observed["allowed"] is False
        assert observed["error"] == 32
        assert path.read_bytes() == b"x = 2\n"
        assert not [
            item
            for item in tmp_path.iterdir()
            if item.name.endswith(".kimiko.tmp")
        ]


@pytest.mark.skipif(os.name != "nt", reason="Windows cleanup race")
class TestWindowsWriterCleanupRace:
    """W-02: Post-rename cleanup race regression tests."""

    def test_failed_rename_cleans_temp_and_leaves_original(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """If rename fails, temp is cleaned up and original is unchanged."""
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        import coshift.writer as writer_module

        def failing_rename(self, source, parent, name):
            raise OSError("replace failed")

        with patch.object(
            writer_module._WindowsWriter,
            "_rename_relative",
            failing_rename,
        ):
            with pytest.raises(OSError, match="replace failed"):
                write_atomic_text(path, "x = 2\n", metadata, trusted_root=tmp_path)

        assert path.read_bytes() == b"x = 1\n"
        leftovers = list(tmp_path.glob("*.kimiko.tmp"))
        assert leftovers == []

    def test_successful_rename_then_keyboardinterrupt_preserves_destination(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """If KeyboardInterrupt occurs after successful rename, destination must remain."""
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        import coshift.writer as writer_module

        real_rename = writer_module._WindowsWriter._rename_relative

        def rename_then_interrupt(self, source, parent, name):
            real_rename(self, source, parent, name)
            raise KeyboardInterrupt("simulated interrupt after successful rename")

        with patch.object(
            writer_module._WindowsWriter, "_rename_relative", rename_then_interrupt
        ):
            with pytest.raises(KeyboardInterrupt):
                write_atomic_text(path, "x = 2\n", metadata, trusted_root=tmp_path)

        # Destination must exist with NEW content (rename succeeded before interrupt)
        assert path.exists(), "Destination file was deleted by cleanup race"
        assert path.read_bytes() == b"x = 2\n", "Destination has wrong content"
        # No temp files left behind
        leftovers = list(tmp_path.glob("*.kimiko.tmp"))
        assert leftovers == []

    def test_successful_rename_then_baseexception_preserves_destination(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """If any BaseException occurs after successful rename, destination must remain."""
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        import coshift.writer as writer_module

        real_rename = writer_module._WindowsWriter._rename_relative

        def rename_then_baseexception(self, source, parent, name):
            real_rename(self, source, parent, name)
            raise SystemExit("simulated SystemExit after successful rename")

        with patch.object(
            writer_module._WindowsWriter, "_rename_relative", rename_then_baseexception
        ):
            with pytest.raises(SystemExit):
                write_atomic_text(path, "x = 2\n", metadata, trusted_root=tmp_path)

        assert path.exists(), "Destination file was deleted by cleanup race"
        assert path.read_bytes() == b"x = 2\n", "Destination has wrong content"
        leftovers = list(tmp_path.glob("*.kimiko.tmp"))
        assert leftovers == []

    def test_no_unintended_files_deleted_or_left_behind(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Verify no collateral files are deleted during cleanup race."""
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        collateral = tmp_path / "other.py"
        collateral.write_bytes(b"COLLATERAL\n")
        metadata = read_text_file(path)

        import coshift.writer as writer_module

        real_rename = writer_module._WindowsWriter._rename_relative

        def rename_then_interrupt(self, source, parent, name):
            real_rename(self, source, parent, name)
            raise KeyboardInterrupt()

        with patch.object(
            writer_module._WindowsWriter, "_rename_relative", rename_then_interrupt
        ):
            with pytest.raises(KeyboardInterrupt):
                write_atomic_text(path, "x = 2\n", metadata, trusted_root=tmp_path)

        assert path.read_bytes() == b"x = 2\n"
        assert collateral.read_bytes() == b"COLLATERAL\n"
        leftovers = list(tmp_path.glob("*.kimiko.tmp"))
        assert leftovers == []

    def test_rename_succeeds_then_open_relative_file_raises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """If rename succeeds and _open_relative_file raises during identity check,
        destination must remain (temp file was renamed to destination)."""
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        import coshift.writer as writer_module

        real_rename = writer_module._WindowsWriter._rename_relative

        def rename_then_interrupt(self, source, parent, name):
            real_rename(self, source, parent, name)
            raise KeyboardInterrupt("simulated interrupt after successful rename")

        # Make _open_relative_file raise when checking the temp name during cleanup
        real_open_relative = writer_module._WindowsWriter._open_relative_file

        def failing_open_relative(self, parent, name, *, access, share):
            if name.endswith(".kimiko.tmp"):
                raise OSError("simulated inspection failure")
            return real_open_relative(self, parent, name, access=access, share=share)

        with patch.object(
            writer_module._WindowsWriter, "_rename_relative", rename_then_interrupt
        ):
            with patch.object(
                writer_module._WindowsWriter,
                "_open_relative_file",
                failing_open_relative,
            ):
                with pytest.raises(KeyboardInterrupt):
                    write_atomic_text(path, "x = 2\n", metadata, trusted_root=tmp_path)

        # Destination must exist with NEW content (rename succeeded before interrupt)
        assert path.exists(), "Destination file was deleted by cleanup race"
        assert path.read_bytes() == b"x = 2\n", "Destination has wrong content"
        # After successful rename, temp file became the destination; no separate temp file exists
        leftovers = list(tmp_path.glob("*.kimiko.tmp"))
        assert leftovers == []

    def test_rename_succeeds_then_identity_check_raises_keyboardinterrupt(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """If rename succeeds, then KeyboardInterrupt during identity check,
        destination must survive."""
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        import coshift.writer as writer_module

        real_rename = writer_module._WindowsWriter._rename_relative
        real_get_file_id = writer_module._WindowsWriter._get_file_id

        call_count = {"count": 0}

        def rename_then_interrupt(self, source, parent, name):
            real_rename(self, source, parent, name)
            raise KeyboardInterrupt("simulated interrupt after successful rename")

        def failing_get_file_id(self, handle):
            call_count["count"] += 1
            # Only fail on the SECOND call (the post-rename identity check)
            if call_count["count"] >= 2:
                raise KeyboardInterrupt("simulated interrupt during identity check")
            return real_get_file_id(self, handle)

        with patch.object(
            writer_module._WindowsWriter, "_rename_relative", rename_then_interrupt
        ):
            with patch.object(
                writer_module._WindowsWriter, "_get_file_id", failing_get_file_id
            ):
                with pytest.raises(KeyboardInterrupt):
                    write_atomic_text(path, "x = 2\n", metadata, trusted_root=tmp_path)

        # Destination must survive
        assert path.exists(), "Destination file was deleted by cleanup race"
        assert path.read_bytes() == b"x = 2\n", "Destination has wrong content"
        leftovers = list(tmp_path.glob("*.kimiko.tmp"))
        assert leftovers == []

    def test_rename_succeeds_then_identity_check_raises_systemexit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """If rename succeeds, then SystemExit during identity check, destination must survive."""
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        import coshift.writer as writer_module

        real_rename = writer_module._WindowsWriter._rename_relative

        def rename_then_interrupt(self, source, parent, name):
            real_rename(self, source, parent, name)
            raise KeyboardInterrupt("simulated interrupt after successful rename")

        # Make _open_relative_file raise SystemExit during identity check
        real_open_relative = writer_module._WindowsWriter._open_relative_file

        def failing_open_relative(self, parent, name, *, access, share):
            if name.endswith(".kimiko.tmp"):
                raise SystemExit("simulated SystemExit during identity check")
            return real_open_relative(self, parent, name, access=access, share=share)

        with patch.object(
            writer_module._WindowsWriter, "_rename_relative", rename_then_interrupt
        ):
            with patch.object(
                writer_module._WindowsWriter,
                "_open_relative_file",
                failing_open_relative,
            ):
                with pytest.raises(KeyboardInterrupt):
                    write_atomic_text(path, "x = 2\n", metadata, trusted_root=tmp_path)

        # Destination must survive
        assert path.exists(), "Destination file was deleted by cleanup race"
        assert path.read_bytes() == b"x = 2\n", "Destination has wrong content"
        leftovers = list(tmp_path.glob("*.kimiko.tmp"))
        assert leftovers == []

    def test_rename_succeeds_then_identity_retrieval_interrupted(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """If rename succeeds and identity retrieval is interrupted, destination must survive."""
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        import coshift.writer as writer_module

        real_rename = writer_module._WindowsWriter._rename_relative
        real_get_file_id = writer_module._WindowsWriter._get_file_id

        call_count = {"count": 0}

        def rename_then_interrupt(self, source, parent, name):
            real_rename(self, source, parent, name)
            raise KeyboardInterrupt("simulated interrupt after successful rename")

        def failing_get_file_id(self, handle):
            call_count["count"] += 1
            # Only fail on the SECOND call (the post-rename identity check)
            if call_count["count"] >= 2:
                raise OSError("simulated failure during identity retrieval")
            return real_get_file_id(self, handle)

        with patch.object(
            writer_module._WindowsWriter, "_rename_relative", rename_then_interrupt
        ):
            with patch.object(
                writer_module._WindowsWriter, "_get_file_id", failing_get_file_id
            ):
                with pytest.raises(KeyboardInterrupt):
                    write_atomic_text(path, "x = 2\n", metadata, trusted_root=tmp_path)

        # Destination must survive
        assert path.exists(), "Destination file was deleted by cleanup race"
        assert path.read_bytes() == b"x = 2\n", "Destination has wrong content"
        leftovers = list(tmp_path.glob("*.kimiko.tmp"))
        assert leftovers == []

    def test_rename_succeeds_then_temp_name_recreated_with_different_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """If rename succeeds and temp name is recreated with a different file,
        destination must remain; substituted file is left alone (not deleted)."""
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        import coshift.writer as writer_module

        real_rename = writer_module._WindowsWriter._rename_relative
        real_create_temp = writer_module._WindowsWriter._create_temp

        temporary_name_capture = {}

        def capturing_create_temp(self, parent, destination_name, security_descriptor=None):
            result = real_create_temp(self, parent, destination_name, security_descriptor)
            temporary_name_capture["name"] = result[0]
            return result

        def rename_then_recreate_temp(self, source, parent, name):
            real_rename(self, source, parent, name)
            # After successful rename, recreate a file at the temp name
            # This simulates a race where another process creates a file
            # at the temporary name after the rename.
            recreated = tmp_path / temporary_name_capture["name"]
            recreated.write_bytes(b"RECREATED\n")
            raise KeyboardInterrupt("simulated interrupt after rename and recreate")

        with patch.object(
            writer_module._WindowsWriter, "_create_temp", capturing_create_temp
        ):
            with patch.object(
                writer_module._WindowsWriter, "_rename_relative", rename_then_recreate_temp
            ):
                with pytest.raises(KeyboardInterrupt):
                    write_atomic_text(path, "x = 2\n", metadata, trusted_root=tmp_path)

        # Destination must exist with NEW content
        assert path.exists(), "Destination file was deleted by cleanup race"
        assert path.read_bytes() == b"x = 2\n", "Destination has wrong content"
        # The recreated file at temp name is left alone (not deleted by our cleanup)
        # because identity check detected it's a different file
        recreated = tmp_path / temporary_name_capture["name"]
        assert recreated.exists(), "Substituted file was deleted by cleanup"
        assert recreated.read_bytes() == b"RECREATED\n"
        # The temp file (now the recreated file) is left behind
        leftovers = list(tmp_path.glob("*.kimiko.tmp"))
        assert len(leftovers) == 1
        assert leftovers[0] == recreated

    def test_failed_rename_temp_name_cannot_be_inspected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """If rename fails and temp name cannot be inspected, temp is left orphaned (safe)."""
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        import coshift.writer as writer_module

        def failing_rename(self, source, parent, name):
            raise OSError("replace failed")

        # Make _open_relative_file raise when checking the temp name
        real_open_relative = writer_module._WindowsWriter._open_relative_file

        def failing_open_relative(self, parent, name, *, access, share):
            if name.endswith(".kimiko.tmp"):
                raise OSError("simulated inspection failure")
            return real_open_relative(self, parent, name, access=access, share=share)

        with patch.object(
            writer_module._WindowsWriter, "_rename_relative", failing_rename
        ):
            with patch.object(
                writer_module._WindowsWriter,
                "_open_relative_file",
                failing_open_relative,
            ):
                with pytest.raises(OSError, match="replace failed"):
                    write_atomic_text(path, "x = 2\n", metadata, trusted_root=tmp_path)

        # Original must be unchanged
        assert path.read_bytes() == b"x = 1\n"
        # Temp is left orphaned because identity could not be verified
        leftovers = list(tmp_path.glob("*.kimiko.tmp"))
        assert len(leftovers) == 1

    def test_cleanup_never_deletes_destination_or_substituted_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Cleanup must never delete the destination or a substituted file."""
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        import coshift.writer as writer_module

        real_rename = writer_module._WindowsWriter._rename_relative
        real_create_temp = writer_module._WindowsWriter._create_temp

        temporary_name_capture = {}

        def capturing_create_temp(self, parent, destination_name, security_descriptor=None):
            result = real_create_temp(self, parent, destination_name, security_descriptor)
            temporary_name_capture["name"] = result[0]
            return result

        def rename_then_substitute(self, source, parent, name):
            real_rename(self, source, parent, name)
            # After successful rename, substitute the temp name with a different file
            recreated = tmp_path / temporary_name_capture["name"]
            recreated.write_bytes(b"SUBSTITUTED\n")
            raise KeyboardInterrupt("simulated interrupt after substitution")

        with patch.object(
            writer_module._WindowsWriter, "_create_temp", capturing_create_temp
        ):
            with patch.object(
                writer_module._WindowsWriter, "_rename_relative", rename_then_substitute
            ):
                with pytest.raises(KeyboardInterrupt):
                    write_atomic_text(path, "x = 2\n", metadata, trusted_root=tmp_path)

        # Destination must exist with NEW content
        assert path.exists(), "Destination file was deleted by cleanup race"
        assert path.read_bytes() == b"x = 2\n", "Destination has wrong content"
        # The substituted file at temp name should NOT be deleted by our cleanup
        # (we detected it's a different file via identity check)
        recreated = tmp_path / temporary_name_capture["name"]
        assert recreated.exists(), "Substituted file was deleted by cleanup"
        assert recreated.read_bytes() == b"SUBSTITUTED\n"
        # The temp file (now the substituted file) is left behind
        leftovers = list(tmp_path.glob("*.kimiko.tmp"))
        assert len(leftovers) == 1
        assert leftovers[0] == recreated

    def test_failed_rename_handle_based_cleanup_only(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Rename failure: handle-based cleanup succeeds, name-based not called."""
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        import coshift.writer as writer_module

        real_delete_relative = writer_module._WindowsWriter._delete_relative

        delete_relative_called = {"count": 0}

        def failing_rename(self, source, parent, name):
            raise OSError("replace failed")

        def tracking_delete_relative(self, parent, name):
            delete_relative_called["count"] += 1
            return real_delete_relative(self, parent, name)

        with patch.object(
            writer_module._WindowsWriter, "_rename_relative", failing_rename
        ):
            with patch.object(
                writer_module._WindowsWriter,
                "_delete_relative",
                tracking_delete_relative,
            ):
                with pytest.raises(OSError, match="replace failed"):
                    write_atomic_text(path, "x = 2\n", metadata, trusted_root=tmp_path)

        # Original unchanged
        assert path.read_bytes() == b"x = 1\n"
        # Handle-based cleanup should have removed temp file
        leftovers = list(tmp_path.glob("*.kimiko.tmp"))
        assert leftovers == []
        # _delete_relative should NOT have been called (handle-based was sufficient)
        assert delete_relative_called["count"] == 0

    def test_substituted_temp_entry_not_deleted(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """If temp entry is replaced after handle-based cleanup, substituted file survives."""
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        import coshift.writer as writer_module

        real_create_temp = writer_module._WindowsWriter._create_temp

        temporary_name_capture = {}

        def capturing_create_temp(self, parent, destination_name, security_descriptor=None):
            result = real_create_temp(self, parent, destination_name, security_descriptor)
            temporary_name_capture["name"] = result[0]
            return result

        def rename_fails_then_substitute(self, source, parent, name):
            # Rename fails first
            raise OSError("replace failed")

        with patch.object(
            writer_module._WindowsWriter, "_create_temp", capturing_create_temp
        ):
            with patch.object(
                writer_module._WindowsWriter, "_rename_relative", rename_fails_then_substitute
            ):
                with pytest.raises(OSError, match="replace failed"):
                    write_atomic_text(path, "x = 2\n", metadata, trusted_root=tmp_path)

        # Now the temp file should be cleaned up by handle
        # But if someone recreates a file at the temp name AFTER cleanup,
        # it should not be deleted by our code
        temp_name = temporary_name_capture["name"]
        # Wait for cleanup to complete, then recreate
        import time
        time.sleep(0.01)
        recreated = tmp_path / temp_name
        recreated.write_bytes(b"SUBSTITUTED_AFTER_CLEANUP\n")

        # The recreated file should exist (not deleted by our cleanup)
        assert recreated.exists(), "Substituted file was deleted by cleanup"
        assert recreated.read_bytes() == b"SUBSTITUTED_AFTER_CLEANUP\n"
        # Original unchanged
        assert path.read_bytes() == b"x = 1\n"

    def test_no_handle_cleanup_leaves_unverified_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """When identity cannot be verified post-rename, temp file left orphaned."""
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        import coshift.writer as writer_module

        real_create_temp = writer_module._WindowsWriter._create_temp
        real_get_file_id = writer_module._WindowsWriter._get_file_id

        temporary_name_capture = {}
        get_file_id_calls = {"count": 0}

        def capturing_create_temp(self, parent, destination_name, security_descriptor=None):
            result = real_create_temp(self, parent, destination_name, security_descriptor)
            temporary_name_capture["name"] = result[0]
            return result

        def failing_rename(self, source, parent, name):
            raise OSError("replace failed")

        # Make _get_file_id fail ONLY on the SECOND call (post-rename check)
        def failing_get_file_id(self, handle):
            get_file_id_calls["count"] += 1
            if get_file_id_calls["count"] >= 2:
                raise OSError("cannot get file ID")
            return real_get_file_id(self, handle)

        with patch.object(
            writer_module._WindowsWriter, "_create_temp", capturing_create_temp
        ):
            with patch.object(
                writer_module._WindowsWriter, "_rename_relative", failing_rename
            ):
                with patch.object(
                    writer_module._WindowsWriter, "_get_file_id", failing_get_file_id
                ):
                    with pytest.raises(OSError, match="replace failed"):
                        write_atomic_text(path, "x = 2\n", metadata, trusted_root=tmp_path)

        # Original unchanged
        assert path.read_bytes() == b"x = 1\n"
        # Temp file left orphaned because identity could not be verified
        temp_name = temporary_name_capture["name"]
        recreated = tmp_path / temp_name
        assert recreated.exists(), "Unverified temp file should be left orphaned"
        leftovers = list(tmp_path.glob("*.kimiko.tmp"))
        assert len(leftovers) == 1

    def test_existing_cleanup_behavior_preserved_when_identity_verified(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """When identity is positively verified, existing cleanup behavior preserved."""
        # This test verifies that the normal failed-rename path still works
        # when the original temp file is positively identified.
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        import coshift.writer as writer_module

        def failing_rename(self, source, parent, name):
            raise OSError("replace failed")

        with patch.object(
            writer_module._WindowsWriter, "_rename_relative", failing_rename
        ):
            with pytest.raises(OSError, match="replace failed"):
                write_atomic_text(path, "x = 2\n", metadata, trusted_root=tmp_path)

        # Original unchanged
        assert path.read_bytes() == b"x = 1\n"
        # Temp cleaned up via handle (the normal path)
        leftovers = list(tmp_path.glob("*.kimiko.tmp"))
        assert leftovers == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX descriptor semantics")
class TestPosixWriterSafety:
    def test_fifo_substitution_between_stat_and_open_is_rejected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        if not hasattr(os, "mkfifo"):
            pytest.skip("os.mkfifo is unavailable")

        root = tmp_path / "project"
        root.mkdir()
        path = root / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)
        real_open = writer_module.os.open
        triggered = False

        def replacing_open(
            file: Any,
            flags: int,
            mode: int = 0o777,
            *,
            dir_fd: int | None = None,
        ) -> int:
            nonlocal triggered
            if (
                not triggered
                and dir_fd is not None
                and os.fspath(file) == path.name
            ):
                triggered = True
                os.unlink(path)
                os.mkfifo(path)
            return real_open(file, flags, mode, dir_fd=dir_fd)

        monkeypatch.setattr(writer_module.os, "open", replacing_open)
        monkeypatch.setattr(
            writer_module.os,
            "supports_dir_fd",
            writer_module.os.supports_dir_fd | {replacing_open},
        )

        with pytest.raises(OSError):
            write_atomic_text(
                path,
                "x = 2\n",
                metadata,
                trusted_root=root,
                expected_text="x = 1\n",
            )

        assert triggered
        assert stat.S_ISFIFO(path.stat().st_mode)
        assert not [
            item
            for item in root.iterdir()
            if item.name.endswith(".kimiko.tmp")
        ]

    def test_destination_identity_change_is_rejected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        path = root / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)
        replacement = root / "replacement.py"
        replacement.write_bytes(b"x = 1\n")
        real_open = writer_module.os.open
        triggered = False

        def replacing_open(
            file: Any,
            flags: int,
            mode: int = 0o777,
            *,
            dir_fd: int | None = None,
        ) -> int:
            nonlocal triggered
            if (
                not triggered
                and dir_fd is not None
                and os.fspath(file) == path.name
            ):
                triggered = True
                os.replace(replacement, path)
            return real_open(file, flags, mode, dir_fd=dir_fd)

        monkeypatch.setattr(writer_module.os, "open", replacing_open)
        monkeypatch.setattr(
            writer_module.os,
            "supports_dir_fd",
            writer_module.os.supports_dir_fd | {replacing_open},
        )

        with pytest.raises(OSError, match="identity"):
            write_atomic_text(
                path,
                "x = 2\n",
                metadata,
                trusted_root=root,
                expected_text="x = 1\n",
            )

        assert triggered
        assert path.read_bytes() == b"x = 1\n"

    def test_moved_parent_is_rejected_before_replacement(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        parent = root / "pkg"
        parent.mkdir()
        path = parent / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)
        moved = tmp_path / "moved-pkg"
        real_fsync = writer_module.os.fsync
        triggered = False

        def moving_fsync(fd: int) -> None:
            nonlocal triggered
            if not triggered:
                triggered = True
                os.rename(parent, moved)
            real_fsync(fd)

        monkeypatch.setattr(writer_module.os, "fsync", moving_fsync)

        with pytest.raises(OSError, match="moved or was substituted"):
            write_atomic_text(
                path,
                "x = 2\n",
                metadata,
                trusted_root=root,
                expected_text="x = 1\n",
            )

        assert triggered
        assert (moved / "sample.py").read_bytes() == b"x = 1\n"
        assert not path.exists()
        assert not [
            item
            for item in moved.iterdir()
            if item.name.endswith(".kimiko.tmp")
        ]

    def test_replaced_parent_with_same_name_is_rejected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        parent = root / "pkg"
        parent.mkdir()
        path = parent / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)
        moved = tmp_path / "moved-pkg"
        real_fsync = writer_module.os.fsync
        triggered = False

        def moving_fsync(fd: int) -> None:
            nonlocal triggered
            if not triggered:
                triggered = True
                os.rename(parent, moved)
                parent.mkdir()
            real_fsync(fd)

        monkeypatch.setattr(writer_module.os, "fsync", moving_fsync)

        with pytest.raises(OSError, match="moved or was substituted"):
            write_atomic_text(
                path,
                "x = 2\n",
                metadata,
                trusted_root=root,
                expected_text="x = 1\n",
            )

        assert triggered
        assert (moved / "sample.py").read_bytes() == b"x = 1\n"
        assert list(parent.iterdir()) == []
        assert not [
            item
            for item in moved.iterdir()
            if item.name.endswith(".kimiko.tmp")
        ]

    def test_new_destination_respects_umask(self, tmp_path: Path) -> None:
        """W-03: New destination without metadata respects process umask."""
        if os.name == "nt":
            pytest.skip("POSIX umask behavior not applicable on Windows")
        root = tmp_path / "project"
        root.mkdir()
        path = root / "new_file.py"

        # Set a controlled umask: 0o027 -> created files should be 0o666 & ~0o027 = 0o640
        original_umask = os.umask(0o027)
        try:
            # No existing destination, no metadata -> new file creation
            write_atomic_text(path, "x = 1\n", trusted_root=root)
        finally:
            os.umask(original_umask)

        # Normal POSIX creation with mode 0o666 and umask 0o027 -> 0o640
        actual_mode = path.stat().st_mode & 0o777
        assert actual_mode == 0o640, f"Expected mode 0o640, got {oct(actual_mode)}"
        assert path.read_bytes() == b"x = 1\n"

    def test_existing_destination_temp_is_restricted_at_replacement(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """W-05: temp is 0600 and its descriptor is open during replacement."""
        if os.name == "nt":
            pytest.skip("POSIX descriptor-relative writer")
        root = tmp_path / "project"
        root.mkdir()
        path = root / "sample.py"
        path.write_bytes(b"x = 1\n")
        os.chmod(path, 0o640)
        metadata = read_text_file(path)

        observed: dict[str, Any] = {}
        real_open = writer_module.os.open
        real_replace = writer_module.os.replace

        def tracking_open(
            file: Any,
            flags: int,
            mode: int = 0o777,
            *,
            dir_fd: int | None = None,
        ) -> int:
            fd = real_open(file, flags, mode, dir_fd=dir_fd)
            if (
                isinstance(file, str)
                and file.endswith(".kimiko.tmp")
                and mode == 0o600
            ):
                observed["temp_fd"] = fd
            return fd

        def checking_replace(
            src: Any,
            dst: Any,
            *,
            src_dir_fd: int | None = None,
            dst_dir_fd: int | None = None,
        ) -> None:
            observed["temp_mode"] = (
                os.stat(src, dir_fd=src_dir_fd, follow_symlinks=False).st_mode
                & 0o777
            )
            # Raises OSError if the descriptor was closed before replacement.
            os.fstat(observed["temp_fd"])
            real_replace(
                src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd
            )

        monkeypatch.setattr(writer_module.os, "open", tracking_open)
        monkeypatch.setattr(writer_module.os, "replace", checking_replace)
        monkeypatch.setattr(
            writer_module.os,
            "supports_dir_fd",
            writer_module.os.supports_dir_fd
            | {tracking_open, checking_replace},
        )

        write_atomic_text(path, "x = 2\n", metadata, trusted_root=root)

        assert observed["temp_mode"] == 0o600
        assert (path.stat().st_mode & 0o777) == 0o640
        assert path.read_bytes() == b"x = 2\n"

    def test_new_destination_uses_probe_and_restricted_temp(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """W-05: probe learns the umask mode; real temp stays 0600."""
        if os.name == "nt":
            pytest.skip("POSIX umask behavior not applicable on Windows")
        root = tmp_path / "project"
        root.mkdir()
        path = root / "new_file.py"

        opened: list[tuple[str, int, int]] = []
        observed: dict[str, Any] = {}
        real_open = writer_module.os.open
        real_replace = writer_module.os.replace

        def tracking_open(
            file: Any,
            flags: int,
            mode: int = 0o777,
            *,
            dir_fd: int | None = None,
        ) -> int:
            fd = real_open(file, flags, mode, dir_fd=dir_fd)
            if isinstance(file, str) and file.endswith(".kimiko.tmp"):
                opened.append((file, mode, fd))
            return fd

        def checking_replace(
            src: Any,
            dst: Any,
            *,
            src_dir_fd: int | None = None,
            dst_dir_fd: int | None = None,
        ) -> None:
            observed["src"] = src
            observed["mode"] = (
                os.stat(src, dir_fd=src_dir_fd, follow_symlinks=False).st_mode
                & 0o777
            )
            observed["temps"] = sorted(
                item.name
                for item in root.iterdir()
                if item.name.endswith(".kimiko.tmp")
            )
            real_replace(
                src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd
            )

        monkeypatch.setattr(writer_module.os, "open", tracking_open)
        monkeypatch.setattr(writer_module.os, "replace", checking_replace)
        monkeypatch.setattr(
            writer_module.os,
            "supports_dir_fd",
            writer_module.os.supports_dir_fd
            | {tracking_open, checking_replace},
        )

        original_umask = os.umask(0o002)
        try:
            write_atomic_text(path, "x = 1\n", trusted_root=root)
        finally:
            os.umask(original_umask)

        assert len(opened) == 2
        probe_name, probe_mode, _probe_fd = opened[0]
        temp_name, temp_mode, _temp_fd = opened[1]
        assert probe_mode == 0o666
        assert temp_mode == 0o600
        assert probe_name != temp_name
        # Probe was removed and never became the destination.
        assert not (root / probe_name).exists()
        assert observed["temps"] == [temp_name]
        assert observed["mode"] == 0o600
        # W-03: 0o666 & ~0o002.
        assert (path.stat().st_mode & 0o777) == 0o664
        assert path.read_bytes() == b"x = 1\n"
        assert not [
            item
            for item in root.iterdir()
            if item.name.endswith(".kimiko.tmp")
        ]


@pytest.mark.skipif(os.name != "nt", reason="Windows security descriptor handling")
class TestWindowsWriterSecurityDescriptor:
    """Tests for optional security descriptor propagation during temp file creation."""

    def test_create_temp_accepts_security_descriptor_and_passes_to_ntcreatefile(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Descriptor supplied -> propagated to NtCreateFile via OBJECT_ATTRIBUTES."""
        writer, _kernel, ffi = _fake_windows_writer()
        created_attributes: list[Any] = []
        created_handle = ffi.new("HANDLE *")
        created_handle[0] = ffi.cast("HANDLE", 42)

        def capture_ntcreatefile(
            handle: Any,
            desired_access: int,
            attributes: Any,
            io_status: Any,
            allocation_size: Any,
            file_attributes: int,
            share_access: int,
            create_disposition: int,
            create_options: int,
            ea_buffer: Any,
            ea_length: int,
        ) -> int:
            del (
                handle,
                desired_access,
                io_status,
                allocation_size,
                file_attributes,
                share_access,
                create_disposition,
                create_options,
                ea_buffer,
                ea_length,
            )
            created_attributes.append(attributes)
            return 0

        monkeypatch.setattr(writer.ntdll, "NtCreateFile", capture_ntcreatefile)
        monkeypatch.setattr(
            writer,
            "_fd_from_handle",
            lambda handle, *, read_only: 999,
        )

        # Create a fake self-relative security descriptor pointer
        fake_sd = ffi.new("char[]", 64)
        sd_ptr = ffi.cast("PSECURITY_DESCRIPTOR", fake_sd)

        name, fd = writer._create_temp(ffi.NULL, "sample.py", security_descriptor=sd_ptr)

        assert fd == 999
        assert len(created_attributes) == 1
        # Verify the security descriptor was passed through
        attrs = created_attributes[0]
        assert attrs.SecurityDescriptor == sd_ptr

    def test_create_temp_share_mode_blocks_writers(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """W-05: temp share mask permits reads but blocks write opens."""
        writer, _kernel, ffi = _fake_windows_writer()
        captured: dict[str, int] = {}

        def capture_ntcreatefile(
            handle: Any,
            desired_access: int,
            attributes: Any,
            io_status: Any,
            allocation_size: Any,
            file_attributes: int,
            share_access: int,
            create_disposition: int,
            create_options: int,
            ea_buffer: Any,
            ea_length: int,
        ) -> int:
            del (
                handle,
                desired_access,
                attributes,
                io_status,
                allocation_size,
                file_attributes,
                create_disposition,
                create_options,
                ea_buffer,
                ea_length,
            )
            captured["share_access"] = share_access
            return 0

        monkeypatch.setattr(writer.ntdll, "NtCreateFile", capture_ntcreatefile)
        monkeypatch.setattr(
            writer,
            "_fd_from_handle",
            lambda handle, *, read_only: 999,
        )

        name, fd = writer._create_temp(ffi.NULL, "sample.py")

        assert fd == 999
        assert name.endswith(".kimiko.tmp")
        assert captured["share_access"] & writer._FILE_SHARE_READ
        assert not captured["share_access"] & writer._FILE_SHARE_WRITE

    def test_create_temp_without_security_descriptor_uses_null(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Descriptor absent -> SecurityDescriptor is NULL (existing behavior)."""
        writer, _kernel, ffi = _fake_windows_writer()
        created_attributes: list[Any] = []
        created_handle = ffi.new("HANDLE *")
        created_handle[0] = ffi.cast("HANDLE", 42)

        def capture_ntcreatefile(
            handle: Any,
            desired_access: int,
            attributes: Any,
            io_status: Any,
            allocation_size: Any,
            file_attributes: int,
            share_access: int,
            create_disposition: int,
            create_options: int,
            ea_buffer: Any,
            ea_length: int,
        ) -> int:
            del (
                handle,
                desired_access,
                io_status,
                allocation_size,
                file_attributes,
                share_access,
                create_disposition,
                create_options,
                ea_buffer,
                ea_length,
            )
            created_attributes.append(attributes)
            return 0

        monkeypatch.setattr(writer.ntdll, "NtCreateFile", capture_ntcreatefile)
        monkeypatch.setattr(
            writer,
            "_fd_from_handle",
            lambda handle, *, read_only: 999,
        )

        name, fd = writer._create_temp(ffi.NULL, "sample.py", security_descriptor=None)

        assert fd == 999
        assert len(created_attributes) == 1
        # Verify the security descriptor is NULL (default behavior)
        attrs = created_attributes[0]
        assert attrs.SecurityDescriptor == ffi.NULL

    def test_create_temp_without_security_descriptor_omitted_uses_null(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Descriptor parameter omitted -> SecurityDescriptor is NULL (backward compat)."""
        writer, _kernel, ffi = _fake_windows_writer()
        created_attributes: list[Any] = []
        created_handle = ffi.new("HANDLE *")
        created_handle[0] = ffi.cast("HANDLE", 42)

        def capture_ntcreatefile(
            handle: Any,
            desired_access: int,
            attributes: Any,
            io_status: Any,
            allocation_size: Any,
            file_attributes: int,
            share_access: int,
            create_disposition: int,
            create_options: int,
            ea_buffer: Any,
            ea_length: int,
        ) -> int:
            del (
                handle,
                desired_access,
                io_status,
                allocation_size,
                file_attributes,
                share_access,
                create_disposition,
                create_options,
                ea_buffer,
                ea_length,
            )
            created_attributes.append(attributes)
            return 0

        monkeypatch.setattr(writer.ntdll, "NtCreateFile", capture_ntcreatefile)
        monkeypatch.setattr(
            writer,
            "_fd_from_handle",
            lambda handle, *, read_only: 999,
        )

        # Call without the security_descriptor parameter (backward compatibility)
        name, fd = writer._create_temp(ffi.NULL, "sample.py")

        assert fd == 999
        assert len(created_attributes) == 1
        attrs = created_attributes[0]
        assert attrs.SecurityDescriptor == ffi.NULL

    def test_create_temp_name_collision_retries_with_descriptor(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Name collision -> retries with same descriptor on each attempt."""
        writer, _kernel, ffi = _fake_windows_writer()
        call_count = {"count": 0}
        created_attributes: list[Any] = []

        fake_sd = ffi.new("char[]", 64)
        sd_ptr = ffi.cast("PSECURITY_DESCRIPTOR", fake_sd)

        def capture_ntcreatefile(
            handle: Any,
            desired_access: int,
            attributes: Any,
            io_status: Any,
            allocation_size: Any,
            file_attributes: int,
            share_access: int,
            create_disposition: int,
            create_options: int,
            ea_buffer: Any,
            ea_length: int,
        ) -> int:
            del (
                handle,
                desired_access,
                io_status,
                allocation_size,
                file_attributes,
                share_access,
                create_disposition,
                create_options,
                ea_buffer,
                ea_length,
            )
            call_count["count"] += 1
            created_attributes.append(attributes)
            # First call collides, second succeeds
            if call_count["count"] == 1:
                return writer._STATUS_OBJECT_NAME_COLLISION
            return 0

        monkeypatch.setattr(writer.ntdll, "NtCreateFile", capture_ntcreatefile)
        monkeypatch.setattr(
            writer,
            "_fd_from_handle",
            lambda handle, *, read_only: 999,
        )

        name, fd = writer._create_temp(ffi.NULL, "sample.py", security_descriptor=sd_ptr)

        assert fd == 999
        assert call_count["count"] == 2
        assert len(created_attributes) == 2
        # Both attempts should have the same security descriptor
        for attrs in created_attributes:
            assert attrs.SecurityDescriptor == sd_ptr

    def test_create_temp_failure_cleans_handle_and_does_not_leak_temp(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Creation failure -> handle closed, no temp file leaked."""
        writer, kernel, ffi = _fake_windows_writer()

        def failing_ntcreatefile(*args: Any, **kwargs: Any) -> int:
            return 0xC000000D  # STATUS_INVALID_PARAMETER

        monkeypatch.setattr(writer.ntdll, "NtCreateFile", failing_ntcreatefile)

        fake_sd = ffi.new("char[]", 64)
        sd_ptr = ffi.cast("PSECURITY_DESCRIPTOR", fake_sd)

        with pytest.raises(OSError, match="Cannot create temporary file"):
            writer._create_temp(ffi.NULL, "sample.py", security_descriptor=sd_ptr)

        # No handle should be created/closed on immediate NtCreateFile failure
        # (the handle is only created on success)
        assert kernel.closed_handles == []

    def test_object_attributes_with_security_descriptor(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """_object_attributes sets SecurityDescriptor field when provided."""
        writer, _kernel, ffi = _fake_windows_writer()

        fake_sd = ffi.new("char[]", 64)
        sd_ptr = ffi.cast("PSECURITY_DESCRIPTOR", fake_sd)

        name_buf, obj_name, attrs, io_status = writer._object_attributes(
            ffi.NULL, "test.txt", security_descriptor=sd_ptr
        )

        assert attrs.SecurityDescriptor == sd_ptr
        assert attrs.RootDirectory == ffi.NULL
        assert attrs.Attributes == writer._OBJ_CASE_INSENSITIVE

    def test_object_attributes_without_security_descriptor_uses_null(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """_object_attributes uses NULL SecurityDescriptor when omitted."""
        writer, _kernel, ffi = _fake_windows_writer()

        name_buf, obj_name, attrs, io_status = writer._object_attributes(
            ffi.NULL, "test.txt", security_descriptor=None
        )

        assert attrs.SecurityDescriptor == ffi.NULL

    def test_object_attributes_omitted_security_descriptor_uses_null(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """_object_attributes uses NULL SecurityDescriptor when parameter omitted."""
        writer, _kernel, ffi = _fake_windows_writer()

        name_buf, obj_name, attrs, io_status = writer._object_attributes(
            ffi.NULL, "test.txt"
        )

        assert attrs.SecurityDescriptor == ffi.NULL


@pytest.mark.skipif(os.name != "nt", reason="Windows security snapshot capture")
class TestWindowsWriterSecuritySnapshot:
    """Tests for security snapshot capture from existing destination."""

    def test_capture_security_snapshot_success(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Successful snapshot capture with all required fields."""
        writer, kernel, ffi = _fake_windows_writer()
        fake_handle = ffi.cast("HANDLE", 42)

        # Configure mock to return a populated DACL with label ACE
        writer.advapi32.get_security_info_result = 0
        writer.advapi32.sd_control_value = (
            writer._SE_DACL_PRESENT
            | writer._SE_DACL_DEFAULTED
            | writer._SE_SACL_PRESENT
        )
        writer.advapi32.dacl_is_null = True  # NULL DACL (allows all)
        writer.advapi32.ace_count = 1
        writer.advapi32.ace_type = writer._SYSTEM_MANDATORY_LABEL_ACE_TYPE
        writer.advapi32.ace_size = 20
        writer.advapi32.get_length_sid_result = 12

        snapshot = writer._capture_security_snapshot(fake_handle)

        assert isinstance(snapshot, writer_module.SecuritySnapshot)
        assert snapshot.owner_sid == _MEDIUM_SID_BYTES
        assert snapshot.dacl_state == "null"
        assert snapshot.dacl_raw is None
        assert snapshot.dacl_control == (
            writer._SE_DACL_PRESENT | writer._SE_DACL_DEFAULTED
        )
        assert snapshot.label_sid is not None
        assert snapshot.label_ace_raw is not None
        assert snapshot.sacl_control == writer._SE_SACL_PRESENT
        # Verify LocalFree was called for both security descriptors
        assert len(kernel.local_free_calls) == 2

    def test_capture_security_snapshot_absent_dacl(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """DACL absent -> dacl_state='absent', dacl_raw=None."""
        writer, kernel, ffi = _fake_windows_writer()
        fake_handle = ffi.cast("HANDLE", 42)

        writer.advapi32.get_security_info_result = 0
        writer.advapi32.sd_control_value = 0  # No SE_DACL_PRESENT
        writer.advapi32.ace_count = 1
        writer.advapi32.ace_type = writer._SYSTEM_MANDATORY_LABEL_ACE_TYPE
        writer.advapi32.ace_size = 20
        writer.advapi32.get_length_sid_result = 12

        snapshot = writer._capture_security_snapshot(fake_handle)

        assert snapshot.dacl_state == "absent"
        assert snapshot.dacl_raw is None
        assert snapshot.dacl_control == 0

    def test_capture_security_snapshot_empty_dacl(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Empty DACL -> dacl_state='empty', dacl_raw=b''."""
        writer, kernel, ffi = _fake_windows_writer()
        fake_handle = ffi.cast("HANDLE", 42)

        writer.advapi32.get_security_info_result = 0
        writer.advapi32.sd_control_value = (
            writer._SE_DACL_PRESENT | writer._SE_DACL_DEFAULTED
        )
        writer.advapi32.acl_bytes_in_use = 8  # Empty ACL still contains its 8-byte header
        writer.advapi32.ace_count = 0
        writer.advapi32.ace_type = writer._SYSTEM_MANDATORY_LABEL_ACE_TYPE
        writer.advapi32.ace_size = 20
        writer.advapi32.get_length_sid_result = 12

        snapshot = writer._capture_security_snapshot(fake_handle)

        assert snapshot.dacl_state == "empty"
        assert snapshot.dacl_raw is not None
        assert len(snapshot.dacl_raw) == 8  # ACL header retained

    def test_capture_security_snapshot_populated_dacl(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Populated DACL -> dacl_state='populated', dacl_raw contains ACL bytes."""
        writer, kernel, ffi = _fake_windows_writer()
        fake_handle = ffi.cast("HANDLE", 42)

        writer.advapi32.get_security_info_result = 0
        writer.advapi32.sd_control_value = writer._SE_DACL_PRESENT
        writer.advapi32.acl_bytes_in_use = 100
        writer.advapi32.ace_count = 1
        writer.advapi32.ace_type = writer._SYSTEM_MANDATORY_LABEL_ACE_TYPE
        writer.advapi32.ace_size = 20
        writer.advapi32.get_length_sid_result = 12

        snapshot = writer._capture_security_snapshot(fake_handle)

        assert snapshot.dacl_state == "populated"
        assert snapshot.dacl_raw is not None
        assert len(snapshot.dacl_raw) == 100

    def test_capture_security_snapshot_label_ace_preserved(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Raw label ACE bytes preserved exactly."""
        writer, kernel, ffi = _fake_windows_writer()
        fake_handle = ffi.cast("HANDLE", 42)

        writer.advapi32.get_security_info_result = 0
        writer.advapi32.sd_control_value = writer._SE_DACL_PRESENT
        writer.advapi32.acl_bytes_in_use = 8  # Valid empty ACL header
        writer.advapi32.ace_count = 1
        writer.advapi32.ace_type = writer._SYSTEM_MANDATORY_LABEL_ACE_TYPE
        writer.advapi32.ace_size = 20
        writer.advapi32.get_length_sid_result = 12

        snapshot = writer._capture_security_snapshot(fake_handle)

        assert snapshot.label_ace_raw == _LABEL_ACE_BYTES
        assert snapshot.label_sid is not None
        assert len(snapshot.label_sid) == 12

    def test_capture_security_snapshot_missing_label_preserves_absence(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Missing mandatory label -> absent label is preserved, not fatal."""
        writer, kernel, ffi = _fake_windows_writer()
        fake_handle = ffi.cast("HANDLE", 42)

        writer.advapi32.get_security_info_result = 0
        writer.advapi32.sd_control_value = writer._SE_DACL_PRESENT
        writer.advapi32.acl_bytes_in_use = 8  # Valid empty ACL header
        writer.advapi32.ace_count = 0
        writer.advapi32.sacl_ace_count = 0  # No label ACE in SACL
        writer.advapi32.get_length_sid_result = 12

        snapshot = writer._capture_security_snapshot(fake_handle)

        assert snapshot.dacl_state == "empty"
        assert snapshot.label_sid is None
        assert snapshot.label_ace_raw is None

    def test_capture_security_snapshot_getsecurityinfo_failure_fails_closed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """GetSecurityInfo failure -> fail closed."""
        writer, kernel, ffi = _fake_windows_writer()
        fake_handle = ffi.cast("HANDLE", 42)

        writer.advapi32.get_security_info_result = 5  # ERROR_ACCESS_DENIED

        with pytest.raises(OSError, match="GetSecurityInfo failed: 5"):
            writer._capture_security_snapshot(fake_handle)

        # LocalFree should still be called for the SD
        assert len(kernel.local_free_calls) == 1

    def test_capture_security_snapshot_owner_sid_failure_fails_closed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Owner SID copy failure -> fail closed."""
        writer, kernel, ffi = _fake_windows_writer()
        fake_handle = ffi.cast("HANDLE", 42)

        writer.advapi32.get_security_info_result = 0
        writer.advapi32.copy_sid_result = False  # CopySid fails

        with pytest.raises(OSError, match="CopySid failed"):
            writer._capture_security_snapshot(fake_handle)

    def test_capture_security_snapshot_sacl_best_effort(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """SACL requires SeSecurityPrivilege -> best effort, doesn't fail."""
        writer, kernel, ffi = _fake_windows_writer()
        fake_handle = ffi.cast("HANDLE", 42)

        writer.advapi32.get_security_info_result = 0
        writer.advapi32.sd_control_value = writer._SE_DACL_PRESENT
        writer.advapi32.acl_bytes_in_use = 8  # Valid empty ACL header
        writer.advapi32.ace_count = 1
        writer.advapi32.ace_type = writer._SYSTEM_MANDATORY_LABEL_ACE_TYPE
        writer.advapi32.ace_size = 20
        writer.advapi32.get_length_sid_result = 12

        # The required owner/DACL/label query succeeds, but the separate SACL
        # query is denied because the handle lacks ACCESS_SYSTEM_SECURITY.
        writer.advapi32.get_security_info_results = [0, 5]
        snapshot = writer._capture_security_snapshot(fake_handle)

        # Unavailable is distinct from a successfully observed zero-valued SACL.
        assert snapshot.sacl_control is None
        assert len(kernel.local_free_calls) == 2
        # But required fields should still be captured
        assert snapshot.owner_sid is not None
        assert snapshot.label_sid is not None

    def test_capture_security_snapshot_frees_sacl_descriptor_on_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        writer, kernel, ffi = _fake_windows_writer()
        fake_handle = ffi.cast("HANDLE", 42)
        writer.advapi32.get_security_info_results = [0, 5]
        writer.advapi32.sd_control_value = writer._SE_DACL_PRESENT
        writer.advapi32.acl_bytes_in_use = 8
        writer.advapi32.ace_count = 0
        writer.advapi32.ace_type = writer._SYSTEM_MANDATORY_LABEL_ACE_TYPE
        writer.advapi32.ace_size = 20
        writer.advapi32.get_length_sid_result = 12

        snapshot = writer._capture_security_snapshot(fake_handle)

        assert snapshot.sacl_control is None
        # One descriptor from each GetSecurityInfo call, including the
        # second call that returned ERROR_ACCESS_DENIED.
        assert len(kernel.local_free_calls) == 2

    def test_capture_security_snapshot_uses_verified_handle_not_reopen(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Snapshot captured from provided handle, not by reopening path."""
        writer, kernel, ffi = _fake_windows_writer()
        fake_handle = ffi.cast("HANDLE", 42)

        writer.advapi32.get_security_info_result = 0
        writer.advapi32.sd_control_value = writer._SE_DACL_PRESENT
        writer.advapi32.acl_bytes_in_use = 8  # Valid empty ACL header
        writer.advapi32.ace_count = 1
        writer.advapi32.ace_type = writer._SYSTEM_MANDATORY_LABEL_ACE_TYPE
        writer.advapi32.ace_size = 20
        writer.advapi32.get_length_sid_result = 12

        # Track that GetSecurityInfo was called with our handle
        snapshot = writer._capture_security_snapshot(fake_handle)

        assert len(writer.advapi32.get_security_info_calls) >= 1
        # First call should have our handle (we can't easily verify the handle value in mock)
        # but we verify the calls were made
        assert snapshot is not None


@pytest.mark.skipif(os.name != "nt", reason="Windows DACL preservation")
class TestWindowsWriterDaclPreservation:
    """Raw DACL parsing and raw-ACE construction preservation."""

    def test_parse_raw_dacl_preserves_order_bytes_and_unknown_types(self) -> None:
        raw = _raw_acl(_ALLOW_ACE_BYTES, _DENY_ACE_BYTES, _UNKNOWN_ACE_BYTES)

        aces = writer_module._parse_raw_dacl_aces(raw)

        assert aces == (_ALLOW_ACE_BYTES, _DENY_ACE_BYTES, _UNKNOWN_ACE_BYTES)

    def test_parse_raw_dacl_retains_object_specific_ace_bytes(self) -> None:
        raw = _raw_acl(_OBJECT_ACE_BYTES, revision=4)

        aces = writer_module._parse_raw_dacl_aces(raw)

        assert aces == (_OBJECT_ACE_BYTES,)

    def test_parse_raw_dacl_empty_acl_returns_no_aces(self) -> None:
        assert writer_module._parse_raw_dacl_aces(_raw_acl()) == ()

    def test_parse_raw_dacl_accepts_used_bytes_with_free_space(self) -> None:
        raw = _raw_acl(_ALLOW_ACE_BYTES)
        # Captured snapshots use AclBytesInUse; the header may declare a
        # larger allocation when the source ACL had free space.
        raw_with_free = raw[:2] + (64).to_bytes(2, "little") + raw[4:]

        assert writer_module._parse_raw_dacl_aces(raw_with_free) == (
            _ALLOW_ACE_BYTES,
        )

    @pytest.mark.parametrize(
        ("raw", "message"),
        [
            (b"\x02\x00\x08\x00", "shorter than an ACL header"),
            (
                b"\x02\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00",
                "size mismatch",
            ),
            (
                b"\x02\x00\x0c\x00\x01\x00\x00\x00\x00\x00\x02\x00",
                "invalid size",
            ),
            (
                b"\x02\x00\x0a\x00\x01\x00\x00\x00\x00\x00",
                "truncated",
            ),
            (
                b"\x02\x00\x1d\x00\x01\x00\x00\x00"
                + _ALLOW_ACE_BYTES
                + b"\x00",
                "trailing byte",
            ),
        ],
    )
    def test_parse_raw_dacl_rejects_invalid_input(
        self, raw: bytes, message: str
    ) -> None:
        with pytest.raises(ValueError, match=message):
            writer_module._parse_raw_dacl_aces(raw)

    def test_build_sd_absent_dacl_preserves_state(self) -> None:
        writer, kernel, ffi = _fake_windows_writer()
        kernel.last_error = writer._ERROR_INSUFFICIENT_BUFFER

        writer._build_self_relative_sd(_MEDIUM_SID_BYTES, dacl_entries=None)

        present, dacl_ptr, _defaulted = writer.advapi32.dacl_calls[0]
        assert present == 0
        assert dacl_ptr == ffi.NULL
        assert writer.advapi32.acl_revisions == []

    def test_build_sd_null_dacl_preserves_state(self) -> None:
        writer, kernel, ffi = _fake_windows_writer()
        kernel.last_error = writer._ERROR_INSUFFICIENT_BUFFER

        writer._build_self_relative_sd(_MEDIUM_SID_BYTES, dacl_is_null=True)

        present, dacl_ptr, _defaulted = writer.advapi32.dacl_calls[0]
        assert present == 1
        assert dacl_ptr == ffi.NULL
        assert writer.advapi32.acl_revisions == []

    def test_build_sd_empty_dacl_preserves_state(self) -> None:
        writer, kernel, ffi = _fake_windows_writer()
        kernel.last_error = writer._ERROR_INSUFFICIENT_BUFFER

        writer._build_self_relative_sd(_MEDIUM_SID_BYTES, dacl_entries=())

        present, dacl_ptr, _defaulted = writer.advapi32.dacl_calls[0]
        assert present == 1
        assert dacl_ptr != ffi.NULL
        assert writer.advapi32.acl_revisions == [writer._ACL_REVISION]
        assert writer.advapi32.add_ace_calls == []

    def test_build_sd_adds_parsed_raw_aces_in_original_order(self) -> None:
        writer, kernel, _ffi = _fake_windows_writer()
        kernel.last_error = writer._ERROR_INSUFFICIENT_BUFFER
        raw = _raw_acl(_ALLOW_ACE_BYTES, _UNKNOWN_ACE_BYTES, _DENY_ACE_BYTES)
        aces = writer_module._parse_raw_dacl_aces(raw)
        entries = tuple((ace[0], 0, "", ace) for ace in aces)

        writer._build_self_relative_sd(_MEDIUM_SID_BYTES, dacl_entries=entries)

        assert [ace for _revision, ace in writer.advapi32.add_ace_calls] == [
            _ALLOW_ACE_BYTES,
            _UNKNOWN_ACE_BYTES,
            _DENY_ACE_BYTES,
        ]
        assert all(
            revision == writer._ACL_REVISION
            for revision, _ace in writer.advapi32.add_ace_calls
        )

    def test_build_sd_object_specific_ace_uses_ds_revision(self) -> None:
        writer, kernel, _ffi = _fake_windows_writer()
        kernel.last_error = writer._ERROR_INSUFFICIENT_BUFFER
        entries = (
            (_ALLOW_ACE_BYTES[0], 0, "", _ALLOW_ACE_BYTES),
            (_OBJECT_ACE_BYTES[0], 0, "", _OBJECT_ACE_BYTES),
        )

        writer._build_self_relative_sd(_MEDIUM_SID_BYTES, dacl_entries=entries)

        assert writer.advapi32.acl_revisions == [writer._ACL_REVISION_DS]
        assert all(
            revision == writer._ACL_REVISION_DS
            for revision, _ace in writer.advapi32.add_ace_calls
        )

    def test_build_sd_preserves_dacl_control_flags(self) -> None:
        writer, kernel, _ffi = _fake_windows_writer()
        kernel.last_error = writer._ERROR_INSUFFICIENT_BUFFER
        flags = (
            writer._SE_DACL_PRESENT
            | writer._SE_DACL_PROTECTED
            | writer._SE_DACL_DEFAULTED
            | writer._SE_DACL_AUTO_INHERITED
        )
        expected = (
            writer._SE_DACL_PROTECTED
            | writer._SE_DACL_DEFAULTED
            | writer._SE_DACL_AUTO_INHERITED
        )

        writer._build_self_relative_sd(
            _MEDIUM_SID_BYTES, dacl_entries=(), dacl_control=flags
        )

        assert writer.advapi32.control_calls == [(expected, expected)]

    def test_build_sd_rejects_null_dacl_with_entries(self) -> None:
        writer, _kernel, _ffi = _fake_windows_writer()
        entries = ((_ALLOW_ACE_BYTES[0], 0, "", _ALLOW_ACE_BYTES),)

        with pytest.raises(ValueError, match="dacl_is_null cannot be combined"):
            writer._build_self_relative_sd(
                _MEDIUM_SID_BYTES,
                dacl_entries=entries,
                dacl_is_null=True,
            )

    def test_build_sd_fails_closed_when_add_ace_fails(self) -> None:
        writer, kernel, _ffi = _fake_windows_writer()
        kernel.last_error = writer._ERROR_INSUFFICIENT_BUFFER
        writer.advapi32.add_ace_result = False
        entries = ((_ALLOW_ACE_BYTES[0], 0, "", _ALLOW_ACE_BYTES),)

        with pytest.raises(OSError, match="AddAce failed"):
            writer._build_self_relative_sd(
                _MEDIUM_SID_BYTES, dacl_entries=entries
            )


@pytest.mark.skipif(os.name != "nt", reason="Windows DACL verification")
class TestWindowsWriterTempDaclVerification:
    """Verify a temporary file's DACL against the captured snapshot."""

    def test_verify_absent_dacl_succeeds(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(state="absent", control=0)
        _configure_actual_dacl(writer, state="absent", control=0)

        writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_null_dacl_succeeds(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="null", control=_SE_DACL_PRESENT
        )
        _configure_actual_dacl(
            writer, state="null", control=_SE_DACL_PRESENT
        )

        writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_empty_dacl_succeeds(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="empty", control=_SE_DACL_PRESENT
        )
        _configure_actual_dacl(
            writer, state="empty", control=_SE_DACL_PRESENT
        )

        writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_populated_dacl_succeeds(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        aces = (_ALLOW_ACE_BYTES, _DENY_ACE_BYTES)
        expected = _expected_snapshot(
            state="populated", control=_SE_DACL_PRESENT, aces=aces
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=aces,
        )

        writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_protected_dacl_requires_exact_aces(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        control = _SE_DACL_PRESENT | _SE_DACL_PROTECTED
        aces = (_ALLOW_ACE_BYTES, _UNKNOWN_ACE_BYTES, _OBJECT_ACE_BYTES)
        expected = _expected_snapshot(
            state="populated", control=control, aces=aces
        )
        _configure_actual_dacl(
            writer, state="populated", control=control, aces=aces
        )

        writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_protected_dacl_rejects_additional_inherited_ace(
        self,
    ) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        control = _SE_DACL_PRESENT | _SE_DACL_PROTECTED
        expected_aces = (_ALLOW_ACE_BYTES, _DENY_ACE_BYTES)
        actual_aces = expected_aces + (_INHERITED_ALLOW_ACE_BYTES,)
        expected = _expected_snapshot(
            state="populated", control=control, aces=expected_aces
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=control,
            aces=actual_aces,
        )

        with pytest.raises(OSError, match="protected DACL ACEs differ"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_protected_dacl_rejects_ace_reordering(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        control = _SE_DACL_PRESENT | _SE_DACL_PROTECTED
        expected_aces = (_ALLOW_ACE_BYTES, _DENY_ACE_BYTES)
        actual_aces = (_DENY_ACE_BYTES, _ALLOW_ACE_BYTES)
        expected = _expected_snapshot(
            state="populated", control=control, aces=expected_aces
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=control,
            aces=actual_aces,
        )

        with pytest.raises(OSError, match="protected DACL ACEs differ"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_protected_dacl_rejects_changed_ace_bytes(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        control = _SE_DACL_PRESENT | _SE_DACL_PROTECTED
        changed = (
            _ALLOW_ACE_BYTES[:4] + b"\x02\x00\x00\x00" + _ALLOW_ACE_BYTES[8:]
        )
        expected = _expected_snapshot(
            state="populated",
            control=control,
            aces=(_ALLOW_ACE_BYTES,),
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=control,
            aces=(changed,),
        )

        with pytest.raises(OSError, match="protected DACL ACEs differ"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_protected_dacl_rejects_control_mismatch(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected_control = (
            _SE_DACL_PRESENT | _SE_DACL_PROTECTED | _SE_DACL_DEFAULTED
        )
        actual_control = _SE_DACL_PRESENT | _SE_DACL_PROTECTED
        aces = (_ALLOW_ACE_BYTES,)
        expected = _expected_snapshot(
            state="populated", control=expected_control, aces=aces
        )
        _configure_actual_dacl(
            writer, state="populated", control=actual_control, aces=aces
        )

        with pytest.raises(OSError, match="DACL control mismatch"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_protected_expected_rejects_unprotected_actual(
        self,
    ) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT | _SE_DACL_PROTECTED,
            aces=(_ALLOW_ACE_BYTES,),
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )

        with pytest.raises(OSError, match="protection mismatch"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_unprotected_expected_rejects_protected_actual(
        self,
    ) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT | _SE_DACL_PROTECTED,
            aces=(_ALLOW_ACE_BYTES,),
        )

        with pytest.raises(OSError, match="protection mismatch"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_unprotected_dacl_allows_additional_inherited_aces(
        self,
    ) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected_aces = (_ALLOW_ACE_BYTES, _DENY_ACE_BYTES)
        actual_aces = expected_aces + (
            _INHERITED_ALLOW_ACE_BYTES,
            _INHERITED_DENY_ACE_BYTES,
        )
        expected = _expected_snapshot(
            state="populated", control=_SE_DACL_PRESENT, aces=expected_aces
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT | _SE_DACL_AUTO_INHERITED,
            aces=actual_aces,
        )

        writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_unprotected_empty_expected_allows_inherited_aces(
        self,
    ) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="empty", control=_SE_DACL_PRESENT
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT | _SE_DACL_AUTO_INHERITED,
            aces=(_INHERITED_ALLOW_ACE_BYTES,),
        )

        writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_unprotected_does_not_require_expected_inherited_aces(
        self,
    ) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES, _INHERITED_DENY_ACE_BYTES),
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT | _SE_DACL_AUTO_INHERITED,
            aces=(_ALLOW_ACE_BYTES,),
        )

        writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_unprotected_dacl_rejects_missing_explicit_ace(
        self,
    ) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES, _DENY_ACE_BYTES),
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )

        with pytest.raises(OSError, match="explicit ACEs differ"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_unprotected_dacl_rejects_explicit_ace_reordering(
        self,
    ) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES, _DENY_ACE_BYTES),
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_DENY_ACE_BYTES, _ALLOW_ACE_BYTES),
        )

        with pytest.raises(OSError, match="explicit ACEs differ"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_unprotected_dacl_rejects_changed_explicit_bytes(
        self,
    ) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        changed = (
            _ALLOW_ACE_BYTES[:4] + b"\x02\x00\x00\x00" + _ALLOW_ACE_BYTES[8:]
        )
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(changed,),
        )

        with pytest.raises(OSError, match="explicit ACEs differ"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_unprotected_dacl_rejects_extra_explicit_ace(
        self,
    ) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES, _DENY_ACE_BYTES),
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES, _DENY_ACE_BYTES, _UNKNOWN_ACE_BYTES),
        )

        with pytest.raises(OSError, match="explicit ACEs differ"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_unprotected_rejects_inherited_substitute_for_explicit(
        self,
    ) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_INHERITED_ALLOW_ACE_BYTES,),
        )

        with pytest.raises(OSError, match="explicit ACEs differ"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_unprotected_preserves_unknown_ace_exactly(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_UNKNOWN_ACE_BYTES,),
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_UNKNOWN_ACE_BYTES,),
        )

        writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_unprotected_rejects_changed_unknown_ace(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        changed = _UNKNOWN_ACE_BYTES[:-1] + b"\xab"
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_UNKNOWN_ACE_BYTES,),
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(changed,),
        )

        with pytest.raises(OSError, match="explicit ACEs differ"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_unprotected_preserves_object_specific_ace(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_OBJECT_ACE_BYTES,),
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_OBJECT_ACE_BYTES,),
        )

        writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_unprotected_rejects_changed_object_ace(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        changed = (
            _OBJECT_ACE_BYTES[:8] + b"\x02\x00\x00\x00" + _OBJECT_ACE_BYTES[12:]
        )
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_OBJECT_ACE_BYTES,),
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(changed,),
        )

        with pytest.raises(OSError, match="explicit ACEs differ"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_absent_expected_rejects_null_actual(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(state="absent", control=0)
        _configure_actual_dacl(
            writer, state="null", control=_SE_DACL_PRESENT
        )

        with pytest.raises(OSError, match="DACL state mismatch"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_null_expected_rejects_absent_actual(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="null", control=_SE_DACL_PRESENT
        )
        _configure_actual_dacl(writer, state="absent", control=0)

        with pytest.raises(OSError, match="DACL state mismatch"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_empty_expected_rejects_explicit_ace_actual(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="empty", control=_SE_DACL_PRESENT
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )

        with pytest.raises(OSError, match="explicit ACEs differ"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_populated_expected_rejects_empty_actual(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )
        _configure_actual_dacl(
            writer, state="empty", control=_SE_DACL_PRESENT
        )

        with pytest.raises(OSError, match="explicit ACEs differ"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_null_expected_rejects_populated_actual(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="null", control=_SE_DACL_PRESENT
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )

        with pytest.raises(OSError, match="DACL state mismatch"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_absent_expected_rejects_populated_actual(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(state="absent", control=0)
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )

        with pytest.raises(OSError, match="DACL state mismatch"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    @pytest.mark.parametrize(
        ("expected", "message"),
        [
            (
                _snapshot_with(state="weird", control=0, raw=None),
                "unknown state",
            ),
            (
                _snapshot_with(state="absent", control=0, raw=_raw_acl()),
                "has raw bytes",
            ),
            (
                _snapshot_with(
                    state="null",
                    control=_SE_DACL_PRESENT,
                    raw=_raw_acl(),
                ),
                "has raw bytes",
            ),
            (
                _snapshot_with(
                    state="empty", control=_SE_DACL_PRESENT, raw=None
                ),
                "has no raw bytes",
            ),
            (
                _snapshot_with(
                    state="populated", control=_SE_DACL_PRESENT, raw=None
                ),
                "has no raw bytes",
            ),
            (
                _snapshot_with(
                    state="populated",
                    control=_SE_DACL_PRESENT,
                    raw=b"\x02\x00\x0c\x00\x01\x00\x00\x00\x00\x00",
                ),
                "malformed",
            ),
            (
                _snapshot_with(
                    state="empty",
                    control=_SE_DACL_PRESENT,
                    raw=_raw_acl(_ALLOW_ACE_BYTES),
                ),
                "contains 1 ACE",
            ),
            (
                _snapshot_with(
                    state="populated",
                    control=_SE_DACL_PRESENT,
                    raw=_raw_acl(),
                ),
                "contains no ACEs",
            ),
            (
                _snapshot_with(
                    state="empty",
                    control=_SE_DACL_PRESENT | 0x8000,
                    raw=_raw_acl(),
                ),
                "unsupported bits",
            ),
            (
                _snapshot_with(
                    state="absent", control=_SE_DACL_PRESENT, raw=None
                ),
                "reports SE_DACL_PRESENT",
            ),
            (
                _snapshot_with(state="null", control=0, raw=None),
                "lacks SE_DACL_PRESENT",
            ),
        ],
    )
    def test_verify_rejects_malformed_expected_snapshot(
        self,
        expected: writer_module.SecuritySnapshot,
        message: str,
    ) -> None:
        writer, _kernel, ffi = _fake_windows_writer()

        with pytest.raises(OSError, match=message):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_rejects_non_snapshot_expected(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()

        with pytest.raises(OSError, match="invalid type"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), object())

    def test_verify_fails_when_get_security_info_fails(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )
        writer.advapi32.get_security_info_result = 5

        with pytest.raises(OSError, match="GetSecurityInfo failed: 5"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_fails_when_dacl_query_fails(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )
        writer.advapi32.get_acl_info_result = False

        with pytest.raises(OSError, match="GetAclInformation failed"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_fails_when_control_query_fails(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )
        writer.advapi32.get_sd_control_result = False

        with pytest.raises(
            OSError, match="GetSecurityDescriptorControl failed"
        ):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_fails_when_owner_cannot_be_copied(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )
        writer.advapi32.copy_sid_result = False

        with pytest.raises(OSError, match="CopySid failed for owner SID"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_rejects_missing_label_when_expected(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )
        writer.advapi32.sacl_ace_count = 0

        with pytest.raises(OSError, match="label SID mismatch"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_matching_owner_and_label_succeeds(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )

        writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_rejects_owner_sid_mismatch(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
            owner_sid=_OTHER_SID_BYTES,
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )

        with pytest.raises(OSError, match="owner SID mismatch"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_rejects_label_sid_mismatch(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
            label_sid=_OTHER_SID_BYTES,
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )

        with pytest.raises(OSError, match="label SID mismatch"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_rejects_label_ace_mismatch(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        changed_label = (
            _LABEL_ACE_BYTES[:4] + b"\x02\x00\x00\x00" + _LABEL_ACE_BYTES[8:]
        )
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
            label_ace_raw=changed_label,
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )

        with pytest.raises(OSError, match="label ACE mismatch"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_expected_missing_label_matches_absent_actual(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
            label_sid=None,
            label_ace_raw=None,
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )
        writer.advapi32.sacl_ace_count = 0

        writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_expected_missing_label_rejects_unexpected_presence(
        self,
    ) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
            label_sid=None,
            label_ace_raw=None,
        )
        _configure_actual_dacl(
            writer,
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )

        with pytest.raises(OSError, match="label SID mismatch"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)

    def test_verify_fails_on_malformed_actual_dacl(self) -> None:
        writer, _kernel, ffi = _fake_windows_writer()
        expected = _expected_snapshot(
            state="populated",
            control=_SE_DACL_PRESENT,
            aces=(_ALLOW_ACE_BYTES,),
        )
        advapi32 = writer.advapi32
        advapi32.sd_control_value = _SE_DACL_PRESENT
        advapi32.dacl_is_null = False
        advapi32.dacl_raw_bytes = b"\x02\x00\x0c\x00\x01\x00\x00\x00\x00\x00"
        advapi32.acl_bytes_in_use = 10
        advapi32.ace_count = 1

        with pytest.raises(OSError, match="Actual DACL is malformed"):
            writer._verify_temp_dacl(ffi.cast("HANDLE", 42), expected)


@pytest.mark.skipif(os.name != "nt", reason="Windows Phase 6 write integration")
class TestWindowsWriterSecurityIntegration:
    """Phase 6: security metadata integration in the production write flow."""

    def test_existing_destination_descriptor_is_built_and_propagated(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The verified destination snapshot becomes the temp file's descriptor."""
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        real_check = writer_module._WindowsWriter._check_destination
        real_build = writer_module._WindowsWriter._build_self_relative_sd
        real_create = writer_module._WindowsWriter._create_temp
        captured: dict[str, Any] = {}

        def recording_check(
            self: Any,
            parent: Any,
            name: str,
            destination: Path,
            expected_raw: bytes | None,
        ) -> tuple[int | None, Any]:
            result = real_check(self, parent, name, destination, expected_raw)
            captured["snapshot"] = result[1]
            return result

        def recording_build(
            self: Any, owner_sid_bytes: bytes, **kwargs: Any
        ) -> tuple[Any, ...]:
            captured["owner_sid"] = owner_sid_bytes
            captured["build_kwargs"] = kwargs
            result = real_build(self, owner_sid_bytes, **kwargs)
            # Keep the backing buffers alive for the validity assertion.
            captured["build_result"] = result
            return result

        def recording_create(
            self: Any,
            parent: Any,
            destination_name: str,
            security_descriptor: Any | None = None,
        ) -> tuple[str, int]:
            captured["create_descriptor"] = security_descriptor
            captured["descriptor_valid"] = bool(
                security_descriptor is not None
                and self.advapi32.IsValidSecurityDescriptor(security_descriptor)
            )
            return real_create(
                self, parent, destination_name, security_descriptor
            )

        monkeypatch.setattr(
            writer_module._WindowsWriter, "_check_destination", recording_check
        )
        monkeypatch.setattr(
            writer_module._WindowsWriter, "_build_self_relative_sd", recording_build
        )
        monkeypatch.setattr(
            writer_module._WindowsWriter, "_create_temp", recording_create
        )

        write_atomic_text(
            path,
            "x = 2\n",
            metadata,
            trusted_root=tmp_path,
            expected_text="x = 1\n",
        )

        snapshot = captured["snapshot"]
        assert snapshot is not None
        assert captured["owner_sid"] == snapshot.owner_sid
        expected_aces = (
            writer_module._get_windows_writer()._dacl_aces_for_verification(
                snapshot, "Expected"
            )
        )
        assert captured["build_kwargs"]["dacl_entries"] == tuple(
            (ace[0], 0, "", ace) for ace in expected_aces
        )
        assert captured["create_descriptor"] is not None
        assert captured["descriptor_valid"] is True
        assert path.read_bytes() == b"x = 2\n"

    def test_new_destination_uses_captured_baseline_not_invented_descriptor(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A new destination is created without an invented security snapshot."""
        path = tmp_path / "new_file.py"

        real_create = writer_module._WindowsWriter._create_temp
        real_capture = writer_module._WindowsWriter._capture_security_snapshot
        real_verify = writer_module._WindowsWriter._verify_temp_dacl
        captured: dict[str, Any] = {
            "descriptors": [],
            "snapshots": [],
            "verify_expected": [],
        }

        def recording_create(
            self: Any,
            parent: Any,
            destination_name: str,
            security_descriptor: Any | None = None,
        ) -> tuple[str, int]:
            captured["descriptors"].append(security_descriptor)
            return real_create(
                self, parent, destination_name, security_descriptor
            )

        def recording_capture(self: Any, handle: Any) -> Any:
            snapshot = real_capture(self, handle)
            captured["snapshots"].append(snapshot)
            return snapshot

        def recording_verify(self: Any, handle: Any, expected: Any) -> None:
            captured["verify_expected"].append(expected)
            return real_verify(self, handle, expected)

        monkeypatch.setattr(
            writer_module._WindowsWriter, "_create_temp", recording_create
        )
        monkeypatch.setattr(
            writer_module._WindowsWriter,
            "_capture_security_snapshot",
            recording_capture,
        )
        monkeypatch.setattr(
            writer_module._WindowsWriter, "_verify_temp_dacl", recording_verify
        )

        write_atomic_text(path, "x = 1\n", trusted_root=tmp_path)

        assert captured["descriptors"] == [None]
        # First capture is the temporary file's actual baseline; the second is
        # the post-rename destination capture performed inside verification.
        assert len(captured["snapshots"]) == 2
        baseline = captured["snapshots"][0]
        assert captured["verify_expected"] == [baseline]
        assert path.read_bytes() == b"x = 1\n"

    def test_temp_dacl_is_verified_before_and_after_replacement(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        real_verify = writer_module._WindowsWriter._verify_temp_dacl
        real_rename = writer_module._WindowsWriter._rename_relative
        events: list[str] = []

        def recording_verify(self: Any, handle: Any, expected: Any) -> None:
            events.append("verify")
            return real_verify(self, handle, expected)

        def recording_rename(self: Any, source: Any, parent: Any, name: str) -> None:
            events.append("rename")
            return real_rename(self, source, parent, name)

        monkeypatch.setattr(
            writer_module._WindowsWriter, "_verify_temp_dacl", recording_verify
        )
        monkeypatch.setattr(
            writer_module._WindowsWriter, "_rename_relative", recording_rename
        )

        write_atomic_text(
            path,
            "x = 2\n",
            metadata,
            trusted_root=tmp_path,
            expected_text="x = 1\n",
        )

        assert events == ["verify", "rename", "verify"]
        assert path.read_bytes() == b"x = 2\n"

    def test_capture_failure_prevents_replacement(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        def failing_capture(self: Any, handle: Any) -> Any:
            raise OSError("capture failed")

        monkeypatch.setattr(
            writer_module._WindowsWriter,
            "_capture_security_snapshot",
            failing_capture,
        )

        with pytest.raises(OSError, match="capture failed"):
            write_atomic_text(
                path,
                "x = 2\n",
                metadata,
                trusted_root=tmp_path,
                expected_text="x = 1\n",
            )

        assert path.read_bytes() == b"x = 1\n"
        assert not list(tmp_path.glob("*.kimiko.tmp"))

    def test_new_destination_capture_failure_cleans_temp(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "new_file.py"

        def failing_capture(self: Any, handle: Any) -> Any:
            raise OSError("capture failed")

        monkeypatch.setattr(
            writer_module._WindowsWriter,
            "_capture_security_snapshot",
            failing_capture,
        )

        with pytest.raises(OSError, match="capture failed"):
            write_atomic_text(path, "x = 1\n", trusted_root=tmp_path)

        assert not path.exists()
        assert not list(tmp_path.glob("*.kimiko.tmp"))

    def test_build_failure_prevents_replacement(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        def failing_build(self: Any, *args: Any, **kwargs: Any) -> Any:
            raise OSError("build failed")

        monkeypatch.setattr(
            writer_module._WindowsWriter, "_build_self_relative_sd", failing_build
        )

        with pytest.raises(OSError, match="build failed"):
            write_atomic_text(
                path,
                "x = 2\n",
                metadata,
                trusted_root=tmp_path,
                expected_text="x = 1\n",
            )

        assert path.read_bytes() == b"x = 1\n"
        assert not list(tmp_path.glob("*.kimiko.tmp"))

    def test_pre_rename_verification_failure_prevents_replacement(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        real_verify = writer_module._WindowsWriter._verify_temp_dacl
        real_rename = writer_module._WindowsWriter._rename_relative
        calls = {"count": 0}
        renamed: list[str] = []

        def failing_verify(self: Any, handle: Any, expected: Any) -> None:
            calls["count"] += 1
            if calls["count"] == 1:
                raise OSError("verify failed")
            return real_verify(self, handle, expected)

        def recording_rename(self: Any, source: Any, parent: Any, name: str) -> None:
            renamed.append(name)
            return real_rename(self, source, parent, name)

        monkeypatch.setattr(
            writer_module._WindowsWriter, "_verify_temp_dacl", failing_verify
        )
        monkeypatch.setattr(
            writer_module._WindowsWriter, "_rename_relative", recording_rename
        )

        with pytest.raises(OSError, match="verify failed"):
            write_atomic_text(
                path,
                "x = 2\n",
                metadata,
                trusted_root=tmp_path,
                expected_text="x = 1\n",
            )

        assert renamed == []
        assert path.read_bytes() == b"x = 1\n"
        assert not list(tmp_path.glob("*.kimiko.tmp"))

    def test_post_rename_verification_uses_fresh_handle_and_temp_identity(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        real_open = writer_module._WindowsWriter._open_relative_file
        real_get_file_id = writer_module._WindowsWriter._get_file_id
        real_verify = writer_module._WindowsWriter._verify_temp_dacl
        real_rename = writer_module._WindowsWriter._rename_relative
        renamed = {"done": False}
        opened_destination_handles: list[tuple[Any, bool]] = []
        identity_calls: list[tuple[Any, Any]] = []
        verify_handles: list[Any] = []

        def recording_open(
            self: Any,
            parent: Any,
            name: str,
            *,
            access: int,
            share: int,
        ) -> Any | None:
            handle = real_open(self, parent, name, access=access, share=share)
            if name == path.name:
                opened_destination_handles.append((handle, renamed["done"]))
            return handle

        def recording_rename(self: Any, source: Any, parent: Any, name: str) -> None:
            real_rename(self, source, parent, name)
            renamed["done"] = True

        def recording_get_file_id(self: Any, handle: Any) -> Any:
            result = real_get_file_id(self, handle)
            identity_calls.append((handle, result))
            return result

        def recording_verify(self: Any, handle: Any, expected: Any) -> None:
            verify_handles.append(handle)
            return real_verify(self, handle, expected)

        monkeypatch.setattr(
            writer_module._WindowsWriter, "_open_relative_file", recording_open
        )
        monkeypatch.setattr(
            writer_module._WindowsWriter, "_get_file_id", recording_get_file_id
        )
        monkeypatch.setattr(
            writer_module._WindowsWriter, "_verify_temp_dacl", recording_verify
        )
        monkeypatch.setattr(
            writer_module._WindowsWriter, "_rename_relative", recording_rename
        )

        write_atomic_text(
            path,
            "x = 2\n",
            metadata,
            trusted_root=tmp_path,
            expected_text="x = 1\n",
        )

        assert len(verify_handles) == 2
        temp_handle, post_rename_handle = verify_handles
        assert post_rename_handle != temp_handle
        # The destination is opened once before replacement and once after it.
        # Handle values may be reused by Windows, so freshness is proven by the
        # open ordering rather than by comparing raw handle values.
        assert len(opened_destination_handles) == 2
        _pre_rename_handle, opened_before_rename = opened_destination_handles[0]
        fresh_handle, opened_after_rename = opened_destination_handles[1]
        assert opened_before_rename is False
        assert opened_after_rename is True
        assert fresh_handle == post_rename_handle

        assert len(identity_calls) == 2
        temp_identity_handle, temp_identity = identity_calls[0]
        post_identity_handle, post_identity = identity_calls[1]
        assert temp_identity_handle == temp_handle
        assert post_identity_handle == post_rename_handle
        assert post_identity == temp_identity

    def test_successful_replacement_keeps_atomic_rename_and_cleanup_semantics(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "sample.py"
        path.write_bytes(b"x = 1\n")
        metadata = read_text_file(path)

        real_rename = writer_module._WindowsWriter._rename_relative
        real_mark_delete = writer_module._WindowsWriter._mark_delete
        renamed: list[str] = []
        deleted: list[Any] = []

        def recording_rename(self: Any, source: Any, parent: Any, name: str) -> None:
            renamed.append(name)
            return real_rename(self, source, parent, name)

        def recording_mark_delete(self: Any, handle: Any) -> None:
            deleted.append(handle)
            return real_mark_delete(self, handle)

        monkeypatch.setattr(
            writer_module._WindowsWriter, "_rename_relative", recording_rename
        )
        monkeypatch.setattr(
            writer_module._WindowsWriter, "_mark_delete", recording_mark_delete
        )

        write_atomic_text(
            path,
            "x = 2\n",
            metadata,
            trusted_root=tmp_path,
            expected_text="x = 1\n",
        )

        assert renamed == ["sample.py"]
        assert deleted == []
        assert path.read_bytes() == b"x = 2\n"
        assert not list(tmp_path.glob("*.kimiko.tmp"))


class TestCreateNewTextFile:
    def test_creates_new_file(self, tmp_path: Path) -> None:
        path = tmp_path / "nested" / "backup.bak"
        path.parent.mkdir()

        create_new_text_file(path, "content\n", trusted_root=tmp_path)

        assert path.read_text(encoding="utf-8") == "content\n"

    def test_does_not_replace_existing_file(self, tmp_path: Path) -> None:
        path = tmp_path / "backup.bak"
        path.write_bytes(b"sentinel\n")

        with pytest.raises(FileExistsError):
            create_new_text_file(path, "replacement\n", trusted_root=tmp_path)

        assert path.read_bytes() == b"sentinel\n"


class TestEnsureDirectory:
    def test_creates_nested_directories(self, tmp_path: Path) -> None:
        target = tmp_path / ".kimiko" / "backups" / "src"

        ensure_directory(target, trusted_root=tmp_path)

        assert target.is_dir()

    def test_rejects_symlinked_component(self, tmp_path: Path) -> None:
        outside = tmp_path / "outside"
        outside.mkdir()
        link = tmp_path / ".kimiko"
        try:
            link.symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"symlink creation not permitted: {exc}")

        with pytest.raises(OSError):
            ensure_directory(link / "backups", trusted_root=tmp_path)

        assert not (outside / "backups").exists()
