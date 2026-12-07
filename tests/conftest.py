"""Shared pytest fixtures and synthetic binary helpers for hermitcore tests."""

from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
ROOT_SRC = ROOT_DIR / "src"
for _p in (str(ROOT_DIR), str(ROOT_SRC)):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def make_pe_binary(
    machine: int = 0x014C,
    is_dll: bool = True,
    imported_dlls: list[bytes] | None = None,
    imported_symbols: list[bytes] | None = None,
    delay_dlls: list[bytes] | None = None,
    exported_symbols: list[bytes] | None = None,
    subsystem: int = 2,
) -> bytes:
    """Build a synthetic valid PE32/PE32+ file with optional import, delay-load, and export tables."""
    is_64 = machine in (0x8664, 0xAA64)
    e_lfanew = 0x80
    dos = bytearray(e_lfanew)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, e_lfanew)

    characteristics = 0x0002 | (0x2000 if is_dll else 0) | (0x0020 if is_64 else 0x0100)
    opt_size = 240 if is_64 else 224
    pe_coff = struct.pack(
        "<4sHHIIIHH",
        b"PE\x00\x00",
        machine,
        1,
        0x5F000001,
        0,
        0,
        opt_size,
        characteristics,
    )

    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, 0x20B if is_64 else 0x10B)
    struct.pack_into("<H", opt, 68, subsystem)
    num_rva_off = 108 if is_64 else 92
    dd_off = 112 if is_64 else 96
    struct.pack_into("<I", opt, num_rva_off, 16)

    # Single .rdata section at RVA 0x1000, file offset 0x200, size 0x1000
    sec_rva = 0x1000
    sec_raw = 0x200
    sec_size = 0x1000
    sec_data = bytearray(sec_size)
    cursor = 0x400  # string/data pool starts at offset 0x400 inside section

    def alloc_bytes(blob: bytes) -> int:
        nonlocal cursor
        rva = sec_rva + cursor
        sec_data[cursor : cursor + len(blob)] = blob
        cursor += len(blob)
        if cursor % 8:
            cursor += 8 - (cursor % 8)
        return rva

    # Standard Import Directory at section offset 0x000
    if imported_dlls:
        struct.pack_into("<II", opt, dd_off + 1 * 8, sec_rva + 0x000, (len(imported_dlls) + 1) * 20)
        for idx, dll_b in enumerate(imported_dlls):
            name_rva = alloc_bytes(dll_b + b"\x00")
            ilt_rva = 0
            if idx == 0 and imported_symbols:
                # Write hint/name entries and ILT array
                entry_sz = 8 if is_64 else 4
                sym_rvas = [alloc_bytes(b"\x00\x00" + sym + b"\x00") for sym in imported_symbols]
                # Include one ordinal-only entry to exercise ordinal skipping
                ord_val = (1 << 63 | 1) if is_64 else (1 << 31 | 1)
                thunk_blob = bytearray((len(sym_rvas) + 2) * entry_sz)
                fmt = "<Q" if is_64 else "<I"
                for s_idx, srva in enumerate(sym_rvas):
                    struct.pack_into(fmt, thunk_blob, s_idx * entry_sz, srva)
                struct.pack_into(fmt, thunk_blob, len(sym_rvas) * entry_sz, ord_val)
                ilt_rva = alloc_bytes(bytes(thunk_blob))
            struct.pack_into("<IIIII", sec_data, idx * 20, ilt_rva, 0, 0, name_rva, 0)

    # Delay-Load Import Directory at section offset 0x180
    if delay_dlls:
        struct.pack_into("<II", opt, dd_off + 13 * 8, sec_rva + 0x180, (len(delay_dlls) + 1) * 32)
        for idx, dll_b in enumerate(delay_dlls):
            name_rva = alloc_bytes(dll_b + b"\x00")
            # grAttrs = 1 (dlattrRva), rvaDLLName = name_rva
            struct.pack_into("<II", sec_data, 0x180 + idx * 32, 1, name_rva)

    # Export Directory at section offset 0x280
    if exported_symbols:
        struct.pack_into("<II", opt, dd_off + 0 * 8, sec_rva + 0x280, 40)
        sym_rvas = [alloc_bytes(sym + b"\x00") for sym in exported_symbols]
        names_arr = bytearray(len(sym_rvas) * 4)
        for s_idx, srva in enumerate(sym_rvas):
            struct.pack_into("<I", names_arr, s_idx * 4, srva)
        addr_names_rva = alloc_bytes(bytes(names_arr))
        struct.pack_into(
            "<IIIII",
            sec_data,
            0x280 + 20,
            len(exported_symbols),
            len(exported_symbols),
            0,
            addr_names_rva,
            0,
        )

    sec_hdr = bytearray(40)
    sec_hdr[0:6] = b".rdata"
    struct.pack_into("<IIII", sec_hdr, 8, sec_size, sec_rva, sec_size, sec_raw)

    headers = dos + pe_coff + opt + sec_hdr
    pad = bytearray(sec_raw - len(headers))
    return bytes(headers + pad + sec_data)


def make_coff_archive(members: list[tuple[str, bytes]]) -> bytes:
    """Build a valid COFF `!<arch>\\n` archive containing arbitrary member payloads."""
    chunks = [b"!<arch>\n"]
    for name, payload in members:
        hdr = f"{name:<16}{'0':<12}{'0':<6}{'0':<6}{'100644':<8}{len(payload):<10}`\n".encode("ascii")
        chunks.append(hdr)
        chunks.append(payload)
        if len(payload) % 2 == 1:
            chunks.append(b"\n")
    return b"".join(chunks)


def make_coff_obj_payload(machine: int = 0x014C, anon_version: int | None = None) -> bytes:
    """Build a regular COFF .obj header or ANON_OBJECT_HEADER (LTCG / BigObj)."""
    if anon_version is not None:
        return struct.pack("<HHHHIII", 0x0000, 0xFFFF, anon_version, machine, 0, 0, 0)
    return struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, 0, 0)


def make_coff_import_payload(symbol: str, dll_name: str, machine: int = 0x014C) -> bytes:
    """Build an MSVC IMPORT_OBJECT_HEADER (Version=0) payload."""
    sym_b = symbol.encode("ascii")
    dll_b = dll_name.encode("ascii")
    return (
        struct.pack("<HHHHIII", 0x0000, 0xFFFF, 0, machine, 0, len(sym_b) + len(dll_b) + 2, 0)
        + sym_b
        + b"\x00"
        + dll_b
        + b"\x00"
    )


@pytest.fixture(scope="session", autouse=True)
def _isolate_hermitcore_session_home(tmp_path_factory: pytest.TempPathFactory) -> None:
    """Session-wide safety net so even background daemon threads during pytest NEVER touch ~/.hermitcore."""
    import os

    sess_home = tmp_path_factory.mktemp("_pytest_hermitcore_session")
    os.environ["HERMITCORE_HOME"] = str(sess_home)
    os.environ["HERMITCORE_KB_SNAPSHOTS_DIR"] = str(sess_home / "knowledge_snapshots")
    os.environ["HERMITCORE_VULN_DB_DIR"] = str(sess_home / "vuln_intel")


@pytest.fixture(autouse=True)
def _isolate_hermitcore_user_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Per-test isolation of HERMITCORE_HOME, KB snapshots, and vuln DB."""
    isolated = tmp_path / "_pytest_hermitcore_home"
    monkeypatch.setenv("HERMITCORE_HOME", str(isolated))
    monkeypatch.setenv("HERMITCORE_KB_SNAPSHOTS_DIR", str(isolated / "knowledge_snapshots"))
    monkeypatch.setenv("HERMITCORE_VULN_DB_DIR", str(isolated / "vuln_intel"))


@pytest.fixture
def synthetic_workspace(tmp_path: Path) -> Path:
    """Materialize the full synthetic legacy ecosystem inside pytest `tmp_path`."""
    from tests.fixtures.fixture_builder import populate_synthetic_ecosystem

    ws = tmp_path / "synthetic_ws"
    populate_synthetic_ecosystem(ws, include_corrupt_artifact=False)
    return ws
