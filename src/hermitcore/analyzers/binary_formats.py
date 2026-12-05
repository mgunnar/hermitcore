"""Static PE (.exe/.dll/.ocx) and COFF (.lib/.obj) binary inspector and x86/x64 compatibility matrix."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import BinaryIO

from hermitcore.analyzers.effort import estimate_rule_effort
from hermitcore.config import AuditConfig
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.graph.builder import ensure_binary_graph_node
from hermitcore.models.audit import (
    ArchitectureCompatibilityRow,
    AuditResult,
    BinaryArtifact,
)
from hermitcore.models.dependency import DependencyEdge, GraphNode
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.models.project import Project
from hermitcore.platform.windows.constants import OS_SYSTEM_DLLS, STANDARD_WINDOWS_SDK_LIBS
from hermitcore.rules import LoadedCatalog
from hermitcore.util.hashing import sha256_file
from hermitcore.util.safe_paths import (
    canonical_key,
    is_within_authorized_roots,
    stable_id_from_path,
)

MACHINE_MAP: dict[int, str] = {
    0x014C: "x86",
    0x8664: "x64",
    0xAA64: "ARM64",
    0x01C0: "ARM",
    0x01C4: "ARM",
}

SUBSYSTEM_MAP: dict[int, str] = {
    1: "Native",
    2: "WindowsGUI",
    3: "WindowsCUI",
}


def _read_c_string(fp: BinaryIO, offset: int, max_len: int = 128) -> str:
    if offset < 0:
        return ""
    fp.seek(offset)
    raw = fp.read(max_len)
    nul = raw.find(b"\x00")
    if nul != -1:
        raw = raw[:nul]
    try:
        return raw.decode("ascii", errors="replace").strip()
    except Exception:
        return ""


def _rva_to_offset(rva: int, sections: list[tuple[int, int, int, int]]) -> int | None:
    if rva <= 0:
        return None
    for va, vsize, raw_ptr, raw_size in sections:
        span = max(vsize, raw_size)
        if va <= rva < va + span:
            off = raw_ptr + (rva - va)
            if off >= 0:
                return off
    return None


def inspect_pe_file(path: Path) -> BinaryArtifact:
    """Statically inspect a PE (.exe/.dll/.ocx) header, machine, imports, delay-imports, and exports."""
    ext = path.suffix.lower().lstrip(".") or "pe"
    art = BinaryArtifact(
        id=stable_id_from_path("bin", path),
        path=str(path),
        name=path.name,
        artifact_type=ext if ext in ("exe", "dll", "ocx") else "other_binary",
        architecture="unknown",
        parse_status="unknown_format",
    )

    try:
        file_size = path.stat().st_size
        if file_size < 64:
            art.parse_status = "truncated"
            art.notes = f"File size ({file_size}B) smaller than DOS header."
            return art

        with path.open("rb") as fp:
            dos = fp.read(64)
            if dos[:2] != b"MZ":
                art.parse_status = "unknown_format"
                art.notes = "Missing MZ DOS signature."
                return art

            (e_lfanew,) = struct.unpack_from("<I", dos, 0x3C)
            if e_lfanew + 24 > file_size:
                art.parse_status = "truncated"
                art.notes = "Invalid or truncated e_lfanew offset."
                return art

            fp.seek(e_lfanew)
            pe_hdr = fp.read(24)
            if len(pe_hdr) < 24 or pe_hdr[:4] != b"PE\x00\x00":
                art.parse_status = "unknown_format"
                art.notes = "Missing PE\\0\\0 signature."
                return art

            machine, num_sections, timestamp, _sym_ptr, _num_syms, opt_size, characteristics = (
                struct.unpack_from("<HHIIIHH", pe_hdr, 4)
            )
            art.architecture = MACHINE_MAP.get(machine, "unknown")
            art.timestamp_raw = timestamp
            art.is_large_address_aware = bool(characteristics & 0x0020)
            if characteristics & 0x2000 and art.artifact_type not in ("dll", "ocx"):
                art.artifact_type = "dll"
            art.parse_status = "ok"
            art.notes = "PE timestamp recorded (note: may be deterministic/reproducible build value)."

            if opt_size < 24 or e_lfanew + 24 + opt_size > file_size:
                return art

            opt = fp.read(opt_size)
            if len(opt) < 24:
                return art
            (magic,) = struct.unpack_from("<H", opt, 0)
            is_pe32_plus = magic == 0x20B
            is_pe32 = magic == 0x10B
            if not (is_pe32 or is_pe32_plus):
                return art

            if len(opt) >= 70:
                (subsys,) = struct.unpack_from("<H", opt, 68)
                art.pe_subsystem = SUBSYSTEM_MAP.get(subsys, str(subsys))

            dd_offset = 112 if is_pe32_plus else 96
            num_rva_offset = 108 if is_pe32_plus else 92
            if len(opt) < dd_offset:
                return art
            (num_dirs,) = struct.unpack_from("<I", opt, num_rva_offset)
            num_dirs = min(num_dirs, 16, (len(opt) - dd_offset) // 8)
            data_dirs: list[tuple[int, int]] = []
            for i in range(num_dirs):
                rva, sz = struct.unpack_from("<II", opt, dd_offset + i * 8)
                data_dirs.append((rva, sz))

            # Read section headers
            sec_table_off = e_lfanew + 24 + opt_size
            fp.seek(sec_table_off)
            sections: list[tuple[int, int, int, int]] = []
            for _ in range(min(num_sections, 96)):
                sh = fp.read(40)
                if len(sh) < 40:
                    break
                vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", sh, 8)
                sections.append((va, vsize, raw_ptr, raw_size))

            # 1. Standard Import Table (index 1)
            if len(data_dirs) > 1 and data_dirs[1][0] > 0:
                imp_off = _rva_to_offset(data_dirs[1][0], sections)
                if imp_off is not None and imp_off + 20 <= file_size:
                    for idx in range(256):
                        pos = imp_off + idx * 20
                        if pos + 20 > file_size:
                            break
                        fp.seek(pos)
                        desc = fp.read(20)
                        if len(desc) < 20:
                            break
                        ilt_rva, _ts, _fwd, name_rva, iat_rva = struct.unpack("<IIIII", desc)
                        if ilt_rva == 0 and name_rva == 0 and iat_rva == 0:
                            break
                        name_off = _rva_to_offset(name_rva, sections)
                        if name_off is not None and name_off < file_size:
                            dll_name = _read_c_string(fp, name_off, 128)
                            if dll_name and dll_name not in art.imported_dlls:
                                art.imported_dlls.append(dll_name)
                        thunk_rva = ilt_rva or iat_rva
                        if thunk_rva and len(art.imported_symbols_sample) < 30:
                            _extract_pe_thunk_symbols(
                                fp, thunk_rva, is_pe32_plus, sections, file_size, art.imported_symbols_sample
                            )

            # 2. Delay-Load Import Table (index 13)
            if len(data_dirs) > 13 and data_dirs[13][0] > 0:
                dly_off = _rva_to_offset(data_dirs[13][0], sections)
                if dly_off is not None and dly_off + 32 <= file_size:
                    for idx in range(128):
                        pos = dly_off + idx * 32
                        if pos + 32 > file_size:
                            break
                        fp.seek(pos)
                        ddesc = fp.read(32)
                        if len(ddesc) < 32:
                            break
                        attrs, dll_name_rva = struct.unpack_from("<II", ddesc, 0)
                        if attrs == 0 and dll_name_rva == 0:
                            break
                        # RVA-based delay descriptor has bit 0 set (`dlattrRva = 1`)
                        if attrs & 1:
                            noff = _rva_to_offset(dll_name_rva, sections)
                            if noff is not None and noff < file_size:
                                dname = _read_c_string(fp, noff, 128)
                                if dname and dname not in art.delay_loaded_dlls:
                                    art.delay_loaded_dlls.append(dname)

            # 3. Export Table (index 0)
            if len(data_dirs) > 0 and data_dirs[0][0] > 0:
                exp_off = _rva_to_offset(data_dirs[0][0], sections)
                if exp_off is not None and exp_off + 40 <= file_size:
                    fp.seek(exp_off)
                    exp_hdr = fp.read(40)
                    if len(exp_hdr) == 40:
                        num_funcs, num_names, _addr_funcs, addr_names, _addr_ords = (
                            struct.unpack_from("<IIIII", exp_hdr, 20)
                        )
                        art.exported_symbol_count = int(num_funcs)
                        names_off = _rva_to_offset(addr_names, sections)
                        if names_off is not None and names_off < file_size:
                            for idx in range(min(num_names, 40)):
                                if names_off + (idx + 1) * 4 > file_size:
                                    break
                                fp.seek(names_off + idx * 4)
                                (sym_rva,) = struct.unpack("<I", fp.read(4))
                                sym_off = _rva_to_offset(sym_rva, sections)
                                if sym_off is not None and sym_off < file_size:
                                    sname = _read_c_string(fp, sym_off, 128)
                                    if sname:
                                        art.exported_symbols_sample.append(sname)
    except OSError as exc:
        art.parse_status = "inaccessible"
        art.notes = str(exc)
    except Exception as exc:
        art.parse_status = "corrupted"
        art.notes = f"PE parse error: {exc}"

    return art


def _extract_pe_thunk_symbols(
    fp: BinaryIO,
    thunk_rva: int,
    is_pe32_plus: bool,
    sections: list[tuple[int, int, int, int]],
    file_size: int,
    out_list: list[str],
) -> None:
    toff = _rva_to_offset(thunk_rva, sections)
    if toff is None:
        return
    entry_size = 8 if is_pe32_plus else 4
    ord_mask = 1 << 63 if is_pe32_plus else 1 << 31
    for i in range(16):
        if len(out_list) >= 30 or toff + (i + 1) * entry_size > file_size:
            break
        fp.seek(toff + i * entry_size)
        raw_entry = fp.read(entry_size)
        if len(raw_entry) < entry_size:
            break
        (val,) = struct.unpack("<Q" if is_pe32_plus else "<I", raw_entry)
        if val == 0:
            break
        if val & ord_mask:
            continue
        hint_name_off = _rva_to_offset(int(val & 0x7FFFFFFF), sections)
        if hint_name_off is not None and hint_name_off + 3 < file_size:
            sym = _read_c_string(fp, hint_name_off + 2, 128)
            if sym and sym not in out_list:
                out_list.append(sym)


def inspect_coff_lib_or_obj(path: Path) -> BinaryArtifact:
    """Statically inspect a COFF `.lib` archive (distinguishing static vs import lib) or `.obj`."""
    ext = path.suffix.lower()
    art = BinaryArtifact(
        id=stable_id_from_path("bin", path),
        path=str(path),
        name=path.name,
        artifact_type="obj" if ext == ".obj" else "unknown_lib",
        architecture="unknown",
        parse_status="unknown_format",
    )

    try:
        file_size = path.stat().st_size
        if file_size == 0:
            art.parse_status = "empty"
            art.notes = "Empty binary file (0 bytes)."
            return art

        with path.open("rb") as fp:
            if ext == ".obj":
                hdr = fp.read(20)
                if len(hdr) < 20:
                    art.parse_status = "truncated"
                    return art
                sig1, sig2 = struct.unpack_from("<HH", hdr, 0)
                if sig1 == 0x0000 and sig2 == 0xFFFF:
                    (_ver, machine) = struct.unpack_from("<HH", hdr, 4)
                else:
                    machine = sig1
                arch = MACHINE_MAP.get(machine, "unknown")
                art.architecture = arch
                art.parse_status = "ok" if arch != "unknown" else "unknown_format"
                return art

            # .lib COFF archive
            magic = fp.read(8)
            if magic != b"!<arch>\n":
                art.parse_status = "unknown_format"
                art.notes = "File does not begin with COFF '!<arch>\\n' signature (may be OMF/Borland or non-archive)."
                return art

            pos = 8
            machines_seen: set[str] = set()
            saw_import_header = False
            saw_static_coff = False
            member_count = 0
            target_dlls: list[str] = []

            while pos + 60 <= file_size and member_count < 10_000:
                if pos % 2 == 1:
                    pos += 1
                if pos + 60 > file_size:
                    break
                fp.seek(pos)
                mhdr = fp.read(60)
                if len(mhdr) < 60 or mhdr[58:60] != b"`\n":
                    art.parse_status = "truncated"
                    art.notes = f"Malformed archive member header at offset {pos}."
                    break

                raw_name = mhdr[0:16].decode("ascii", errors="replace").strip()
                size_str = mhdr[48:58].decode("ascii", errors="replace").strip()
                try:
                    msize = int(size_str)
                except ValueError:
                    art.parse_status = "corrupted"
                    break

                payload_off = pos + 60
                if payload_off + msize > file_size:
                    art.parse_status = "truncated"
                    art.notes = "Archive member extends past end of file."
                    break

                # Skip archive linker symbol tables ("/" and "//")
                if raw_name not in ("/", "//") and msize >= 20:
                    member_count += 1
                    fp.seek(payload_off)
                    probe = fp.read(min(msize, 256))
                    sig1, sig2 = struct.unpack_from("<HH", probe, 0)
                    if sig1 == 0x0000 and sig2 == 0xFFFF:
                        ver, machine = struct.unpack_from("<HH", probe, 4)
                        m_arch = MACHINE_MAP.get(machine, "unknown")
                        if m_arch != "unknown":
                            machines_seen.add(m_arch)
                        if ver == 0:
                            # Short IMPORT_OBJECT_HEADER: followed by SymbolName\0DLLName\0
                            saw_import_header = True
                            parts = probe[20:].split(b"\x00")
                            if len(parts) >= 2:
                                sym_s = parts[0].decode("ascii", errors="replace").strip()
                                dll_s = parts[1].decode("ascii", errors="replace").strip()
                                if dll_s and dll_s not in target_dlls:
                                    target_dlls.append(dll_s)
                                if sym_s and len(art.exported_symbols_sample) < 30 and sym_s not in art.exported_symbols_sample:
                                    art.exported_symbols_sample.append(sym_s)
                        else:
                            # ANON_OBJECT_HEADER (LTCG /GL or /bigobj)
                            saw_static_coff = True
                    else:
                        m_arch = MACHINE_MAP.get(sig1, "unknown")
                        if m_arch != "unknown":
                            machines_seen.add(m_arch)
                            saw_static_coff = True

                pos = payload_off + msize

            art.member_count = member_count
            art.target_dll_from_import_lib = target_dlls
            if saw_import_header and saw_static_coff:
                art.artifact_type = "mixed_lib"
            elif saw_import_header:
                art.artifact_type = "import_lib"
            elif saw_static_coff:
                art.artifact_type = "static_lib"
            else:
                art.artifact_type = "unknown_lib"

            if len(machines_seen) == 1:
                art.architecture = next(iter(machines_seen))
            elif len(machines_seen) > 1:
                art.architecture = "mixed"
            else:
                art.architecture = "unknown"

            if art.parse_status == "unknown_format":
                art.parse_status = "ok" if art.architecture != "unknown" else "unknown_members"
    except OSError as exc:
        art.parse_status = "inaccessible"
        art.notes = str(exc)
    except Exception as exc:
        art.parse_status = "corrupted"
        art.notes = f"COFF archive parse error: {exc}"

    return art


def _matches_configured_legacy_32bit(art: BinaryArtifact, config: AuditConfig) -> bool:
    hint = config.legacy_32bit_library
    name_l = art.name.lower()
    stem_l = Path(art.name).stem.lower()
    path_l = art.path.lower()

    for n in (*hint.names, *hint.dlls, *hint.libs):
        nl = n.lower()
        if nl and (nl == name_l or nl == stem_l or nl in name_l):
            return True
    for p in hint.paths:
        if p and p.lower() in path_l:
            return True
    for sym in hint.exported_symbols:
        if sym in art.exported_symbols_sample:
            return True
    return False


def run_binary_and_arch_matrix_analysis(
    root: Path,
    authorized_roots: list[Path],
    config: AuditConfig,
    catalog: LoadedCatalog,
    result: AuditResult,
    consolidator: AuditConsolidator | None = None,
    context: AnalysisContext | None = None,
) -> None:
    """Inspect discovered/referenced binaries, add PE import edges, and build x86/x64 compatibility matrix."""
    del root, catalog, context
    candidate_paths: dict[str, Path] = {}

    for df in result.discovered_files:
        if df.category == "binary" and df.status != "inaccessible":
            p = Path(df.path)
            candidate_paths[canonical_key(p)] = p

    # Also include directly referenced binaries in project configs even if inside excluded Debug/Release dirs
    proj_refs_by_canon: dict[str, set[str]] = {}
    for proj in result.projects:
        for cd in proj.configurations.values():
            for rv in (
                *cd.link_dependencies,
                *([cd.output_file] if cd.output_file else []),
                *([cd.import_library] if cd.import_library else []),
            ):
                if rv and rv.resolved and rv.status in ("resolved", "external_authorized"):
                    rp = Path(rv.resolved)
                    if is_within_authorized_roots(rp, authorized_roots):
                        try:
                            if rp.exists() and rp.is_file():
                                ck = canonical_key(rp)
                                candidate_paths[ck] = rp
                                proj_refs_by_canon.setdefault(ck, set()).add(proj.name)
                        except OSError:
                            pass

    workspace_proj_stems: set[str] = set()
    for p in result.projects:
        workspace_proj_stems.add(p.name.lower())
        for cd in p.configurations.values():
            if cd.target_name:
                workspace_proj_stems.add(cd.target_name.lower())

    file_df_by_canon = {canonical_key(df.path): df for df in result.discovered_files}
    nodes_by_id: dict[str, GraphNode] = {n.id: n for n in result.graph_nodes}
    binaries_by_canon: dict[str, BinaryArtifact] = {}
    binaries_by_name: dict[str, list[BinaryArtifact]] = {}

    for ck, bpath in sorted(candidate_paths.items()):
        ext = bpath.suffix.lower()
        if not config.inspect_binaries:
            art = BinaryArtifact(
                id=stable_id_from_path("bin", bpath),
                path=str(bpath),
                name=bpath.name,
                artifact_type=ext.lstrip(".") or "binary",
                architecture="unknown",
                parse_status="skipped_by_flag",
            )
        elif ext in (".exe", ".dll", ".ocx"):
            art = inspect_pe_file(bpath)
            result.coverage.binaries_inspected += 1
        elif ext in (".lib", ".obj"):
            art = inspect_coff_lib_or_obj(bpath)
            result.coverage.binaries_inspected += 1
        else:
            art = BinaryArtifact(
                id=stable_id_from_path("bin", bpath),
                path=str(bpath),
                name=bpath.name,
                artifact_type=ext.lstrip(".") or "other_binary",
                architecture="unknown",
                parse_status="not_pe_or_coff",
            )

        if art.architecture == "unknown" and ext in (".exe", ".dll", ".ocx", ".lib", ".obj"):
            result.coverage.binaries_unknown_arch += 1
        if art.parse_status in ("truncated", "corrupted", "inaccessible"):
            result.coverage.partial_audit = True

        if config.hash_binaries and art.parse_status != "inaccessible":
            try:
                art.sha256 = sha256_file(bpath)
            except OSError:
                pass

        art.referenced_by_projects = sorted(proj_refs_by_canon.get(ck, set()))
        art.has_matching_workspace_project = bpath.stem.lower() in workspace_proj_stems

        df = file_df_by_canon.get(ck)
        if df:
            if config.inspect_binaries and ext in (".exe", ".dll", ".ocx", ".lib", ".obj"):
                df.status = "analyzed"
                result.coverage.files_analyzed += 1
            if art.sha256:
                df.sha256 = art.sha256

        binaries_by_canon[ck] = art
        binaries_by_name.setdefault(bpath.name.lower(), []).append(art)
        ensure_binary_graph_node(nodes_by_id, bpath, arch=art.architecture)

    # Identify candidate legacy x86-only black-box libraries
    has_explicit_32bit_cfg = any(
        (
            config.legacy_32bit_library.names,
            config.legacy_32bit_library.paths,
            config.legacy_32bit_library.dlls,
            config.legacy_32bit_library.libs,
            config.legacy_32bit_library.exported_symbols,
        )
    )
    x64_stems = {
        Path(a.name).stem.lower()
        for a in binaries_by_canon.values()
        if a.architecture == "x64"
    }
    for art in binaries_by_canon.values():
        if art.artifact_type not in ("dll", "ocx", "static_lib", "import_lib", "mixed_lib"):
            continue
        if has_explicit_32bit_cfg:
            if _matches_configured_legacy_32bit(art, config):
                art.is_candidate_legacy_x86 = True
        else:
            stem_l = Path(art.name).stem.lower()
            if (
                art.architecture == "x86"
                and not art.has_matching_workspace_project
                and stem_l not in x64_stems
            ):
                art.is_candidate_legacy_x86 = True

    # Add PE imports_dll edges into the global graph
    for art in binaries_by_canon.values():
        if art.artifact_type not in ("exe", "dll", "ocx"):
            continue
        for imp_kind, dll_list in (
            ("pe_import", art.imported_dlls),
            ("pe_delay_import", art.delay_loaded_dlls),
        ):
            for dll_name in dll_list:
                dll_l = dll_name.lower()
                if dll_l in OS_SYSTEM_DLLS:
                    continue
                matched_arts = binaries_by_name.get(dll_l, [])
                if len(matched_arts) == 1:
                    result.dependency_edges.append(
                        DependencyEdge(
                            edge_id=f"E-{len(result.dependency_edges) + 1:05d}",
                            source_id=art.id,
                            target_id=matched_arts[0].id,
                            edge_type="imports_dll",
                            evidence_path=art.path,
                            resolution_status="resolved",
                            confidence="high",
                            context=imp_kind,
                        )
                    )
                else:
                    result.dependency_edges.append(
                        DependencyEdge(
                            edge_id=f"E-{len(result.dependency_edges) + 1:05d}",
                            source_id=art.id,
                            unresolved_target=dll_name,
                            edge_type="imports_dll",
                            evidence_path=art.path,
                            resolution_status="ambiguous" if len(matched_arts) > 1 else "unresolved",
                            confidence="high",
                            context=imp_kind,
                        )
                    )

    result.binaries = sorted(binaries_by_canon.values(), key=lambda b: (b.name.lower(), b.path))
    result.graph_nodes = list(nodes_by_id.values())

    # Build ArchitectureCompatibilityMatrix per (project, configuration) and emit x86/x64 findings
    _build_arch_compatibility_matrix(binaries_by_canon, binaries_by_name, result, consolidator=consolidator)


def _build_arch_compatibility_matrix(
    binaries_by_canon: dict[str, BinaryArtifact],
    binaries_by_name: dict[str, list[BinaryArtifact]],
    result: AuditResult,
    consolidator: AuditConsolidator | None = None,
) -> None:
    def _emit_bin_finding(f: Finding) -> None:
        if consolidator is not None:
            consolidator.add_finding(f)
        else:
            result.findings.append(f)
    # Collect runtime_load DLLs per project
    runtime_dlls_by_proj: dict[str, list[tuple[str, str, int | None]]] = {}
    for e in result.dependency_edges:
        if e.edge_type == "runtime_load" and e.unresolved_target:
            runtime_dlls_by_proj.setdefault(e.source_id, []).append(
                (e.unresolved_target, e.evidence_path, e.line_start)
            )

    for proj in result.projects:
        if proj.parse_status in ("failed", "unsupported"):
            continue
        sols = sorted({u.solution_name for u in proj.solutions_using_it})
        for cfg_name, cd in sorted(proj.configurations.items()):
            plat_l = cd.platform.lower()
            decl_arch = (
                "x86"
                if plat_l in ("win32", "x86")
                else "x64"
                if plat_l in ("x64", "amd64")
                else cd.platform or "unknown"
            )

            bin_deps_info: list[dict[str, str]] = []
            archs_seen: set[str] = set()
            has_unresolved_non_sdk = False
            has_x86_blackbox = False
            x86_blocker_evidences: list[EvidenceItem] = []

            for dep_rv in cd.link_dependencies:
                raw_d = dep_rv.raw.strip()
                if not raw_d or raw_d.startswith("cmake_package:"):
                    continue
                fname_l = Path(raw_d.replace("\\", "/")).name.lower()
                if fname_l in STANDARD_WINDOWS_SDK_LIBS:
                    continue

                matched_art: BinaryArtifact | None = None
                if dep_rv.resolved and canonical_key(dep_rv.resolved) in binaries_by_canon:
                    matched_art = binaries_by_canon[canonical_key(dep_rv.resolved)]
                elif fname_l in binaries_by_name and len(binaries_by_name[fname_l]) == 1:
                    matched_art = binaries_by_name[fname_l][0]

                if matched_art is not None:
                    bin_deps_info.append(
                        {"name": matched_art.name, "arch": matched_art.architecture, "type": matched_art.artifact_type}
                    )
                    archs_seen.add(matched_art.architecture)
                    if matched_art.is_candidate_legacy_x86:
                        has_x86_blackbox = True
                    if decl_arch == "x64" and matched_art.architecture == "x86":
                        x86_blocker_evidences.append(
                            EvidenceItem(
                                path=matched_art.path,
                                line_start=1,
                                snippet=f"{matched_art.name} ({matched_art.artifact_type}, arch=x86) linked in {cfg_name}",
                                property_name="AdditionalDependencies",
                                context=cfg_name,
                            )
                        )
                else:
                    # Check if matched to a workspace library project
                    stem_l = Path(fname_l).stem.lower()
                    ws_match = any(p.name.lower() == stem_l and p.id != proj.id for p in result.projects)
                    if ws_match:
                        bin_deps_info.append({"name": raw_d, "arch": "workspace_project", "type": "project_output"})
                    else:
                        has_unresolved_non_sdk = True
                        bin_deps_info.append({"name": raw_d, "arch": "unknown", "type": "unresolved"})

            # Also check runtime LoadLibrary DLLs in this project
            for dll_name, ev_path, ev_line in runtime_dlls_by_proj.get(proj.id, []):
                cands = binaries_by_name.get(dll_name.lower(), [])
                if len(cands) == 1:
                    da = cands[0]
                    bin_deps_info.append({"name": da.name, "arch": da.architecture, "type": "runtime_load_dll"})
                    archs_seen.add(da.architecture)
                    if da.is_candidate_legacy_x86:
                        has_x86_blackbox = True
                    if decl_arch == "x64" and da.architecture == "x86":
                        x86_blocker_evidences.append(
                            EvidenceItem(
                                path=ev_path,
                                line_start=ev_line,
                                line_end=ev_line,
                                snippet=f"LoadLibrary('{da.name}') -> PE x86 cannot load in x64 process",
                                context=cfg_name,
                            )
                        )

            known_archs = archs_seen - {"unknown"}
            if "mixed" in archs_seen or len(known_archs) > 1:
                static_res = "mixed_architecture"
            elif decl_arch == "x64" and "x86" in known_archs:
                static_res = "blocked_by_x86_dependency"
            elif decl_arch == "x86" and "x64" in known_archs:
                static_res = "likely_blocked"
            elif "unknown" in archs_seen or has_unresolved_non_sdk or decl_arch not in ("x86", "x64"):
                static_res = (
                    "likely_blocked"
                    if has_x86_blackbox
                    else ("compatible_by_architecture" if not bin_deps_info and decl_arch in ("x86", "x64") else "unknown")
                )
            else:
                static_res = "compatible_by_architecture"

            track = (
                "Track C (Worker IPC x86) / Track A (Win32 transition)"
                if (has_x86_blackbox or static_res == "blocked_by_x86_dependency")
                else "Track B (Portable to x64)"
                if decl_arch == "x64" or not has_unresolved_non_sdk
                else "Track A (Verify unresolved libs first)"
            )

            result.arch_compatibility_matrix.append(
                ArchitectureCompatibilityRow(
                    project_id=proj.id,
                    project_name=proj.name,
                    configuration_name=cfg_name,
                    declared_architecture=decl_arch,
                    binary_dependencies=bin_deps_info,
                    static_result=static_res,
                    migration_track=track,
                    explanation=(
                        "Confirmed x86 binary linked/loaded in x64 target."
                        if static_res == "blocked_by_x86_dependency"
                        else "Depends on x86-only external binary candidate."
                        if has_x86_blackbox
                        else "Static binary architecture check (does not prove ABI/CRT compatibility)."
                    ),
                )
            )

            if x86_blocker_evidences:
                _emit_bin_finding(
                    Finding(
                        finding_id=f"F-BIN-{len(result.findings) + 1:04d}",
                        rule_id="BIN-X86-IN-X64",
                        title=f"Proven x86 Binary Dependency Inside x64 Configuration: {proj.name} [{cfg_name}]",
                        description=(
                            f"Project '{proj.name}' ({cfg_name}, target=x64) links or dynamically loads "
                            "a verified 32-bit (x86) PE/COFF binary."
                        ),
                        category="binary_x64",
                        severity="Critical",
                        confidence="High",
                        status="Confirmed",
                        evidence=x86_blocker_evidences,
                        affected_projects=[proj.name],
                        affected_project_ids=[proj.id],
                        affected_solutions=sols,
                        affected_configurations=[cfg_name],
                        impact="Windows x64 processes cannot load 32-bit DLLs or link 32-bit static/import libraries directly (WOW64 applies to whole 32-bit processes only).",
                        recommendation="Provide an x64 build of the dependency, or isolate the 32-bit library inside an out-of-process x86 helper executable communicating over documented IPC.",
                        false_positive_notes="Conditional LoadLibrary path executed only in 32-bit builds.",
                        effort_estimate=estimate_rule_effort(
                            len(x86_blocker_evidences), 1, "Critical", "High", needs_external_info=True
                        ),
                        origin_component="platform.windows",
                        origin_dimension="platform",
                        evidence_nature="observed_fact",
                    )
                )
            elif has_x86_blackbox:
                cand_names = [
                    d["name"] for d in bin_deps_info if d.get("arch") == "x86"
                ]
                _emit_bin_finding(
                    Finding(
                        finding_id=f"F-BIN-{len(result.findings) + 1:04d}",
                        rule_id="BIN-CANDIDATE-X86-ONLY",
                        title=f"External x86-Only Binary Dependency Candidate in {proj.name}: {', '.join(cand_names)}",
                        description=(
                            f"Project '{proj.name}' depends on external 32-bit binary artifact(s) ({', '.join(cand_names)}) "
                            "with no matching workspace source project or x64 sibling binary."
                        ),
                        category="binary_x64",
                        severity="High",
                        confidence="High",
                        status="Confirmed",
                        evidence=[
                            EvidenceItem(
                                path=proj.path,
                                line_start=1,
                                snippet=f"{proj.name} [{cfg_name}] -> {', '.join(cand_names)} (arch=x86)",
                                property_name="AdditionalDependencies/LoadLibrary",
                                context=cfg_name,
                            )
                        ],
                        affected_projects=[proj.name],
                        affected_project_ids=[proj.id],
                        affected_solutions=sols,
                        affected_configurations=[cfg_name],
                        impact="Blocks direct in-process x64 migration if 64-bit binaries or source code do not exist.",
                        recommendation="Confirm whether x64 binaries exist; if this is the 32-bit black-box library, evaluate Track C (out-of-process x86 worker via IPC) vs Track A (temporary Win32 in VS2022).",
                        false_positive_notes="External vendor SDK whose x64 folder lies outside the scanned tree.",
                        effort_estimate=estimate_rule_effort(
                            1, 1, "High", "High", needs_external_info=True
                        ),
                        origin_component="platform.windows",
                        origin_dimension="platform",
                        evidence_nature="observed_fact",
                    )
                )
