"""Contextual x64 portability checks augmenting declarative rules."""

from __future__ import annotations

import re

from hermitcore.analyzers.cpp_lexical import LexicalScanArtifacts
from hermitcore.analyzers.effort import estimate_rule_effort
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.models.audit import AuditResult
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.models.project import Project
from hermitcore.rules import LoadedCatalog
from hermitcore.util.safe_paths import canonical_key

_WIN_PTR_TRUNC_HELPERS_RE = re.compile(
    r"\b(?:PtrToLong|PtrToUlong|PtrToInt|PtrToUint|HandleToLong|HandleToUlong)\s*\("
)
_X86_TAG_IN_PATH_RE = re.compile(
    r"(?:^|[\\/_\-.])(?:win32|x86|i386|ia32)(?:$|[\\/_\-.])", re.IGNORECASE
)


def run_x64_contextual_analysis(
    catalog: LoadedCatalog,
    artifacts: LexicalScanArtifacts,
    result: AuditResult,
    consolidator: AuditConsolidator | None = None,
    context: AnalysisContext | None = None,
) -> None:
    """Detect high-confidence Win32 pointer truncation macros and x86-tagged paths in x64 configs."""
    file_to_projects: dict[str, list[Project]] = {}
    if context is None:
        for proj in result.projects:
            for fe in (*proj.source_files, *proj.header_files):
                if fe.resolved_path:
                    file_to_projects.setdefault(canonical_key(fe.resolved_path), []).append(proj)

    def _emit(f: Finding) -> None:
        if consolidator is not None:
            consolidator.add_finding(f)
        else:
            result.findings.append(f)

    # 1. Explicit Win32 pointer-truncation helper macros (PtrToLong, HandleToLong, etc.)
    if catalog.is_enabled("X64-PTR-TO-32BIT-CAST"):
        for fpath, code_only in artifacts.sanitized_code_by_file.items():
            raw_lines = artifacts.raw_lines_by_file.get(fpath, [])
            evs: list[EvidenceItem] = []
            for m in _WIN_PTR_TRUNC_HELPERS_RE.finditer(code_only):
                line_no = code_only.count("\n", 0, m.start()) + 1
                snip = raw_lines[line_no - 1].strip() if line_no <= len(raw_lines) else m.group(0)
                evs.append(EvidenceItem(path=fpath, line_start=line_no, line_end=line_no, snippet=snip))
            if evs:
                owning = (
                    context.projects_for_file(fpath)
                    if context
                    else file_to_projects.get(canonical_key(fpath), [])
                )
                projs = sorted({p.name for p in owning})
                pids = sorted({p.id for p in owning})
                sols = sorted({u.solution_name for p in owning for u in p.solutions_using_it})
                _emit(
                    Finding(
                        finding_id=f"F-X64-{len(result.findings) + 1:04d}",
                        rule_id="X64-PTR-TO-32BIT-CAST",
                        title="Explicit Win32 Pointer-Truncation Macro (PtrToLong / HandleToLong)",
                        description=(
                            f"Explicit Win32 pointer truncation macro discards upper 32 bits on x64 ({len(evs)} occurrence(s))."
                        ),
                        category="x64_portability",
                        severity="High",
                        confidence="High",
                        status="Confirmed",
                        evidence=evs,
                        affected_projects=projs,
                        affected_project_ids=pids,
                        affected_solutions=sols,
                        impact="Truncates 64-bit addresses/handles above 4 GB on x64 Windows.",
                        recommendation="Store full 64-bit LONG_PTR/ULONG_PTR/HANDLE values instead of truncating via PtrToLong/HandleToLong.",
                        false_positive_notes="Rare intentional hash/low-dword logging.",
                        effort_estimate=estimate_rule_effort(len(evs), len(projs), "High", "High"),
                        origin_component="platform.windows",
                        origin_dimension="platform",
                        evidence_nature="observed_fact",
                    )
                )

    # 2. x64 configurations referencing x86/Win32-tagged library paths or /MACHINE:X86
    for proj in result.projects:
        for cfg_name, cd in proj.configurations.items():
            if cd.platform.lower() not in ("x64", "amd64"):
                continue
            bad_evs: list[EvidenceItem] = []
            if (
                cd.target_machine == "x86"
                or "/machine:x86" in cd.additional_linker_options.lower()
                or "/machine:i386" in cd.additional_linker_options.lower()
            ):
                bad_evs.append(
                    EvidenceItem(
                        path=proj.path,
                        line_start=int(cd.raw_properties.get("_line", "1")),
                        snippet=f"TargetMachine={cd.target_machine} AdditionalOptions={cd.additional_linker_options}",
                        property_name="TargetMachine",
                        context=cfg_name,
                    )
                )
            for ldir in cd.library_directories:
                if _X86_TAG_IN_PATH_RE.search(ldir.raw):
                    bad_evs.append(
                        EvidenceItem(
                            path=proj.path,
                            line_start=int(cd.raw_properties.get("_line", "1")),
                            snippet=ldir.raw,
                            property_name="AdditionalLibraryDirectories",
                            context=cfg_name,
                        )
                    )
            if bad_evs:
                sols = sorted({u.solution_name for u in proj.solutions_using_it})
                _emit(
                    Finding(
                        finding_id=f"F-X64-{len(result.findings) + 1:04d}",
                        rule_id="X64-CONFIG-X86-MISMATCH",
                        title=f"x64 Configuration References x86 Linker Machine or Win32/x86 Library Path ({proj.name})",
                        description=(
                            f"Configuration '{cfg_name}' in project '{proj.name}' declares x64 platform "
                            "but points to x86 TargetMachine or x86/Win32-tagged library directories."
                        ),
                        category="x64_portability",
                        severity="High",
                        confidence="High",
                        status="Confirmed",
                        evidence=bad_evs,
                        affected_projects=[proj.name],
                        affected_project_ids=[proj.id],
                        affected_solutions=sols,
                        affected_configurations=[cfg_name],
                        impact="Linker error LNK1112 (module machine type 'x86' conflicts with target machine type 'x64').",
                        recommendation="Update TargetMachine to MachineX64 and point AdditionalLibraryDirectories to x64 binary folders.",
                        false_positive_notes="Folder named Win32 that historically stores architecture-neutral scripts.",
                        effort_estimate=estimate_rule_effort(len(bad_evs), 1, "High", "High"),
                        origin_component="platform.windows",
                        origin_dimension="platform",
                        evidence_nature="observed_fact",
                    )
                )
