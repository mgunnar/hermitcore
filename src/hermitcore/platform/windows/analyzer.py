"""Windows platform & architecture analyzer: Win32/MFC/ATL/COM APIs, LLP64/x64, PE/COFF binaries, and x86/x64 matrix."""

from __future__ import annotations

from pathlib import Path

from hermitcore.analyzers.binary_formats import run_binary_and_arch_matrix_analysis
from hermitcore.analyzers.effort import estimate_rule_effort
from hermitcore.analyzers.windows_api import run_windows_api_analysis
from hermitcore.analyzers.x64 import run_x64_contextual_analysis
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.languages.common.lexer import LexicalScanArtifacts
from hermitcore.languages.common.rule_runner import evaluate_lexical_rules
from hermitcore.models.audit import ComponentSection
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.platform.windows.constants import STANDARD_WINDOWS_SDK_LIBS
from hermitcore.rules import RuleDefinition

WINDOWS_PLATFORM_RULES: tuple[RuleDefinition, ...] = (
    RuleDefinition(
        rule_id="BIN-X86-IN-X64",
        title="Proven x86 Binary Dependency Inside x64 Configuration",
        description="An x64 target links or dynamically loads a verified 32-bit (x86) PE/COFF binary.",
        category="binary_x64",
        default_severity="Critical",
        default_confidence="High",
        applicable_extensions=(".exe", ".dll", ".ocx", ".lib"),
        detection_method="binary_pe_coff",
        pattern=None,
        message="Verified 32-bit (x86) binary cannot be linked or loaded directly inside an x64 Windows process.",
        investigation_guidance="Provide an x64 build of the dependency, or isolate the 32-bit binary in an out-of-process x86 helper communicating over IPC.",
        false_positives="Conditional LoadLibrary path executed only in 32-bit builds.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="BIN-CANDIDATE-X86-ONLY",
        title="External x86-Only Binary Dependency Candidate",
        description="Project depends on an external 32-bit binary artifact with no matching workspace source project or x64 sibling.",
        category="binary_x64",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".dll", ".ocx", ".lib"),
        detection_method="binary_pe_coff",
        pattern=None,
        message="External 32-bit binary dependency candidate detected.",
        investigation_guidance="Confirm whether x64 binaries or source code exist; otherwise plan out-of-process x86 IPC worker isolation or replacement.",
        false_positives="Vendor SDK whose x64 directory lies outside the audited roots.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="X64-CONFIG-X86-MISMATCH",
        title="x64 Configuration References x86 Linker Machine or Win32/x86 Library Path",
        description="An x64 build configuration specifies /MACHINE:X86 or points AdditionalLibraryDirectories to Win32/x86 folders.",
        category="x64_portability",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".vcproj", ".vcxproj"),
        detection_method="structural",
        pattern=None,
        message="x64 configuration references x86 linker machine or Win32/x86 library path.",
        investigation_guidance="Set TargetMachine to MachineX64 and update AdditionalLibraryDirectories to x64 binary directories.",
        false_positives="Directory historically named Win32 containing architecture-neutral files.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="BIN-LEGACY-32BIT-HEADER",
        title="Source File Includes Configured Legacy 32-Bit Library Header",
        description="A C/C++ file directly includes a header configured under [legacy_32bit_library].headers.",
        category="binary_x64",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"),
        detection_method="structural",
        pattern=None,
        message="Direct header coupling to configured 32-bit no-source library detected.",
        investigation_guidance="Map every call site to plan an isolation boundary or IPC wrapper for x64 migration.",
        false_positives="Unrelated header sharing the same basename.",
        validation_status="validated",
    ),
)


class WindowsPlatformAnalyzer:
    """Platform & architecture analyzer for Windows (Win32/MFC/ATL/COM, PE/COFF, LLP64 x64)."""

    component_id = "platform.windows"
    display_name = "Plataforma Windows / PE-COFF / x64"

    def get_rules(self) -> list[RuleDefinition]:
        return list(WINDOWS_PLATFORM_RULES)

    def analyze(self, context: AnalysisContext, consolidator: AuditConsolidator) -> None:
        consolidator.register_rules(self.get_rules())
        result = context.result
        artifacts: LexicalScanArtifacts = context.shared_artifacts.get(
            "c_family_lexical", LexicalScanArtifacts()
        )

        # 0. Catalog WinSDK link libs from project configs into windows_api_summary
        winsdk_used = set(result.windows_api_summary.get("WinSDK_Link_Libs", []))
        for proj in result.projects:
            for dep in proj.link_dependencies:
                fname = Path(dep.replace("\\", "/")).name.lower()
                if fname in STANDARD_WINDOWS_SDK_LIBS:
                    winsdk_used.add(fname)
        if winsdk_used:
            result.windows_api_summary["WinSDK_Link_Libs"] = sorted(winsdk_used)

        # 1. Lexical x64/Win32 portability rules (reusable across C and C++ files)
        x64_lexical_rules = [
            r
            for r in context.catalog.rules.values()
            if r.category == "x64_portability" and r.detection_method in ("regex_code", "regex_raw")
        ]
        if x64_lexical_rules and artifacts.scanned_files:
            evaluate_lexical_rules(
                files=artifacts.scanned_files,
                rules=x64_lexical_rules,
                artifacts=artifacts,
                context=context,
                consolidator=consolidator,
                origin_component=self.component_id,
                origin_dimension="platform",
                limitations_note=(
                    "Análise estática de portabilidade LLP64/x64 não substitui compilação nativa x64 "
                    "nem verificação de ABI/alinhamento em runtime."
                ),
            )

        # 2. Windows API, MFC/ATL/COM, LoadLibrary, and VC80 SxS manifests
        run_windows_api_analysis(
            config=context.config,
            artifacts=artifacts,
            result=result,
            consolidator=consolidator,
            context=context,
        )

        # 3. Contextual x64 checks (PtrToLong/HandleToLong + x64 config with x86 target/paths)
        run_x64_contextual_analysis(
            catalog=context.catalog,
            artifacts=artifacts,
            result=result,
            consolidator=consolidator,
            context=context,
        )

        # 4. Configured legacy_32bit_library.headers coupling detection
        self._check_legacy_32bit_headers(context, artifacts, consolidator)

        # 5. PE/COFF binary inspection and x86/x64 compatibility matrix
        run_binary_and_arch_matrix_analysis(
            root=context.root,
            authorized_roots=context.authorized_roots,
            config=context.config,
            catalog=context.catalog,
            result=result,
            consolidator=consolidator,
            context=context,
        )

        # 6. Build structured ComponentSection
        bins = result.binaries
        arch_counts: dict[str, int] = {}
        for b in bins:
            arch_counts[b.architecture] = arch_counts.get(b.architecture, 0) + 1
        matrix_status_counts: dict[str, int] = {}
        for row in result.arch_compatibility_matrix:
            matrix_status_counts[row.static_result] = matrix_status_counts.get(row.static_result, 0) + 1

        detected = bool(bins or result.windows_api_summary or result.arch_compatibility_matrix)
        summary_rows = [
            [arch, str(cnt)] for arch, cnt in sorted(arch_counts.items())
        ]
        undetermined: list[str] = []
        if result.coverage.binaries_unknown_arch:
            undetermined.append(
                f"{result.coverage.binaries_unknown_arch} artefato(s) binário(s) com arquitetura `unknown` (corrompidos, truncados ou formato não PE/COFF)."
            )
        unknown_rows = matrix_status_counts.get("unknown", 0)
        if unknown_rows:
            undetermined.append(
                f"{unknown_rows} combinação(ões) projeto/configuração com compatibilidade x64 `unknown` por dependências externas não resolvidas."
            )

        consolidator.add_section(
            ComponentSection(
                component_id=self.component_id,
                dimension="platform",
                display_name=self.display_name,
                summary=(
                    f"Inspecionados {len(bins)} binário(s) PE/COFF "
                    f"(x86={arch_counts.get('x86', 0)}, x64={arch_counts.get('x64', 0)}, unknown={arch_counts.get('unknown', 0)}); "
                    f"{len(result.arch_compatibility_matrix)} configuração(ões) avaliadas na matriz x64; "
                    f"{len(result.windows_api_summary)} subsistema(s) Windows/MFC/ATL catalogados."
                ),
                detected=detected,
                metrics={
                    "binaries_total": len(bins),
                    "binaries_x86": arch_counts.get("x86", 0),
                    "binaries_x64": arch_counts.get("x64", 0),
                    "binaries_unknown": arch_counts.get("unknown", 0),
                    "x64_blocked_configs": matrix_status_counts.get("blocked_by_x86_dependency", 0),
                    "x64_likely_blocked_configs": matrix_status_counts.get("likely_blocked", 0),
                    "x64_compatible_configs": matrix_status_counts.get("compatible_by_architecture", 0),
                    "windows_subsystems": len(result.windows_api_summary),
                },
                tables=(
                    [
                        {
                            "title": "Distribuição de Arquitetura de Binários PE/COFF",
                            "headers": ["Arquitetura", "Quantidade"],
                            "rows": summary_rows,
                        }
                    ]
                    if summary_rows
                    else []
                ),
                observed_facts=[
                    f"Subsistemas Windows/MFC/ATL/COM observados: {', '.join(sorted(result.windows_api_summary.keys())) or 'nenhum'}.",
                    f"Candidatos a biblioteca legada 32-bit sem fonte: {sum(1 for b in bins if b.is_candidate_legacy_x86)}.",
                ],
                recommendations=[
                    "Jamais misturar DLLs/LIBs x86 e x64 no mesmo processo Windows (WOW64 opera em nível de processo inteiro).",
                    "Corrigir truncamentos LLP64 (ponteiros/HANDLEs, GetWindowLongPtr, __asm, _USE_32BIT_TIME_T) antes de habilitar x64.",
                ],
                limitations=[
                    "Compatibilidade arquitetural estática PE/COFF não comprova compatibilidade de ABI, CRT (/MD vs /MT) ou convenção de chamada.",
                    "Chamadas LoadLibrary() com caminhos construídos dinamicamente não podem ser resolvidas estaticamente.",
                ],
                undetermined_items=undetermined,
            )
        )

    def _check_legacy_32bit_headers(
        self,
        context: AnalysisContext,
        artifacts: LexicalScanArtifacts,
        consolidator: AuditConsolidator,
    ) -> None:
        hint_headers = {h.replace("\\", "/").lower().strip() for h in context.config.legacy_32bit_library.headers if h.strip()}
        if not hint_headers:
            return

        by_proj: dict[str, list[EvidenceItem]] = {}
        for fpath, inc_list in artifacts.includes_by_file.items():
            owning = context.projects_for_file(fpath)
            for line_no, raw_inc, _delim, _res, guard in inc_list:
                inc_norm = raw_inc.replace("\\", "/").lower().strip()
                base = Path(inc_norm).name
                if inc_norm in hint_headers or base in hint_headers:
                    ev = EvidenceItem(
                        path=fpath,
                        line_start=line_no,
                        line_end=line_no,
                        snippet=f'#include "{raw_inc}"',
                        context=guard,
                    )
                    if owning:
                        for op in owning:
                            by_proj.setdefault(op.id, []).append(ev)
                    else:
                        by_proj.setdefault(f"__unowned__:{fpath}", []).append(ev)

        for key, evs in sorted(by_proj.items()):
            proj = context.get_project(key)
            projs = [proj] if proj else []
            consolidator.add_finding(
                Finding(
                    finding_id="F-BIN-HDR",
                    rule_id="BIN-LEGACY-32BIT-HEADER",
                    title=f"Direct Header Coupling to Configured Legacy 32-Bit Library{f' in {proj.name}' if proj else ''}",
                    description=f"Found {len(evs)} #include directive(s) matching [legacy_32bit_library].headers.",
                    category="binary_x64",
                    severity="High",
                    confidence="High",
                    status="Confirmed",
                    evidence=evs[:50],
                    affected_projects=[proj.name] if proj else [],
                    affected_project_ids=[proj.id] if proj else [],
                    affected_solutions=context.solutions_for_projects(projs),
                    impact="Direct source-level coupling to a 32-bit-only library affects x64 migration scope and IPC boundary design.",
                    recommendation="Encapsulate all calls behind a dedicated interface to allow out-of-process x86 worker isolation or replacement.",
                    false_positive_notes="Unrelated header sharing the same filename.",
                    effort_estimate=estimate_rule_effort(len(evs), context.downstream_consumer_count(projs), "High", "High"),
                    origin_component=self.component_id,
                    origin_dimension="platform",
                    evidence_nature="observed_fact",
                )
            )
