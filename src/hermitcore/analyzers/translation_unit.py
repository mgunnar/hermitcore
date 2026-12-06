"""Wave 1: TranslationUnitContext, offline `compile_commands.json` ingestion, and Build Config divergence analysis.

Strictly read-only, 100% stdlib, zero external process execution.
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from hermitcore.analyzers.effort import estimate_rule_effort
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.models.audit import ComponentSection
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.rules import RuleDefinition, get_rules_for_owner
from hermitcore.util.safe_paths import canonical_key, is_within_authorized_roots

_STD_FLAG_RE = re.compile(r"^(?:/std:|-std=)(.+)$", re.IGNORECASE)
_DEFINE_FLAG_RE = re.compile(r"^(?:/D|-D)(.+)$")
_UNDEF_FLAG_RE = re.compile(r"^(?:/U|-U)(.+)$")
_INC_FLAG_RE = re.compile(r"^(?:/I|-I)(.+)$")
_MSVC_ZP_RE = re.compile(r"^/Zp(\d*)$", re.IGNORECASE)
_GCC_PACK_RE = re.compile(r"^-fpack-struct(?:=(\d+))?$", re.IGNORECASE)

WAVE1_BUILD_RULES: tuple[RuleDefinition, ...] = tuple(
    r
    for r in get_rules_for_owner("core.build_config")
    if r.rule_id in ("BUILD-TU-CONFIG-DIVERGENCE", "BUILD-COMPILE-DB-ORPHAN-SOURCES")
)

# Expected per-configuration macros that naturally differ between Debug/Release or Win32/x64
_BENIGN_CONFIG_DEFINES: frozenset[str] = frozenset(
    {
        "_DEBUG",
        "DEBUG",
        "NDEBUG",
        "WIN32",
        "_WIN32",
        "WIN64",
        "_WIN64",
        "_AMD64_",
        "_X86_",
        "_M_IX86",
        "_M_X64",
        "QT_NO_DEBUG",
        "QT_DEBUG",
    }
)


@dataclass
class TranslationUnitContext:
    """Unified static compilation context for a single C/C++ file."""

    file_path: str
    relative_path: str = ""
    source_origin: str = "inferred"  # compile_commands | project_config | inferred
    compiler_family: str = "unknown"  # msvc | gcc | clang | clang-cl | unknown
    language: str = "unknown"  # c | cpp | unknown
    language_standard: str = "default_legacy"
    defines: dict[str, str] = field(default_factory=dict)
    undefines: list[str] = field(default_factory=list)
    include_dirs: list[str] = field(default_factory=list)
    system_include_dirs: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    project_ids: list[str] = field(default_factory=list)
    configurations: list[str] = field(default_factory=list)
    struct_pack: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BuildConfigArtifacts:
    """Shared Wave 1 build & translation-unit artifacts consumed by Include/Preprocessor/Compiler/Risk analyzers."""

    compile_commands_files: list[str] = field(default_factory=list)
    compile_commands_entries: int = 0
    translation_units: dict[str, TranslationUnitContext] = field(default_factory=dict)
    all_defines: dict[str, set[str]] = field(default_factory=dict)
    all_include_dirs: list[Path] = field(default_factory=list)
    compiler_families: set[str] = field(default_factory=set)
    standards_detected: set[str] = field(default_factory=set)
    divergences: list[dict[str, Any]] = field(default_factory=list)
    orphan_sources: list[str] = field(default_factory=list)


def _detect_compiler_family(token: str) -> str:
    low = Path(token.strip().strip('"')).name.lower()
    if not low:
        return "unknown"
    if "clang-cl" in low:
        return "clang-cl"
    if "clang" in low:
        return "clang"
    if low in ("cl", "cl.exe") or low.endswith("\\cl.exe") or low.endswith("/cl.exe"):
        return "msvc"
    if any(k in low for k in ("gcc", "g++", "mingw", "cc1")):
        return "gcc"
    if low in ("cc", "c++"):
        return "gcc"
    return "unknown"


def _normalize_std_token(raw: str) -> str:
    val = raw.strip().lower()
    mapping = {
        "c++98": "c++98",
        "gnu++98": "c++98",
        "c++03": "c++03",
        "gnu++03": "c++03",
        "c++11": "c++11",
        "c++0x": "c++11",
        "gnu++11": "c++11",
        "c++14": "c++14",
        "c++1y": "c++14",
        "gnu++14": "c++14",
        "c++17": "c++17",
        "c++1z": "c++17",
        "gnu++17": "c++17",
        "c++20": "c++20",
        "c++2a": "c++20",
        "gnu++20": "c++20",
        "c++23": "c++23",
        "c++2b": "c++23",
        "gnu++23": "c++23",
        "c++latest": "c++23",
        "c89": "c89",
        "c90": "c90",
        "iso9899:1990": "c90",
        "c99": "c99",
        "gnu99": "c99",
        "c11": "c11",
        "gnu11": "c11",
        "c17": "c17",
        "c18": "c17",
        "gnu17": "c17",
        "c23": "c23",
        "c2x": "c23",
        "gnu23": "c23",
    }
    return mapping.get(val, val)


def _tokenize_command_line(cmd: str) -> list[str]:
    """Safely split a compiler command line preserving Windows backslashes."""
    if not cmd.strip():
        return []
    try:
        # Use non-POSIX split when Windows drive/path backslashes are dominant
        is_win_style = ("\\" in cmd and (":\\" in cmd or "/I" in cmd or "/D" in cmd or "cl.exe" in cmd.lower()))
        tokens = shlex.split(cmd, posix=not is_win_style)
        return [t.strip('"') if len(t) >= 2 and t[0] == '"' and t[-1] == '"' else t for t in tokens]
    except ValueError:
        return cmd.split()


def _parse_define_spec(spec: str) -> tuple[str, str]:
    cleaned = spec.strip().strip('"')
    if "=" in cleaned:
        name, val = cleaned.split("=", 1)
        return name.strip(), val.strip()
    return cleaned, "1"


def _parse_compiler_args(
    args: list[str],
    base_dir: Path,
    authorized_roots: list[Path],
) -> dict[str, Any]:
    """Parse compiler flags/defines/includes from `compile_commands.json` or project options."""
    compiler_family = _detect_compiler_family(args[0]) if args else "unknown"
    language_standard = ""
    defines: dict[str, str] = {}
    undefines: list[str] = []
    include_dirs: list[str] = []
    system_include_dirs: list[str] = []
    flags: list[str] = []
    struct_pack = ""

    i = 1 if args and compiler_family != "unknown" else 0
    while i < len(args):
        tok = args[i].strip()
        i += 1
        if not tok:
            continue

        # Two-token flags: -I <dir>, /I <dir>, -isystem <dir>, -D <macro>, /D <macro>, -U <macro>
        if tok in ("-I", "/I", "-isystem", "/external:I"):
            if i < len(args):
                raw_dir = args[i].strip().strip('"')
                i += 1
                cand = (base_dir / raw_dir).resolve(strict=False)
                if is_within_authorized_roots(cand, authorized_roots):
                    target_list = system_include_dirs if tok in ("-isystem", "/external:I") else include_dirs
                    s_cand = str(cand)
                    if s_cand not in target_list:
                        target_list.append(s_cand)
            continue

        if tok in ("-D", "/D"):
            if i < len(args):
                name, val = _parse_define_spec(args[i])
                i += 1
                if name:
                    defines[name] = val
            continue

        if tok in ("-U", "/U"):
            if i < len(args):
                uname = args[i].strip()
                i += 1
                if uname and uname not in undefines:
                    undefines.append(uname)
            continue

        m_std = _STD_FLAG_RE.match(tok)
        if m_std:
            language_standard = _normalize_std_token(m_std.group(1))
            flags.append(tok)
            continue

        m_def = _DEFINE_FLAG_RE.match(tok)
        if m_def:
            name, val = _parse_define_spec(m_def.group(1))
            if name:
                defines[name] = val
            continue

        m_und = _UNDEF_FLAG_RE.match(tok)
        if m_und:
            uname = m_und.group(1).strip()
            if uname and uname not in undefines:
                undefines.append(uname)
            continue

        m_inc = _INC_FLAG_RE.match(tok)
        if m_inc:
            raw_dir = m_inc.group(1).strip().strip('"')
            cand = (base_dir / raw_dir).resolve(strict=False)
            if is_within_authorized_roots(cand, authorized_roots):
                s_cand = str(cand)
                if s_cand not in include_dirs:
                    include_dirs.append(s_cand)
            continue

        m_zp = _MSVC_ZP_RE.match(tok)
        if m_zp:
            struct_pack = f"/Zp{m_zp.group(1) or '1'}"
        else:
            m_pack = _GCC_PACK_RE.match(tok)
            if m_pack:
                struct_pack = f"-fpack-struct={m_pack.group(1) or '1'}"

        if tok.startswith("-") or tok.startswith("/"):
            flags.append(tok)

    return {
        "compiler_family": compiler_family,
        "language_standard": language_standard,
        "defines": defines,
        "undefines": undefines,
        "include_dirs": include_dirs,
        "system_include_dirs": system_include_dirs,
        "flags": flags,
        "struct_pack": struct_pack,
    }


def _discover_compile_commands_paths(context: AnalysisContext) -> list[Path]:
    """Locate `compile_commands.json` inside authorized roots (even if build/ is excluded from source scanning)."""
    candidates: list[Path] = []
    seen: set[str] = set()

    def _add(p: Path) -> None:
        res = p.resolve(strict=False)
        ck = canonical_key(res)
        if ck in seen:
            return
        if not is_within_authorized_roots(res, context.authorized_roots):
            return
        try:
            if res.is_file() and res.stat().st_size <= int(context.config.max_file_size_mb * 1024 * 1024):
                seen.add(ck)
                candidates.append(res)
        except OSError:
            pass

    for df in context.result.discovered_files:
        if Path(df.path).name.lower() == "compile_commands.json":
            _add(Path(df.path))

    # Common build folders even when `build` / `out` are in excluded_dirs
    for root in context.authorized_roots:
        for rel in (
            "compile_commands.json",
            "build/compile_commands.json",
            "out/build/compile_commands.json",
            "cmake-build-debug/compile_commands.json",
            "cmake-build-release/compile_commands.json",
        ):
            _add(root / rel)

    return candidates


def build_translation_unit_contexts(
    context: AnalysisContext,
    consolidator: AuditConsolidator,
) -> BuildConfigArtifacts:
    """Build unified `TranslationUnitContext` map from `compile_commands.json` + project build configs."""
    cached = context.shared_artifacts.get("build_config_artifacts")
    if isinstance(cached, BuildConfigArtifacts):
        return cached

    consolidator.register_rules(WAVE1_BUILD_RULES)
    artifacts = BuildConfigArtifacts()
    result = context.result
    root = context.root

    # 1. Parse any compile_commands.json discovered in the workspace
    cc_paths = _discover_compile_commands_paths(context)
    cc_file_keys: set[str] = set()
    for cc_path in cc_paths:
        try:
            raw_data = json.loads(cc_path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            context.logger.warning("Failed to parse compile_commands.json at %s: %s", cc_path, exc)
            continue
        if not isinstance(raw_data, list):
            continue
        artifacts.compile_commands_files.append(str(cc_path))
        for entry in raw_data:
            if not isinstance(entry, dict):
                continue
            raw_file = str(entry.get("file") or "").strip()
            raw_dir = str(entry.get("directory") or cc_path.parent).strip()
            if not raw_file:
                continue
            base_dir = Path(raw_dir).resolve(strict=False)
            fpath = Path(raw_file)
            if not fpath.is_absolute():
                fpath = (base_dir / fpath).resolve(strict=False)
            else:
                fpath = fpath.resolve(strict=False)
            if not is_within_authorized_roots(fpath, context.authorized_roots):
                continue

            raw_args = entry.get("arguments")
            if isinstance(raw_args, list) and raw_args:
                args = [str(a) for a in raw_args]
            else:
                args = _tokenize_command_line(str(entry.get("command") or ""))

            parsed = _parse_compiler_args(args, base_dir, context.authorized_roots)
            ck = canonical_key(fpath)
            cc_file_keys.add(ck)
            artifacts.compile_commands_entries += 1

            ext = fpath.suffix.lower()
            lang = "c" if ext == ".c" else ("cpp" if ext in (".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl") else "unknown")
            try:
                rel_p = fpath.relative_to(root).as_posix()
            except ValueError:
                rel_p = fpath.name

            tu = artifacts.translation_units.get(ck)
            if tu is None:
                tu = TranslationUnitContext(
                    file_path=str(fpath),
                    relative_path=rel_p,
                    source_origin="compile_commands",
                    compiler_family=parsed["compiler_family"],
                    language=lang,
                    language_standard=parsed["language_standard"] or "default_legacy",
                    defines=dict(parsed["defines"]),
                    undefines=list(parsed["undefines"]),
                    include_dirs=list(parsed["include_dirs"]),
                    system_include_dirs=list(parsed["system_include_dirs"]),
                    flags=list(parsed["flags"]),
                    struct_pack=parsed["struct_pack"],
                )
                artifacts.translation_units[ck] = tu
            else:
                tu.defines.update(parsed["defines"])
                for d in parsed["include_dirs"]:
                    if d not in tu.include_dirs:
                        tu.include_dirs.append(d)
                for fl in parsed["flags"]:
                    if fl not in tu.flags:
                        tu.flags.append(fl)
                if parsed["language_standard"] and tu.language_standard == "default_legacy":
                    tu.language_standard = parsed["language_standard"]
                if parsed["compiler_family"] != "unknown" and tu.compiler_family == "unknown":
                    tu.compiler_family = parsed["compiler_family"]

    # 2. Merge project build configurations (.vcproj / .vcxproj / CMake / Makefile) for all C/C++ files
    c_family_files = [
        df for df in result.discovered_files if df.category in ("c_source", "cpp_source", "cpp_header")
    ]
    for df in c_family_files:
        fpath = Path(df.path).resolve(strict=False)
        ck = canonical_key(fpath)
        owning_projs = context.projects_for_file(fpath)
        tu = artifacts.translation_units.get(ck)
        if tu is None:
            lang = "c" if df.category == "c_source" else ("cpp" if df.category == "cpp_source" else "unknown")
            tu = TranslationUnitContext(
                file_path=str(fpath),
                relative_path=df.relative_path,
                source_origin="project_config" if owning_projs else "inferred",
                language=lang,
            )
            artifacts.translation_units[ck] = tu

        for proj in owning_projs:
            if proj.id not in tu.project_ids:
                tu.project_ids.append(proj.id)
            if proj.project_format in ("vcproj", "vcxproj") and tu.compiler_family == "unknown":
                tu.compiler_family = "msvc"
            for d_raw in proj.preprocessor_definitions:
                name, val = _parse_define_spec(d_raw)
                if name and name not in tu.defines:
                    tu.defines[name] = val
            for cfg_name, cd in proj.configurations.items():
                if cfg_name not in tu.configurations:
                    tu.configurations.append(cfg_name)
                if cd.language_standard and cd.language_standard != "default_legacy" and tu.language_standard == "default_legacy":
                    tu.language_standard = _normalize_std_token(cd.language_standard)
                for d_raw in cd.preprocessor_definitions:
                    name, val = _parse_define_spec(d_raw)
                    if name and name not in tu.defines:
                        tu.defines[name] = val
                for rv in cd.include_directories:
                    if rv.status in ("resolved", "external_authorized") and rv.resolved:
                        if rv.resolved not in tu.include_dirs:
                            tu.include_dirs.append(rv.resolved)
                if cd.additional_compiler_options:
                    extra_tokens = _tokenize_command_line(cd.additional_compiler_options)
                    parsed_opt = _parse_compiler_args(extra_tokens, Path(proj.path).parent, context.authorized_roots)
                    for fl in parsed_opt["flags"]:
                        if fl not in tu.flags:
                            tu.flags.append(fl)
                    if parsed_opt["struct_pack"] and not tu.struct_pack:
                        tu.struct_pack = parsed_opt["struct_pack"]

    # 3. Aggregate workspace-level build facts
    seen_inc: set[str] = set()
    for tu in artifacts.translation_units.values():
        if tu.compiler_family != "unknown":
            artifacts.compiler_families.add(tu.compiler_family)
        if tu.language_standard and tu.language_standard != "default_legacy":
            artifacts.standards_detected.add(tu.language_standard)
        for mname, mval in tu.defines.items():
            artifacts.all_defines.setdefault(mname, set()).add(mval)
        for inc in tu.include_dirs + tu.system_include_dirs:
            ik = canonical_key(inc)
            if ik not in seen_inc:
                seen_inc.add(ik)
                artifacts.all_include_dirs.append(Path(inc))

    # 4. Audit per-project Build Config divergences across configurations
    _audit_project_config_divergences(context, consolidator, artifacts)

    # 5. Audit orphan source files when compile_commands.json is present
    if artifacts.compile_commands_files and cc_file_keys:
        orphans: list[tuple[str, str]] = []
        for df in c_family_files:
            if df.category not in ("c_source", "cpp_source"):
                continue
            ck = canonical_key(df.path)
            if ck not in cc_file_keys:
                orphans.append((df.path, df.relative_path))
        artifacts.orphan_sources = [rel for _, rel in orphans]
        if orphans and consolidator.is_rule_enabled("BUILD-COMPILE-DB-ORPHAN-SOURCES"):
            ev = [
                EvidenceItem(
                    path=p,
                    line_start=1,
                    snippet=f"Ausente em {Path(artifacts.compile_commands_files[0]).name}",
                    context="compile_commands.json coverage",
                )
                for p, _ in orphans[:25]
            ]
            consolidator.add_finding(
                Finding(
                    finding_id="F-TU-ORPHAN",
                    rule_id="BUILD-COMPILE-DB-ORPHAN-SOURCES",
                    title=f"Arquivos-fonte C/C++ ausentes do compile_commands.json ({len(orphans)} arquivo(s))",
                    description=(
                        f"Foram encontrados {len(orphans)} arquivo(s)-fonte C/C++ no workspace que não constam "
                        f"em `{Path(artifacts.compile_commands_files[0]).name}` ({artifacts.compile_commands_entries} unidade(s) registradas)."
                    ),
                    category="build_configuration",
                    severity="Low",
                    confidence="Medium",
                    status="NeedsReview",
                    evidence=ev,
                    affected_projects=sorted({p.name for p in result.projects}),
                    impact="Arquivos fora do banco de compilação podem ocultar código morto ou alvos de outra plataforma sem flags conhecidas.",
                    recommendation="Confirmar se esses arquivos são compilados em outro preset/plataforma ou podem ser arquivados.",
                    effort_estimate=estimate_rule_effort(
                        len(orphans),
                        0,
                        "Low",
                        "Medium",
                        rule_id="BUILD-COMPILE-DB-ORPHAN-SOURCES",
                        distinct_files=len(orphans),
                        effort_profile="mechanical",
                    ),
                    origin_component="core.build_config",
                    origin_dimension="build_system",
                )
            )

    # 6. Register agnostic ComponentSection for MD/HTML/PDF/GUI
    _emit_build_config_section(consolidator, artifacts, result)

    context.shared_artifacts["build_config_artifacts"] = artifacts
    context.shared_artifacts["tu_include_dirs"] = artifacts.all_include_dirs
    return artifacts


def _audit_project_config_divergences(
    context: AnalysisContext,
    consolidator: AuditConsolidator,
    artifacts: BuildConfigArtifacts,
) -> None:
    if not consolidator.is_rule_enabled("BUILD-TU-CONFIG-DIVERGENCE"):
        return

    for proj in context.result.projects:
        if len(proj.configurations) < 2:
            continue
        stds: dict[str, list[str]] = {}
        rtti_vals: dict[str, list[str]] = {}
        eh_vals: dict[str, list[str]] = {}
        wchar_vals: dict[str, list[str]] = {}
        macro_vals: dict[str, dict[str, list[str]]] = {}

        for cfg_name, cd in proj.configurations.items():
            if cd.language_standard and cd.language_standard != "default_legacy":
                stds.setdefault(_normalize_std_token(cd.language_standard), []).append(cfg_name)
            if cd.rtti is not None:
                rtti_vals.setdefault(str(cd.rtti), []).append(cfg_name)
            if cd.exception_handling:
                eh_vals.setdefault(cd.exception_handling, []).append(cfg_name)
            if cd.treat_wchar_t_as_builtin is not None:
                wchar_vals.setdefault(str(cd.treat_wchar_t_as_builtin), []).append(cfg_name)
            for raw_d in cd.preprocessor_definitions:
                mname, mval = _parse_define_spec(raw_d)
                if not mname or mname in _BENIGN_CONFIG_DEFINES:
                    continue
                macro_vals.setdefault(mname, {}).setdefault(mval, []).append(cfg_name)

        issues: list[str] = []
        if len(stds) > 1:
            issues.append("padrão de linguagem divergente: " + ", ".join(f"{k} ({'/'.join(v)})" for k, v in sorted(stds.items())))
        if len(rtti_vals) > 1:
            issues.append("RTTI divergente entre configurações: " + ", ".join(f"RTTI={k} ({'/'.join(v)})" for k, v in sorted(rtti_vals.items())))
        if len(eh_vals) > 1:
            issues.append("modelo de exceções divergente: " + ", ".join(f"{k} ({'/'.join(v)})" for k, v in sorted(eh_vals.items())))
        if len(wchar_vals) > 1:
            issues.append("TreatWChar_tAsBuiltInType divergente (quebra ABI de assinatura wchar_t)")
        for mname, val_map in sorted(macro_vals.items()):
            if len(val_map) > 1:
                issues.append(
                    f"macro '{mname}' com valores conflitantes: "
                    + ", ".join(f"{v} ({'/'.join(cfgs)})" for v, cfgs in sorted(val_map.items()))
                )

        if not issues:
            continue

        artifacts.divergences.append(
            {"project": proj.name, "path": proj.path, "issues": issues}
        )
        imp = context.result.impact_by_node.get(proj.id)
        cons_cnt = len(imp.direct_consumers) + len(imp.transitive_consumers) if imp else 0
        consolidator.add_finding(
            Finding(
                finding_id="F-TU-DIV",
                rule_id="BUILD-TU-CONFIG-DIVERGENCE",
                title=f"Divergência de configuração de build em '{proj.name}' ({len(issues)} conflito(s))",
                description=f"O projeto '{proj.name}' apresenta divergências entre suas configurações: " + "; ".join(issues) + ".",
                category="build_configuration",
                severity="High" if any("wchar_t" in x or "RTTI" in x or "padrão" in x for x in issues) else "Medium",
                confidence="High",
                status="Confirmed",
                evidence=[
                    EvidenceItem(
                        path=proj.path,
                        line_start=1,
                        snippet="; ".join(issues)[:220],
                        property_name="Configurations",
                    )
                ],
                affected_projects=[proj.name],
                affected_project_ids=[proj.id],
                affected_configurations=list(proj.declared_configurations),
                impact="Builds Debug/Release ou Win32/x64 podem compilar caminhos de código e ABIs diferentes, gerando falhas difíceis de reproduzir.",
                recommendation="Padronizar flags de linguagem, RTTI, exceções e macros críticas em uma configuração base compartilhada.",
                effort_estimate=estimate_rule_effort(
                    len(issues),
                    cons_cnt,
                    "Medium",
                    "High",
                    rule_id="BUILD-TU-CONFIG-DIVERGENCE",
                    distinct_files=1,
                    effort_profile="localized",
                ),
                origin_component="core.build_config",
                origin_dimension="build_system",
            )
        )


def _emit_build_config_section(
    consolidator: AuditConsolidator,
    artifacts: BuildConfigArtifacts,
    result: Any,
) -> None:
    detected = bool(artifacts.translation_units or artifacts.compile_commands_files)
    if not detected:
        return
    compilers_str = ", ".join(sorted(artifacts.compiler_families)) or "inferido / não declarado"
    stds_str = ", ".join(sorted(artifacts.standards_detected)) or "padrão legado / não explícito"
    cc_status = (
        f"{len(artifacts.compile_commands_files)} arquivo(s) ({artifacts.compile_commands_entries} unidade(s))"
        if artifacts.compile_commands_files
        else "não encontrado (contexto inferido via arquivos de projeto)"
    )

    tables: list[dict[str, Any]] = [
        {
            "title": "Resumo de Translation Units e Build Config",
            "headers": ["Indicador", "Valor"],
            "rows": [
                ["Translation Units indexadas", str(len(artifacts.translation_units))],
                ["compile_commands.json", cc_status],
                ["Compiladores detectados", compilers_str],
                ["Padrões de linguagem explícitos", stds_str],
                ["Macros de build únicas (-D / /D)", str(len(artifacts.all_defines))],
                ["Diretórios de include autorizados", str(len(artifacts.all_include_dirs))],
                ["Divergências entre configurações", str(len(artifacts.divergences))],
                ["Fontes fora do compile_commands.json", str(len(artifacts.orphan_sources))],
            ],
        }
    ]
    if artifacts.divergences:
        tables.append(
            {
                "title": "Divergências de Configuração por Projeto",
                "headers": ["Projeto", "Divergências Detectadas"],
                "rows": [[d["project"], "; ".join(d["issues"])[:200]] for d in artifacts.divergences[:20]],
            }
        )

    facts = [
        f"{len(artifacts.translation_units)} arquivo(s) C/C++ mapeados em TranslationUnitContext.",
        f"compile_commands.json: {cc_status}.",
        f"Compiladores observados: {compilers_str}; padrões explícitos: {stds_str}.",
    ]
    recs = []
    if not artifacts.compile_commands_files:
        recs.append(
            "Quando usar CMake/Ninja, gere `compile_commands.json` (`-DCMAKE_EXPORT_COMPILE_COMMANDS=ON`) "
            "para máxima precisão de macros, include paths e pré-processador."
        )
    if artifacts.divergences:
        recs.append("Alinhe padrão de linguagem, RTTI, exceções e macros críticas entre todas as configurações do projeto.")

    consolidator.add_section(
        ComponentSection(
            component_id="core.build_config",
            dimension="build_system",
            display_name="Build Config & Translation Units",
            summary=(
                f"{len(artifacts.translation_units)} unidade(s) de tradução mapeadas | "
                f"compile_commands.json: {'sim' if artifacts.compile_commands_files else 'não'} | "
                f"{len(artifacts.divergences)} divergência(s) entre configurações."
            ),
            detected=True,
            metrics={
                "translation_units_count": len(artifacts.translation_units),
                "compile_commands_files": len(artifacts.compile_commands_files),
                "compile_commands_entries": artifacts.compile_commands_entries,
                "defines_count": len(artifacts.all_defines),
                "include_dirs_count": len(artifacts.all_include_dirs),
                "divergences_count": len(artifacts.divergences),
                "orphan_sources_count": len(artifacts.orphan_sources),
            },
            tables=tables,
            observed_facts=facts,
            recommendations=recs,
            limitations=[
                "Sem execução de compilador externo; macros pré-definidas internas do toolchain não declaradas no build são inferidas conservadoramente."
            ],
        )
    )
