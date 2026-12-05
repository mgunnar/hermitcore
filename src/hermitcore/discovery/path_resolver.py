"""Conservative static macro expansion and path resolution for VS2005/MSBuild properties."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from hermitcore.models.project import ResolvedValue
from hermitcore.util.safe_paths import is_subpath_or_equal, is_within_authorized_roots

_VS_MACRO_RE = re.compile(r"\$\(([A-Za-z0-9_]+)\)")
_ENV_PERCENT_RE = re.compile(r"%([A-Za-z0-9_]+)%")
_SENSITIVE_ENV_RE = re.compile(
    r"(?:KEY|TOKEN|SECRET|PASS|PWD|CREDENTIAL|AUTH|COOKIE|PRIVATE|API)",
    re.IGNORECASE,
)


@dataclass
class MacroContext:
    """Known context variables for safe deterministic macro substitution."""

    primary_root: Path
    authorized_roots: list[Path]
    path_aliases: dict[str, str] = field(default_factory=dict)
    solution_path: Path | None = None
    project_path: Path | None = None
    configuration: str = ""
    platform: str = ""
    out_dir: str = ""
    int_dir: str = ""
    target_name: str = ""
    target_ext: str = ""
    user_macros: dict[str, str] = field(default_factory=dict)

    def build_lookup(self) -> dict[str, str]:
        table: dict[str, str] = {}
        for k, v in self.user_macros.items():
            table[k.lower()] = v

        if self.solution_path is not None:
            sol_dir = str(self.solution_path.parent)
            if not sol_dir.endswith(os.sep):
                sol_dir += os.sep
            table["solutiondir"] = sol_dir
            table["solutionpath"] = str(self.solution_path)
            table["solutionname"] = self.solution_path.stem
            table["solutionfilename"] = self.solution_path.name

        if self.project_path is not None:
            proj_dir = str(self.project_path.parent)
            if not proj_dir.endswith(os.sep):
                proj_dir += os.sep
            table["projectdir"] = proj_dir
            table["projectpath"] = str(self.project_path)
            table["projectname"] = self.project_path.stem
            table["projectfilename"] = self.project_path.name
            table["inputdir"] = proj_dir
            table["inputname"] = self.project_path.stem

        if self.configuration:
            table["configurationname"] = self.configuration
            table["configuration"] = self.configuration
        if self.platform:
            table["platformname"] = self.platform
            table["platform"] = self.platform
        if self.out_dir:
            table["outdir"] = self.out_dir
            out_dir_sep = self.out_dir if self.out_dir.endswith(("\\", "/")) else self.out_dir + os.sep
            table["targetdir"] = out_dir_sep
        if self.int_dir:
            table["intdir"] = self.int_dir
        if self.target_name:
            table["targetname"] = self.target_name
        if self.target_ext:
            table["targetext"] = self.target_ext
        if self.target_name and self.target_ext:
            table["targetfilename"] = f"{self.target_name}{self.target_ext}"
            if "targetdir" in table:
                table["targetpath"] = f"{table['targetdir']}{self.target_name}{self.target_ext}"

        # NoInherit / Inherit tokens stripped by list splitter
        table["noinherit"] = ""
        table["inherit"] = ""
        return table


def apply_path_aliases(raw: str, aliases: dict[str, str]) -> str:
    """Apply configured path prefix aliases (e.g. mapped network drives)."""
    if not aliases or not raw:
        return raw
    normalized_raw = raw.strip()
    for src_prefix, dst_prefix in aliases.items():
        if os.name == "nt":
            if normalized_raw.lower().startswith(src_prefix.lower()):
                return dst_prefix + normalized_raw[len(src_prefix) :]
        else:
            if normalized_raw.startswith(src_prefix):
                return dst_prefix + normalized_raw[len(src_prefix) :]
    return raw


def expand_macros_safely(
    raw: str,
    ctx: MacroContext,
    allow_env_lookup: bool = True,
) -> tuple[str, list[str], bool]:
    """Expand known VS macros and non-sensitive environment variables without eval/shell.

    Returns `(expanded_text, unresolved_macro_names, env_dependent)`.
    """
    text = apply_path_aliases(raw.strip().strip('"'), ctx.path_aliases)
    lookup = ctx.build_lookup()
    unresolved: set[str] = set()
    env_used = False

    for _ in range(5):
        changed = False

        def _replace_vs(match: re.Match[str]) -> str:
            nonlocal changed, env_used
            name = match.group(1)
            key = name.lower()
            if key in lookup:
                changed = True
                return lookup[key]
            if allow_env_lookup and not _SENSITIVE_ENV_RE.search(name):
                env_val = os.environ.get(name)
                if env_val is not None:
                    changed = True
                    env_used = True
                    return env_val
            unresolved.add(f"$({name})")
            return match.group(0)

        def _replace_pct(match: re.Match[str]) -> str:
            nonlocal changed, env_used
            name = match.group(1)
            key = name.lower()
            if key in lookup:
                changed = True
                return lookup[key]
            if allow_env_lookup and not _SENSITIVE_ENV_RE.search(name):
                env_val = os.environ.get(name)
                if env_val is not None:
                    changed = True
                    env_used = True
                    return env_val
            unresolved.add(f"%{name}%")
            return match.group(0)

        new_text = _VS_MACRO_RE.sub(_replace_vs, text)
        new_text = _ENV_PERCENT_RE.sub(_replace_pct, new_text)
        text = new_text
        if not changed:
            break

    # Re-scan final string to collect only macros that actually remained unresolved
    final_unresolved = sorted(
        {f"$({m.group(1)})" for m in _VS_MACRO_RE.finditer(text)}
        | {f"%{m.group(1)}%" for m in _ENV_PERCENT_RE.finditer(text)}
    )
    return text, final_unresolved, env_used


def resolve_filesystem_reference(
    raw: str,
    base_dir: Path,
    ctx: MacroContext,
) -> ResolvedValue:
    """Resolve a relative or absolute filesystem path conservatively."""
    cleaned_raw = raw.strip().strip('"')
    if not cleaned_raw:
        return ResolvedValue(raw=raw, resolved=None, status="unresolved")

    expanded, unresolved_macros, env_used = expand_macros_safely(cleaned_raw, ctx)
    if unresolved_macros:
        return ResolvedValue(
            raw=raw,
            resolved=expanded,
            status="unresolved_macro",
            unresolved_macros=unresolved_macros,
            env_dependent=env_used,
            notes="Contains unresolved macro(s); disk existence not asserted.",
        )

    # Normalize Windows backslashes on any platform
    norm_str = expanded.replace("\\", os.sep).replace("/", os.sep)
    candidate = Path(norm_str)
    if not candidate.is_absolute():
        candidate = (base_dir / candidate).resolve(strict=False)
    else:
        candidate = candidate.resolve(strict=False)

    if not is_within_authorized_roots(candidate, ctx.authorized_roots):
        return ResolvedValue(
            raw=raw,
            resolved=str(candidate),
            status="external_unauthorized",
            unresolved_macros=[],
            env_dependent=env_used,
            notes="Points outside audited root and authorized --include-root directories.",
        )

    exists = False
    try:
        exists = candidate.exists()
    except OSError:
        exists = False

    if not exists:
        return ResolvedValue(
            raw=raw,
            resolved=str(candidate),
            status="missing_on_disk",
            unresolved_macros=[],
            env_dependent=env_used,
            notes="Resolved path does not currently exist on disk.",
        )

    in_primary = is_subpath_or_equal(candidate, ctx.primary_root)
    status = "resolved" if in_primary else "external_authorized"
    return ResolvedValue(
        raw=raw,
        resolved=str(candidate),
        status=status,
        unresolved_macros=[],
        env_dependent=env_used,
    )


def split_vs_list(raw_value: str) -> list[str]:
    """Split semicolon/comma/whitespace Visual Studio property lists while respecting quotes."""
    if not raw_value:
        return []
    items: list[str] = []
    current: list[str] = []
    in_quotes = False
    for ch in raw_value:
        if ch == '"':
            in_quotes = not in_quotes
            continue
        if not in_quotes and ch in (";", ","):
            token = "".join(current).strip()
            if token and token.lower() not in ("$(noinherit)", "$(inherit)", "%(additionalincludedirectories)", "%(additionallibrarydirectories)", "%(additionaldependencies)", "%(preprocessordefinitions)"):
                items.append(token)
            current = []
        else:
            current.append(ch)
    tail = "".join(current).strip()
    if tail and tail.lower() not in ("$(noinherit)", "$(inherit)", "%(additionalincludedirectories)", "%(additionallibrarydirectories)", "%(additionaldependencies)", "%(preprocessordefinitions)"):
        items.append(tail)
    return items


def split_linker_dependencies(raw_value: str) -> list[str]:
    """Split linker AdditionalDependencies (space or semicolon separated, respecting quotes)."""
    if not raw_value:
        return []
    items: list[str] = []
    current: list[str] = []
    in_quotes = False
    for ch in raw_value:
        if ch == '"':
            in_quotes = not in_quotes
            continue
        if not in_quotes and (ch in (";", ",") or ch.isspace()):
            token = "".join(current).strip()
            if token and not token.startswith("%(") and token.lower() not in ("$(noinherit)", "$(inherit)"):
                items.append(token)
            current = []
        else:
            current.append(ch)
    tail = "".join(current).strip()
    if tail and not tail.startswith("%(") and tail.lower() not in ("$(noinherit)", "$(inherit)"):
        items.append(tail)
    return items


def resolve_link_dependency(
    dep_raw: str,
    search_lib_dirs: list[Path],
    ctx: MacroContext,
) -> ResolvedValue:
    """Resolve a linker dependency (.lib or path) across configured library directories."""
    has_sep = ("\\" in dep_raw) or ("/" in dep_raw) or ("$(" in dep_raw) or ("%" in dep_raw)
    if has_sep:
        return resolve_filesystem_reference(dep_raw, search_lib_dirs[0], ctx)

    for ldir in search_lib_dirs:
        cand = (ldir / dep_raw).resolve(strict=False)
        try:
            if cand.exists() and cand.is_file():
                rv = resolve_filesystem_reference(str(cand), ldir, ctx)
                rv.raw = dep_raw
                return rv
        except OSError:
            continue

    return ResolvedValue(
        raw=dep_raw,
        resolved=None,
        status="literal_name",
        notes="Unqualified library name not found in local project library directories (may be OS SDK/CRT or external).",
    )


def summarize_uniform_or_varies(values: list[str]) -> str:
    """Return single uniform value across configurations, 'unknown', or 'varies (...)'."""
    non_empty = [v for v in values if v and v != "unknown"]
    if not non_empty:
        return "unknown"
    unique = sorted(set(non_empty))
    return unique[0] if len(unique) == 1 else f"varies ({', '.join(unique)})"
