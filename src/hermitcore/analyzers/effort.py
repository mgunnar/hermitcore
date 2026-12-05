"""Transparent, calibrated, human-friendly range-based effort and hour estimation helpers."""

from __future__ import annotations

import math
import re
from typing import Iterable

from hermitcore.models.finding import EffortEstimate, Finding

_RANGE_RE = re.compile(r"(\d+(?:\.\d+)?)\s*-\s*(\d+(?:\.\d+)?)\s*([hd])", re.IGNORECASE)
HOURS_PER_DAY = 8.0
HOURS_PER_WEEK = 40.0

# Explicit per-rule complexity profile overrides so trivial/mechanical edits
# are never overestimated like deep semantic or architectural refactors.
_MECHANICAL_RULES = frozenset(
    {
        "CPP-REGISTER-KEYWORD",
        "CPP17-BOOL-INCREMENT",
        "CPP17-TRIGRAPHS",
        "CPP17-UNCAUGHT-EXCEPTION",
        "CPP20-RESULT-OF",
        "CPP20-IMPLICIT-THIS-CAPTURE",
        "CPP20-NEW-KEYWORDS",
        "CPP20-IS-POD-REMOVED",
        "CPP20-U8PATH-DEPRECATED",
        "CPP14-DEPRECATED-C-HEADERS",
        "CPP23-GARBAGE-COLLECTION-ABI",
        "CPP-POSIX-COMPAT",
        "CPP-MSVC-VERSION-LOCK",
        "C-NONSTANDARD-POSIX",
        "C-MSVC-VERSION-LOCK",
        "C-LEGACY-BSD-STRINGS",
        "C23-NEW-KEYWORDS",
        "C23-TRIGRAPHS",
        "BUILD-DEPRECATED-SWITCH",
    }
)

_SEMANTIC_RULES = frozenset(
    {
        "CPP-HASH-MAP",
        "CPP-TR1",
        "CPP-STRSTREAM",
        "CPP-INLINE-ASM",
        "CPP-THROW-IN-DESTRUCTOR",
        "CPP-MSVC-EXTENSIONS",
        "CPP-MEMSET-ON-OBJECT",
        "CPP20-ALLOCATOR-REMOVED",
        "CPP23-CODECVT-WSTRING-CONVERT",
        "X64-PTR-TO-32BIT-CAST",
        "X64-INT-TO-PTR-CAST",
        "X64-PRAGMA-PACK",
        "BUILD-RUNTIME-MISMATCH",
        "BUILD-SHARED-PROJECT-CONFLICT",
        "MISRA-C-21.3-DYNAMIC-MEMORY",
        "MISRA-C-21.4-SETJMP",
    }
)

_ARCHITECTURAL_CATEGORIES = frozenset(
    {
        "third_party_qt",
        "third_party_boost",
        "third_party_codejock",
        "ada_to_cpp",
        "binary_x64",
    }
)

# (inv_base, imp_base, per_occ, per_file, per_consumer, val_base, cap_max)
_PROFILE_PARAMS: dict[str, tuple[tuple[float, float], tuple[float, float], tuple[float, float], tuple[float, float], tuple[float, float], tuple[float, float], float]] = {
    "mechanical": (
        (0.15, 0.35),
        (0.20, 0.45),
        (0.04, 0.08),
        (0.05, 0.12),
        (0.04, 0.08),
        (0.15, 0.35),
        12.0,
    ),
    "localized": (
        (0.25, 0.60),
        (0.35, 0.85),
        (0.09, 0.20),
        (0.10, 0.22),
        (0.08, 0.18),
        (0.25, 0.55),
        24.0,
    ),
    "semantic": (
        (0.50, 1.15),
        (0.75, 1.75),
        (0.16, 0.36),
        (0.18, 0.38),
        (0.18, 0.40),
        (0.40, 0.90),
        48.0,
    ),
    "architectural": (
        (1.50, 3.50),
        (3.00, 7.50),
        (0.30, 0.70),
        (0.35, 0.75),
        (0.45, 1.00),
        (1.00, 2.50),
        96.0,
    ),
}


def resolve_effort_profile(rule_id: str = "", category: str = "", explicit_profile: str = "") -> str:
    """Determine realistic complexity profile for a rule/category."""
    if explicit_profile in _PROFILE_PARAMS:
        return explicit_profile
    rid = (rule_id or "").strip().upper()
    cat = (category or "").strip().lower()
    if rid in _MECHANICAL_RULES:
        return "mechanical"
    if rid in _SEMANTIC_RULES:
        return "semantic"
    if cat in _ARCHITECTURAL_CATEGORIES:
        return "architectural"
    if cat in ("build_configuration", "inventory_identity"):
        return "localized"
    return "localized"


def parse_range_to_hours(range_str: str) -> tuple[float, float]:
    """Convert an effort string like '0.5-1.5h', '2-4h', or '1-2d' into `(min_hours, max_hours)`."""
    if not range_str:
        return (0.0, 0.0)
    m = _RANGE_RE.search(range_str)
    if not m:
        return (0.0, 0.0)
    lo = float(m.group(1))
    hi = float(m.group(2))
    unit = m.group(3).lower()
    mult = HOURS_PER_DAY if unit == "d" else 1.0
    return (round(lo * mult, 2), round(hi * mult, 2))


def _round_quarter(val: float) -> float:
    return max(0.25, round(val * 4.0) / 4.0)


def _round_half(val: float) -> float:
    return max(0.5, round(val * 2.0) / 2.0)


def _fmt_num_pt(val: float) -> str:
    if abs(val - round(val)) < 0.05:
        return str(int(round(val)))
    return f"{val:.1f}".replace(".", ",")


def _fmt_range_token(lo: float, hi: float) -> str:
    """Format an internal range token like '0.5-1.5h' or '2-4h' (parseable by parse_range_to_hours)."""
    if hi < 4.0:
        lo_r = round(max(0.25, lo), 2)
        hi_r = round(max(lo_r, hi), 2)
        lo_s = f"{lo_r:.2f}".rstrip("0").rstrip(".")
        hi_s = f"{hi_r:.2f}".rstrip("0").rstrip(".")
        return f"{lo_s}-{hi_s}h"
    lo_i = max(1, int(round(lo)))
    hi_i = max(lo_i, int(round(hi)))
    return f"{lo_i}-{hi_i}h"


def _fmt_short_duration(hours: float) -> str:
    if hours < 0.95:
        mins = max(10, int(round((hours * 60.0) / 5.0) * 5))
        return f"{mins} min"
    if hours < 4.0:
        return f"{_fmt_num_pt(_round_half(hours))}h"
    return f"{int(round(hours))}h"


def format_hours_friendly(min_h: float, max_h: float, *, include_days: bool = True) -> str:
    """Format `(min_h, max_h)` in an intuitive, realistic, human-friendly way."""
    if max_h <= 0:
        return "A definir"

    mid_raw = (min_h + max_h) / 2.0

    # Sub-hour estimates: show clean minutes instead of rounding up to 1h or 0h
    if max_h < 1.0:
        lo_m = max(10, int(round((min_h * 60.0) / 5.0) * 5))
        hi_m = max(lo_m, int(round((max_h * 60.0) / 5.0) * 5))
        mid_m = max(10, int(round(((lo_m + hi_m) / 2.0) / 5.0) * 5))
        if lo_m == hi_m:
            return f"~{hi_m} min"
        return f"~{mid_m} min ({lo_m} a {hi_m} min)"

    # Small multi-hour estimates (< 4h): preserve half-hour precision (e.g. ~1,5h (1 a 2h))
    if max_h < 4.0:
        lo_h = _round_half(min_h) if min_h >= 0.5 else 0.5
        hi_h = max(lo_h, _round_half(max_h))
        mid_h = _round_half((lo_h + hi_h) / 2.0)
        if abs(lo_h - hi_h) < 0.05:
            return f"~{_fmt_num_pt(hi_h)}h"
        return f"~{_fmt_num_pt(mid_h)}h ({_fmt_num_pt(lo_h)} a {_fmt_num_pt(hi_h)}h)"

    lo = max(1, int(round(min_h)))
    hi = max(lo, int(round(max_h)))
    mid = max(1, int(round(mid_raw)))

    if lo == hi:
        core = f"{hi}h"
    else:
        core = f"~{mid}h ({lo} a {hi}h)"

    if not include_days or mid < 8:
        return core

    if mid >= HOURS_PER_WEEK:
        weeks = round(mid / HOURS_PER_WEEK, 1)
        w_str = str(weeks).replace(".", ",")
        unit = "semana" if weeks == 1.0 else "semanas"
        return f"{core} • ~{w_str} {unit} (1 dev)"

    days = round(mid / HOURS_PER_DAY, 1)
    d_str = str(days).replace(".", ",")
    unit = "dia útil" if days == 1.0 else "dias úteis"
    return f"{core} • ~{d_str} {unit}"


def format_hours_range(min_h: float, max_h: float, confidence: str = "") -> str:
    """Format a `(min_h, max_h)` estimate cleanly in Portuguese with optional confidence tag."""
    base = format_hours_friendly(min_h, max_h, include_days=True)
    return f"{base} | Confiança: {confidence}" if confidence else base


def format_hours_breakdown(lo: float, hi: float) -> str:
    """Build clean proportional breakdown for Análise / Ajustes / Testes without inflating small tasks."""
    if hi <= 0:
        return ""
    if hi < 4.0:
        inv = f"{_fmt_short_duration(lo * 0.20)} a {_fmt_short_duration(hi * 0.20)}"
        imp = f"{_fmt_short_duration(lo * 0.55)} a {_fmt_short_duration(hi * 0.55)}"
        val = f"{_fmt_short_duration(lo * 0.25)} a {_fmt_short_duration(hi * 0.25)}"
        return f"Análise: {inv}  •  Ajustes: {imp}  •  Testes: {val}"

    inv_lo, inv_hi = max(1, int(round(lo * 0.20))), max(1, int(round(hi * 0.20)))
    imp_lo, imp_hi = max(1, int(round(lo * 0.55))), max(1, int(round(hi * 0.55)))
    val_lo, val_hi = max(1, int(round(lo * 0.25))), max(1, int(round(hi * 0.25)))
    return (
        f"Análise: {inv_lo} a {inv_hi}h  •  "
        f"Ajustes: {imp_lo} a {imp_hi}h  •  "
        f"Testes: {val_lo} a {val_hi}h"
    )


def sum_findings_hours(findings: Iterable[Finding]) -> tuple[float, float]:
    """Sum numeric `(min_hours, max_hours)` across a collection of findings."""
    total_min = 0.0
    total_max = 0.0
    for f in findings:
        eff = f.effort_estimate
        if eff is None:
            continue
        if eff.estimated_hours_max > 0:
            total_min += eff.estimated_hours_min
            total_max += eff.estimated_hours_max
        else:
            for part in (eff.investigation_range, eff.implementation_range, eff.validation_range):
                lo, hi = parse_range_to_hours(part)
                total_min += lo
                total_max += hi
    return (round(total_min, 1), round(total_max, 1))


def estimate_rule_effort(
    occurrences: int,
    consumer_count: int,
    severity: str,
    confidence: str,
    needs_external_info: bool = False,
    *,
    rule_id: str = "",
    category: str = "",
    distinct_files: int = 1,
    effort_profile: str = "",
) -> EffortEstimate:
    """Build a calibrated, realistic, sublinear-scaling effort range with explicit numeric hours.

    Models real engineering economies of scale:
    - Fixed analysis/setup overhead is paid once per finding/rule scope.
    - Repeated occurrences of the same pattern scale sublinearly (`sqrt`), reflecting batch edits.
    - Distinct files and downstream consumers add incremental build/review/test overhead.
    """
    occ = max(1, int(occurrences))
    cons = max(0, int(consumer_count))
    files = max(1, int(distinct_files))
    profile = resolve_effort_profile(rule_id=rule_id, category=category, explicit_profile=effort_profile)

    factors = [
        f"profile={profile}",
        f"occurrences={occ}",
        f"distinct_files={files}",
        f"downstream_consumers={cons}",
        f"severity={severity}",
    ]
    if needs_external_info:
        inv = "2-8h"
        lo, hi = parse_range_to_hours(inv)
        return EffortEstimate(
            investigation_range=inv,
            implementation_range="TBD",
            validation_range="TBD",
            confidence="Low",
            factors=factors,
            missing_data="Requires vendor package/API documentation or human architectural confirmation.",
            estimated_hours_min=lo,
            estimated_hours_max=hi,
        )

    eff_conf = "Medium" if confidence == "High" else "Low"
    if severity == "Informational":
        return EffortEstimate(
            investigation_range="0.25-0.5h",
            implementation_range="0-0.5h (optional)",
            validation_range="0.25-0.5h",
            confidence=eff_conf,
            factors=factors,
            estimated_hours_min=0.5,
            estimated_hours_max=1.5,
        )

    inv_b, imp_b, per_occ, per_file, per_cons, val_b, cap_max = _PROFILE_PARAMS[profile]

    # Sublinear scaling: first occurrence costs full unit; repeated occurrences benefit from batching
    occ_units = 1.0 + 0.70 * math.sqrt(max(0, occ - 1))
    extra_files = max(0, files - 1)
    file_units = min(15.0, float(extra_files) * 0.65) if extra_files <= 4 else (2.6 + math.sqrt(extra_files - 4))
    cons_units = min(10.0, math.sqrt(float(cons)) * 1.15) if cons > 0 else 0.0

    # Mild severity multiplier (Critical/High warrant extra review/validation)
    sev_mult = {"Critical": 1.25, "High": 1.05, "Medium": 0.90, "Low": 0.75}.get(severity, 0.95)

    inv_lo = (inv_b[0] + file_units * per_file[0] * 0.4 + cons_units * per_cons[0] * 0.35) * sev_mult
    inv_hi = (inv_b[1] + file_units * per_file[1] * 0.4 + cons_units * per_cons[1] * 0.35) * sev_mult

    imp_lo = (imp_b[0] + occ_units * per_occ[0] + file_units * per_file[0] * 0.6) * sev_mult
    imp_hi = (imp_b[1] + occ_units * per_occ[1] + file_units * per_file[1] * 0.6) * sev_mult

    val_lo = (val_b[0] + file_units * per_file[0] * 0.35 + cons_units * per_cons[0] * 0.65) * sev_mult
    val_hi = (val_b[1] + file_units * per_file[1] * 0.35 + cons_units * per_cons[1] * 0.65) * sev_mult

    total_lo = min(cap_max * 0.65, inv_lo + imp_lo + val_lo)
    total_hi = min(cap_max, max(total_lo * 1.45, inv_hi + imp_hi + val_hi))

    # Clean rounding (quarter hours below 4h, half hours 4-10h, whole hours >= 10h)
    if total_hi < 4.0:
        total_lo = _round_quarter(total_lo)
        total_hi = max(total_lo + 0.25, _round_quarter(total_hi))
    elif total_hi < 10.0:
        total_lo = _round_half(total_lo)
        total_hi = max(total_lo + 0.5, _round_half(total_hi))
    else:
        total_lo = float(max(1, int(round(total_lo))))
        total_hi = float(max(int(total_lo) + 1, int(round(total_hi))))

    return EffortEstimate(
        investigation_range=_fmt_range_token(inv_lo, inv_hi),
        implementation_range=_fmt_range_token(imp_lo, imp_hi),
        validation_range=_fmt_range_token(val_lo, val_hi),
        confidence=eff_conf,
        factors=factors,
        estimated_hours_min=round(total_lo, 2),
        estimated_hours_max=round(total_hi, 2),
    )
