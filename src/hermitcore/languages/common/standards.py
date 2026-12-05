"""Language-agnostic standard version parsing, ordering, and incremental upgrade path helpers."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class StandardSpec:
    """Normalized representation of a language standard version."""

    language: str
    canonical: str
    order: int
    display: str


# Ordered timelines per language; extensible by language modules without changing Core.
LANGUAGE_STANDARD_TIMELINES: dict[str, tuple[StandardSpec, ...]] = {
    "cpp": (
        StandardSpec("cpp", "c++98", 1998, "C++98"),
        StandardSpec("cpp", "c++03", 2003, "C++03"),
        StandardSpec("cpp", "c++11", 2011, "C++11"),
        StandardSpec("cpp", "c++14", 2014, "C++14"),
        StandardSpec("cpp", "c++17", 2017, "C++17"),
        StandardSpec("cpp", "c++20", 2020, "C++20"),
        StandardSpec("cpp", "c++23", 2023, "C++23"),
        StandardSpec("cpp", "c++26", 2026, "C++26"),
    ),
    "c": (
        StandardSpec("c", "c89", 1989, "C89/C90"),
        StandardSpec("c", "c99", 1999, "C99"),
        StandardSpec("c", "c11", 2011, "C11"),
        StandardSpec("c", "c17", 2017, "C17"),
        StandardSpec("c", "c23", 2023, "C23"),
    ),
    "ada": (
        StandardSpec("ada", "ada83", 1983, "Ada 83"),
        StandardSpec("ada", "ada95", 1995, "Ada 95"),
        StandardSpec("ada", "ada2005", 2005, "Ada 2005"),
        StandardSpec("ada", "ada2012", 2012, "Ada 2012"),
        StandardSpec("ada", "ada2022", 2022, "Ada 2022"),
    ),
}

_CPP_ALIASES: dict[str, str] = {
    "98": "c++98",
    "03": "c++03",
    "11": "c++11",
    "0x": "c++11",
    "14": "c++14",
    "1y": "c++14",
    "17": "c++17",
    "1z": "c++17",
    "20": "c++20",
    "2a": "c++20",
    "23": "c++23",
    "2b": "c++23",
    "26": "c++26",
    "2c": "c++26",
    "latest": "c++23",
    "cpplatest": "c++23",
}

_C_ALIASES: dict[str, str] = {
    "89": "c89",
    "90": "c89",
    "99": "c99",
    "11": "c11",
    "17": "c17",
    "18": "c17",
    "23": "c23",
}

_ADA_ALIASES: dict[str, str] = {
    "83": "ada83",
    "1983": "ada83",
    "95": "ada95",
    "1995": "ada95",
    "05": "ada2005",
    "2005": "ada2005",
    "12": "ada2012",
    "2012": "ada2012",
    "22": "ada2022",
    "2022": "ada2022",
}


def normalize_standard(language: str, raw: str | None) -> StandardSpec | None:
    """Normalize a raw standard string (e.g. 'stdcpp20', '/std:c++17', '-gnat2012', 'ada95') into a StandardSpec."""
    if not raw:
        return None
    lang = language.strip().lower()
    token = raw.strip().lower()
    if token in ("", "auto", "default", "unknown", "none"):
        return None

    timeline = LANGUAGE_STANDARD_TIMELINES.get(lang, ())
    by_canon = {s.canonical: s for s in timeline}
    if token in by_canon:
        return by_canon[token]

    # Strip common compiler flag prefixes (/std:, -std=, -gnat, gnu, stdcpp, etc.)
    cleaned = re.sub(r"^[/\-]?(?:std[:=]|gnat)", "", token)
    cleaned = cleaned.replace("_", "").replace("-", "").replace(" ", "")

    if lang == "cpp":
        cleaned = re.sub(r"^(?:gnu|std)?(?:c\+\+|cpp)", "", cleaned)
        canon = _CPP_ALIASES.get(cleaned)
        return by_canon.get(canon) if canon else None
    if lang == "c":
        cleaned = re.sub(r"^(?:gnu|iso|std)?c?", "", cleaned)
        canon = _C_ALIASES.get(cleaned)
        return by_canon.get(canon) if canon else None
    if lang == "ada":
        cleaned = re.sub(r"^ada", "", cleaned)
        canon = _ADA_ALIASES.get(cleaned)
        return by_canon.get(canon) if canon else None
    return None


def get_standard_order(language: str, raw: str | None, default_order: int = 0) -> int:
    """Return numeric ordering year for a standard, or `default_order` if unknown/auto."""
    spec = normalize_standard(language, raw)
    return spec.order if spec else default_order


def compute_upgrade_hops(
    language: str,
    source_standard: str | None,
    target_standard: str | None,
) -> list[StandardSpec]:
    """Compute ordered incremental standard hops from source to target for a language."""
    lang = language.strip().lower()
    timeline = LANGUAGE_STANDARD_TIMELINES.get(lang, ())
    if not timeline:
        return []

    src = normalize_standard(lang, source_standard)
    tgt = normalize_standard(lang, target_standard)
    if tgt is None:
        tgt = timeline[-1]
    if src is None:
        src = timeline[0]

    if src.order >= tgt.order:
        return [tgt]

    hops = [s for s in timeline if src.order <= s.order <= tgt.order]
    return hops or [src, tgt]
