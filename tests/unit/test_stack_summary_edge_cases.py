from __future__ import annotations

from typing import Any

from hermitcore.reporting.stack_summary import summarize_detected_stack


def _row_by_category(rows: list[dict[str, str]], category: str) -> dict[str, str]:
    for r in rows:
        if r.get("category") == category:
            return r
    raise AssertionError(f"Categoria ausente: {category!r} em {[x.get('category') for x in rows]}")


def test_empty_and_null_inventory_returns_four_standard_rows() -> None:
    rows = summarize_detected_stack({})
    assert [r["category"] for r in rows] == [
        "Linguagens Detectadas",
        "Frameworks & Bibliotecas",
        "Arquiteturas & Plataforma",
    ]
    assert _row_by_category(rows, "Linguagens Detectadas")["detected"] == "Não detectado"

    rows_none: list[dict[str, str]] = summarize_detected_stack(
        {
            "solutions": None,
            "projects": None,
            "component_sections": None,
            "windows_api_summary": None,
        }
    )
    assert [r["category"] for r in rows_none] == [
        "Linguagens Detectadas",
        "Frameworks & Bibliotecas",
        "Arquiteturas & Plataforma",
    ]
    assert _row_by_category(rows_none, "Linguagens Detectadas")["detected"] == "Não detectado"

def test_languages_declared_and_inferred_standards() -> None:
    inventory: dict[str, Any] = {
        "component_sections": [
            {
                "dimension": "language",
                "component_id": "language.cpp",
                "display_name": "C++",
                "detected": True,
                "metrics": {
                    "cpp_source_files": 4,
                    "cpp_headers": 2,
                    "ambiguous_headers": 1,
                    "inferred_min_standard_display": "C++17",
                    "inferred_standard_signals": ["std::filesystem", "structured bindings"],
                },
            },
            {
                "dimension": "language",
                "component_id": "language.c",
                "display_name": "C",
                "detected": True,
                "metrics": {"c_source_files": 2, "c_headers": 1},
            },
            {
                "dimension": "language",
                "component_id": "language.ada",
                "display_name": "Ada",
                "detected": True,
                "metrics": {"ada_files": 3},
            },
            {
                "dimension": "language",
                "component_id": "language.ignored",
                "display_name": "ShouldNotAppear",
                "detected": False,
                "metrics": {},
            },
        ],
        "projects": [
            {
                "configurations": {
                    "Release": {
                        "language_standard": "c++17, default_legacy, unknown",
                        "raw_properties": {"language_standard_sources": "CMakeLists.txt:12"},
                    }
                }
            }
        ],
    }

    rows = summarize_detected_stack(inventory)
    lang_row = _row_by_category(rows, "Linguagens Detectadas")
    assert "C++ (7 arq.: 4 fonte, 3 header)" in lang_row["detected"]
    assert "C (3 arq.: 2 .c, 1 .h)" in lang_row["detected"]
    assert "Ada (3 arq.)" in lang_row["detected"]
    assert "ShouldNotAppear" not in lang_row["detected"]
    assert "Inferido no código-fonte: mínimo C++17" in lang_row["details"]
    assert "std::filesystem" in lang_row["details"]


def test_build_systems_frameworks_and_windows_api_counts() -> None:
    inventory: dict[str, Any] = {
        "solutions": [{"format_version": "12.00", "vs_version_label": "Visual Studio 2022"}],
        "projects": [
            {
                "project_format": "vcxproj",
                "toolset": "v143",
                "platforms": ["x64", "Win32"],
                "use_of_mfc": "Dynamic",
                "link_dependencies": ["cmake_package:OpenSSL", "other:ignored"],
                "configurations": {},
            },
            {
                "project_format": "cmake",
                "format_version": "CMake 3.28",
                "toolset": "cmake",
                "configurations": {},
            },
        ],
        "component_sections": [
            {
                "dimension": "technology_plugin",
                "component_id": "plugin.qt",
                "display_name": "Qt",
                "detected": True,
                "metrics": {"version": "6.7", "strategy": "upgrade"},
            }
        ],
        "windows_api_summary": {
            "Win32 Registry": ["RegOpenKeyExW", "RegQueryValueExW"],
            "Threads": 5,
            "InvalidCount": "not-a-number",
            "ZeroCount": 0,
        },
    }

    rows = summarize_detected_stack(inventory)
    build_row = _row_by_category(rows, "Build System / IDE / Toolset")
    assert "Visual Studio 2022" in build_row["detected"]
    assert "1 .vcxproj" in build_row["details"]
    assert "1 CMakeLists.txt" in build_row["details"]

    fw_row = _row_by_category(rows, "Frameworks & Bibliotecas")
    assert "Qt (6.7)" in fw_row["detected"]
    assert "MFC (Dynamic)" in fw_row["detected"]
    assert "OpenSSL" in fw_row["detected"]

    arch_row = _row_by_category(rows, "Arquiteturas & Plataforma")
    assert "Win32, x64" in arch_row["detected"]
    assert "Threads (5 ocorr.)" in arch_row["details"]
    assert "Win32 Registry (2 ocorr.)" in arch_row["details"]
    assert "ZeroCount" not in arch_row["details"]


def test_legacy_build_formats_and_cmake_fallback_architecture() -> None:
    inventory: dict[str, Any] = {
        "solutions": [{"format_version": "11.00"}],
        "projects": [
            {"project_format": "vcproj", "format_version": "8.00", "toolset": "v80"},
            {"project_format": "makefile", "toolset": "nmake/make"},
            {"project_format": "gnat_gpr", "toolset": "gnat"},
            {"project_format": "cmake", "format_version": "3.25", "toolset": "cmake"},
        ],
    }

    rows = summarize_detected_stack(inventory)
    build_row = _row_by_category(rows, "Build System / IDE / Toolset")
    assert "Makefile / NMake" in build_row["detected"]
    assert "GNAT Project (.gpr)" in build_row["detected"]
    assert "1 .vcproj" in build_row["details"]
    assert "1 Makefile(s)" in build_row["details"]

    arch_row = _row_by_category(rows, "Arquiteturas & Plataforma")
    assert arch_row["detected"] == "Multi-plataforma / CMake (definida em tempo de geração)"