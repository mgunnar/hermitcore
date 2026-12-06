# Changelog — HermitCore

Todas as mudanças relevantes deste projeto seguem [Semantic Versioning](https://semver.org/) com tags anotadas no Git (`vX.Y.Z`) sobre a branch `main` para rastreabilidade e rollback imediato.

## [Unreleased] — `develop`
- Em andamento: Onda 2 (`tree-sitter` AST opcional offline + Declaration/Definition Analysis + Dependency & ABI Analysis).

## [0.1.0] — 2026-12-06 (`tag: v0.1.0`)
- Núcleo 100% offline, somente leitura e zero dependências obrigatórias (`hermitcore`).
- Descoberta multi-build (Visual Studio `.sln`/`.vcproj`/`.vcxproj`, CMake, Makefile, GNAT `.gpr`), multigrafo com ciclos (Tarjan SCC) e blast radius.
- Linguagens C (C89–C23), C++ (C++98–C++23), Ada (Ada 83–2022 + Ada → C++), Plataforma Windows (Win32/MFC/ATL/COM, PE/COFF, x64) e Plugins (`boost`, `codejock`, `qt`, `misra_iso`).
- Onda 1: `TranslationUnitContext` + `compile_commands.json`, Include Analysis v2, Preprocessor Analysis, Compiler Compatibility (Camada 1), Compile Risk Prediction, Modernization Readiness Matrix e **Veredito Executivo de Prontidão para Upgrade** no topo do HTML, Markdown, PDF e GUI Flet.
- Catálogo centralizado de Regras (`src/hermitcore/rules/`) e Knowledge Bases (`src/hermitcore/knowledge/`) em schema v2.0 (121 regras, 100% com explicações didáticas e perfis de esforço).
- Histórico isolado por projeto (`<out>/<projeto>/analysis-*` + `project_history.json`) com comparabilidade estrita por `analysis_profile_hash`.
- GUI Desktop Flet 1.1.4 com loading granular corrigido, Editor Seguro de Regras e configuração unificada JSON v2.0.
