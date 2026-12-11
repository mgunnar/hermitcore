# Arquitetura, Fluxo de Execução e Guia de Extensão

## 1. Visão Geral por Dimensão Técnica

O `hermitcore` separa responsabilidades em cinco dimensões explícitas:

| Dimensão | Pacote | Responsabilidade |
|---|---|---|
| **Core** | `core/`, `models/`, `discovery/scanner.py`, `graph/`, `reporting/`, `history.py`, `validator.py`, `cli.py`, `pipeline.py` | CLI, configuração, segurança somente leitura, varredura, identidade canônica de projetos (`project.id`), grafo global, consolidação/deduplicação (`AuditConsolidator`), histórico/comparação e relatórios agnósticos (JSON, CSV, Markdown, DOT/Mermaid, PDF). |
| **Módulos de Linguagem** | `languages/common/`, `languages/c/`, `languages/cpp/`, `languages/ada/` | Análise lexical/estrutural e regras específicas por linguagem, com normalização de padrões (`standards.py`), suporte a upgrade multi-padrão (ex.: `C++98 -> C++14/17/20/23`, `Ada 83 -> Ada 2022`) e migração cross-language (ex.: `Ada -> C++`) guiados por `[migration]`. |
| **Plugins Tecnológicos** | `plugins/boost/`, `plugins/codejock/`, `plugins/qt/` | Detecção, bases de conhecimento embarcadas (`knowledge.json`), regras próprias e recomendações para bibliotecas/frameworks específicos, isolados entre si e do Core. |
| **Integrações de Build** | `build_systems/visual_studio/`, `build_systems/cmake.py`, `build_systems/makefile.py`, `build_systems/gnat_gpr.py` | Parsing estático de soluções/projetos (`.sln`, `.vcproj`/`.vsprops`, `.vcxproj`, `CMakeLists.txt`, `Makefile`, GNAT `.gpr`) e auditoria de configurações de build. |
| **Plataforma e Arquitetura** | `platform/windows/` | Constantes de SDK/SO Windows, APIs Win32/MFC/ATL/COM, portabilidade LLP64/x64, inspeção PE/COFF (`.exe`/`.dll`/`.ocx`/`.lib`/`.obj`) e matriz arquitetural x86/x64. |

Regras permanentes, invariantes AST e histórico de releases estão documentados em [AGENTS.md](../AGENTS.md) e [CHANGELOG.md](../CHANGELOG.md).

---

## 2. Fluxo de Execução e Ciclo de Vida

1. **Validação e Segurança (`cli.py` + `util/safe_paths.py`):** valida raízes autorizadas e recusa qualquer diretório de saída dentro ou contendo as raízes auditadas.
2. **Descoberta (`discovery/orchestrator.py`):** executa varredura somente leitura (`scanner.py`) e delega parsing às `BuildIntegration`s registradas no `ComponentRegistry`, deduplicando projetos por caminho canônico (`project.id`).
3. **Grafo Inicial (`graph/builder.py`):** constrói multigrafo de soluções, projetos e dependências de link, calcula ciclos (Tarjan SCC) e raio de impacto.
4. **Análise por Dimensões (`analyzers/orchestrator.py`):**
   - Cria `AnalysisContext` (lookups por `project.id` e caminho canônico) e `AuditConsolidator`.
   - Executa `LanguageModule`s (`language.c`, `language.cpp`).
   - Executa `analyze_build_settings` de cada `BuildIntegration`.
   - Executa `PlatformAnalyzer`s (`platform.windows`).
   - Recalcula grafo e impacto transitivo com todas as arestas (`include`, `runtime_load`, `imports_dll`, `link_library`).
   - Executa `TechnologyPlugin`s ativos (`boost`, `codejock`, `qt`, filtrados por `enabled_plugins`/`disabled_plugins`).
   - Consolida findings e arestas sem duplicação (`AuditConsolidator.finalize()`), aplicando `[rules."<ID>"]` e preservando origem (`origin_component`, `origin_dimension`, `evidence_nature`).
5. **Apresentação e Relatórios (`reporting/`):**
   - `planning.py`: sintetiza roteiro e perguntas abertas.
   - `json_report.py`, `csv_report.py`, `graph/exporters.py`, `markdown.py`: emitem os artefatos estruturados e Markdown.
   - `presentation.py` + `pdf_charts.py` + `pdf_report.py`: constroem o modelo agnóstico (`AuditReportDocument`) e geram PDFs com capa, sumário 2-pass com paginação real e gráficos vetoriais nativos em `fpdf2`.

---

## 3. Como Adicionar um Novo Plugin Tecnológico

1. Crie um pacote sob `src/hermitcore/plugins/<seu_plugin>/` com:
   - `knowledge.json` (opcional, se houver catálogo de componentes/versões offline).
   - `plugin.py` implementando o protocolo `TechnologyPlugin` (`core/contracts.py`):
     - Atributos: `component_id`, `display_name`, `supported_languages`.
     - `get_rules() -> list[RuleDefinition]`.
     - `analyze(context: AnalysisContext, consolidator: AuditConsolidator) -> None`.
2. Dentro de `analyze(...)`:
   - Registre suas regras com `consolidator.register_rules(self.get_rules())`.
   - Consuma apenas dados de `context` (ex.: `context.shared_artifacts["c_family_lexical"]`, `context.projects_for_file(...)`, `context.result.projects`, `context.plugin_settings("<seu_plugin>")`).
   - Emita findings via `consolidator.add_finding(...)` preenchendo `origin_component="plugin.<seu_plugin>"`, `origin_dimension="technology_plugin"`, `affected_project_ids`, `limitations`.
   - Publique uma `ComponentSection` via `consolidator.add_section(...)`.
3. Registre o plugin em `build_default_registry()` em `src/hermitcore/core/registry.py`.
4. **Nenhuma alteração** é necessária no `AuditConsolidator`, no `reporting/presentation.py` ou no `reporting/pdf_report.py`: a seção, tabelas, fatos, limitações e findings do novo plugin passam a aparecer automaticamente nos relatórios consolidados e PDFs.

---

## 4. Como Adicionar um Novo Módulo de Linguagem

1. Crie um pacote sob `src/hermitcore/languages/<linguagem>/` implementando o protocolo `LanguageModule` (`core/contracts.py`):
   - Atributos: `component_id`, `language_id`, `display_name`.
   - `get_rules() -> list[RuleDefinition]`.
   - `analyze(context: AnalysisContext, consolidator: AuditConsolidator) -> None`.
2. Configure as extensões da linguagem em `config.py` (`analyzed_extensions`) caso ainda não existam.
3. Registre o módulo em `build_default_registry()` (`core/registry.py`) e adicione testes unitários de isolamento garantindo que regras de uma linguagem não sejam aplicadas indevidamente a outra.

## Pipeline de Regras e Autoria Extensível

Consulte [RULE_PIPELINE_AND_AUTHORING.md](RULE_PIPELINE_AND_AUTHORING.md) para o fluxo de 6 estágios, validação de Rule Packs JSON externos, registro declarativo `@register_unit_rule` e flags de trace (`--trace-rule`, `--trace-file`, `--debug-jsonl`).
