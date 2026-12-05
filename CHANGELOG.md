# Changelog

Todas as mudanças relevantes deste projeto são documentadas neste arquivo.

## [0.2.0] - 2026-12-05

### Evolução Arquitetural e Modularização
- **Core, Contratos e Consolidação (`core/`):**
  - Introduzidos contratos segregados (`AnalysisContext`, `BuildIntegration`, `LanguageModule`, `TechnologyPlugin`, `PlatformAnalyzer`), registro explícito e seguro (`ComponentRegistry`) e consolidador global (`AuditConsolidator`).
  - Rastreabilidade de origem (`origin_component`, `origin_dimension`, `evidence_nature`, `limitations`) em `Finding` e `DependencyEdge`, e `component_sections` extensível em `AuditResult`.
  - Corrigida colisão de projetos homônimos em diretórios distintos ao migrar todos os índices internos de `project.name` para `project.id` canônico (`affected_project_ids`, `owning_project_ids`).
  - Registro formal de decisões arquiteturais em `ARCHITECTURE_DECISIONS.md`.
- **Perfil de Migração Agnóstico e Módulos de Linguagem (`config.py`, `languages/`, `build_systems/gnat_gpr.py`):**
  - Introduzido `[migration]` (`MigrationProfile`: `mode`, `source_language`, `target_language`, `source_standard`, `target_standard`, `target_toolchain`), filtragem `--enable-language`/`--disable-language` e `[languages.<id>]` no TOML/CLI.
  - Adicionado motor genérico de versões/saltos incrementais (`languages/common/standards.py`) para C++, C e Ada.
  - `languages/cpp/` evoluído com base `knowledge.json` e 10 novas regras C++17/C++20/C++23 (`CPP17-TRIGRAPHS`, `CPP17-UNCAUGHT-EXCEPTION`, `CPP20-RESULT-OF`, `CPP20-REMOVED-MEMORY-TRAITS`, `CPP20-U8-STRING-LITERAL`, `CPP20-IMPLICIT-THIS-CAPTURE`, `CPP20-NEW-KEYWORDS`, `CPP23-CODECVT-WSTRING-CONVERT`, `CPP23-ALIGNED-STORAGE`, `CPP23-GARBAGE-COLLECTION-ABI`) filtradas automaticamente conforme `source_standard` -> `target_standard`, além de tabelas de saltos incrementais e prontidão por projeto.
  - Adicionado módulo completo `languages/ada/` (`AdaLanguageModule`, lexer linear e `knowledge.json`) + integração estática `build_systems/gnat_gpr.py` (`.gpr` no grafo global), suportando tanto **Ada → Ada mais novo** quanto **Ada → C++** com classificação em 3 Tiers / 4 Ondas e tabela de equivalência semântica.
  - Infraestrutura C/C++ compartilhada em `languages/common/` e módulos distintos `languages/c/` e `languages/cpp/` preservados sem aplicação cruzada indevida de regras.
- **Plugins Tecnológicos (`plugins/`):**
  - Boost (`plugins/boost/`), Codejock (`plugins/codejock/`) e Qt (`plugins/qt/`, agnóstico a Qt 4/5/6 com estratégia configurável `[plugins.qt] strategy = "remove_framework" | "upgrade" | "audit_only"`, plano gradual em 3 Tiers / 4 Ondas e mapa `Qt -> std::`) implementados como plugins isolados com bases de conhecimento próprias, regras governadas por `[rules."..."]` e controle via `--enable-plugin`/`--disable-plugin`.
  - Catálogo genérico de terceiros separado dos plugins dedicados (`plugins/third_party_catalog.py`).
- **Integrações de Build e Plataforma (`build_systems/`, `platform/windows/`):**
  - Integrações organizadas para Visual Studio/MSBuild, CMake e Makefile; constantes Windows, APIs Win32/MFC/ATL/COM, LLP64/x64, PE/COFF e verificação de `[legacy_32bit_library].headers` agrupados sob `platform/windows/`.
  - Resolvida colisão de `rule_id` em `x64.py` (`X64-CONFIG-X86-MISMATCH`).
- **CLI e Histórico (`cli.py`, `history.py`):**
  - Integrados à CLI os comandos `history`, `compare`, `doctor`, `init-config` e `export-pdf`, além das flags `--pdf`, `--pdf-mode`, `--pdf-view`, `--enable-plugin` e `--disable-plugin` em `scan`.
  - Corrigida ordenação cronológica de execuções no mesmo segundo em `list_audit_runs`.
- **Conformidade MISRA/ISO, Estimativa de Horas e Loading/Popup na GUI:**
  - Adicionado plugin modular `plugins/misra_iso/` (`MISRA C:2012`, `MISRA C++:2023`, `ISO/IEC TS 17961 CERT C/C++`, 10 regras, perfis configuráveis via `[plugins.misra_iso] profile`).
  - Bases de conhecimento ISO C (`languages/c/knowledge.json` + regras `C-SCANF-UNBOUNDED`, `C-UNSAFE-TEMP-FILE`, `C-ALLOCA-STACK-OVERFLOW`, `C23-NEW-KEYWORDS`) e ISO C++ (`CPP-USING-NAMESPACE-HEADER`, `CPP-THROW-IN-DESTRUCTOR`) ampliadas.
  - Estimativas explícitas em horas (`estimated_hours_min`/`max` e breakdown `Inv | Impl | Val`) adicionadas a cada `Finding` e cada `RoadmapTask` (incluindo tarefas dinâmicas para Qt, MISRA/ISO e Ada), refletidas nos PDFs, JSON e na nova aba **Tarefas & Horas** da GUI.
  - Progresso real por etapa conectado do pipeline até a GUI Flet via modal de carregamento com porcentagem + log ao vivo, seguido de popup **Análise Concluída!** com resumo e total de horas estimadas.
- **Serviço de Backend Agnóstico e GUI Flet Desacoplada (`src/hermitcore/service/`, `frontend/flet_app/`):**
  - Criada fachada de aplicação pura em stdlib (`AuditBackendProtocol`, `AuditBackendService` e DTOs JSON-serializáveis) isolando totalmente o Core de qualquer camada de interface gráfica.
  - Implementada GUI completa em **Flet** (`frontend/flet_app/`) com ViewModel puro (`state.py`), temas/componentes reutilizáveis e 4 telas modulares (Nova Auditoria, Resultados & Findings + Leitor Markdown + Exportação PDF, Histórico & Comparação, Ambiente `doctor`), com suporte a execução Desktop nativa e `--web`.
  - Adicionada prova AST automatizada garantindo que `frontend/flet_app/` importa exclusivamente `hermitcore.service` e que `src/hermitcore/` nunca importa `flet` ou `frontend`.
- **Relatórios e PDFs Profissionais (`reporting/`):**
  - Separado planejamento (`reporting/planning.py`) da renderização modular Markdown (`reporting/markdown.py`).
  - Criado modelo agnóstico de apresentação (`reporting/presentation.py`) com visões `full`, `executive` e `technical` sem capítulos vazios.
  - Redesenhado `reporting/pdf_report.py` + `reporting/pdf_charts.py` sem lógica específica de Boost/Codejock/VS2005/C++: capa profissional, sumário 2-pass com paginação real, KPIs, badges de severidade, proteção contra títulos órfãos, tabelas proporcionais e gráficos vetoriais nativos em `fpdf2`.

## [0.1.0] - 2026-12-04

### Adicionado
- **Fase A (CLI, Configuração e Modelos):**
  - CLI completa (`--help`, `--version`, `scan`, `validate`, `show-config`) com códigos de saída `0`, `1`, `2` e `3`.
  - Carregamento e validação de configuração `.toml` (`tomllib`) e `.json` com hash reprodutível.
  - Proteção estrita somente leitura (`validate_output_outside_roots`, bloqueio de path traversal e escrita atômica via arquivos temporários externos).
  - Contratos tipados para `Solution`, `Project`, `DependencyEdge`, `Finding` (com invariante de hipótese explícita quando sem evidência direta) e `AuditResult`.
- **Fase B (Descoberta e Inventário):**
  - Scanner recursivo com contabilização de exclusões, limites de tamanho/profundidade e contenção de symlinks/junctions Windows (`is_link_or_junction`).
  - Decodificador tolerante a BOM (`UTF-8-SIG`, `UTF-16 LE/BE`, `UTF-32`) e fallback `cp1252` sem alterar arquivos.
  - Parser XML seguro (`xml_safe.py`) baseado em `expat` com numeração exata de linha e bloqueio imediato de declarações `<!ENTITY` (anti-XXE/entity expansion).
  - Parsers dedicados para `.sln`, `.vcproj` (VS2005 + herança `.vsprops`), `.vcxproj` (MSBuild) e suporte básico estático a `CMakeLists.txt`, `Makefile` e registro de projetos não-C++ (`.csproj`).
  - Deduplicação global de projetos por caminho canônico normalizado (`PROJ-DUP-GUID` e `PROJ-DUP-NAME`).
- **Fase C (Resolução de Propriedades e Grafo Global):**
  - Expansão determinística e conservadora de macros Visual Studio (`$(SolutionDir)`, `$(ProjectDir)`, `$(ConfigurationName)`, etc.) e preservação explícita de macros não resolvidas.
  - Multigrafo dirigido global (`solution_contains`, `project_reference`, `build_dependency`, `include`, `link_library`, `imports_dll`, `runtime_load`, `inferred`), detecção de ciclos (Tarjan SCC) e cálculo de impacto (consumidores diretos, transitivos, co-localizados e presumidos).
  - Exportadores `dependency_graph.dot` (Graphviz DOT) e `dependency_graph.mmd` (Mermaid).
- **Fase D (Análise Lexical C++, APIs Windows e Configurações de Build):**
  - Sanitizador linear de comentários e literais preservando numeração exata de linhas para eliminar falsos positivos em comentários/strings.
  - Rastreador de condicionais `#ifdef`/`#if`, resolução de `#include` com detecção de ciclos, extração de `#pragma comment(lib)` e `LoadLibrary`/`GetProcAddress`.
  - Catálogo declarativo `ruleset.json` (`v1.0.0`) cobrindo C++98 removido (`auto_ptr`, adaptadores funcionais, `random_shuffle`, `tr1`, `strstream`, `stdext::hash_map`, `register`, `throw(...)`, `gets`), extensões MSVC, `__asm` inline e riscos LLP64/x64 (`PtrToLong`, `SetWindowLong`, `#pragma pack`, `_USE_32BIT_TIME_T`, formatos `printf` + `sizeof`).
  - Auditoria de consistência de build e conflitos de projetos compartilhados entre múltiplas soluções.
- **Fase E (Inspeção Binária PE/COFF, Boost 1.42.0 e Codejock 11.1.3):**
  - Inspetor estático PE32/PE32+ (`.exe`, `.dll`, `.ocx`: arquitetura `x86`/`x64`/`ARM64`, imports normais, delay-load imports e exports) e arquivos COFF `.lib`/`.obj` (distinguindo `import_lib` `IMPORT_OBJECT_HEADER` de `static_lib` e `mixed_lib`).
  - Matriz de compatibilidade arquitetural por `(projeto, configuração)` e identificação de candidatos à biblioteca 32-bit caixa-preta.
  - Analisadores dedicados para componentes Boost 1.42.0 e módulos Codejock Xtreme ToolkitPro 11.1.3 (`compatibility_status = "unverified"`).
- **Fases F & G (Relatórios, Roteiro Faseado, Endurecimento e Distribuição):**
  - Geração completa dos 13 relatórios Markdown (`00_` a `12_`), 7 guias por fase (`instructions/phase_00`..`phase_06`), inventários CSV/JSON, testes criptográficos de somente leitura, prova AST de ausência de rede/execução, teste de escala com 40 soluções, fixture sintética e especificação PyInstaller offline (`hermitcore.spec`).
