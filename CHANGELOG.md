# Changelog — HermitCore

Todas as mudanças relevantes deste projeto seguem [Semantic Versioning](https://semver.org/) com tags anotadas no Git (`vX.Y.Z`) sobre a branch `main` para rastreabilidade e rollback imediato.

## [Unreleased] — `develop`
- Próximos itens: Onda 2 da Remoção de Qt (patches `.diff` mecânicos para Qt + parser XML de `.qrc`/`.ui` para `QFile(":/...")` e ciclo de vida `QObject(parent)`/`deleteLater()`), validação prática do build portátil PyInstaller (`hermitcore.spec`) e adaptador opcional NIST NVD (CPE) no `tools/kb_manager/`.

## [0.11.0] — 2026-12-07 (`tag: v0.11.0`)
- **Mesa de Cirurgia para Remoção de Qt — Onda 1 (`feat/qt-removal-workbench-wave1`):**
  - **Remoção do Qt como prioridade padrão (`remove_framework`):** mantida `"Remover Qt Gradualmente (Padrão)"` como estratégia default, complementada pela nova estratégia `decouple_core` (*"Desacoplar Core (C++ Puro) + Manter Qt na UI"*) e rótulos amigáveis em português expostos via `CatalogInfoDTO.qt_strategy_labels` (`src/hermitcore/service/`).
  - **Superfície API Pública (`.h`) vs. Interno (`.cpp`) & Quick Wins (`src/hermitcore/plugins/qt/plugin.py`):** cada unidade pareada agora classifica sua superfície (`impl_only` / *Só .cpp — Seguro Trocar Hoje*, `header_leaf` / *Header Folha*, `header_public` / *API Pública .h*, `ui_artifact`), destaca automaticamente **Quick Wins** (`is_quick_win`) no topo da fila, preserva a **lista real de consumidores (`consumer_units`)** com respeito a `--anonymize-paths`, registra todos os arquivos do par (`file_entries`), gera um **Roteiro Cirúrgico de Remoção (`removal_steps`)** por unidade e ignora APIs legadas já isoladas por `#if QT_VERSION` (`guarded_breaking_count`).
  - **Workbench Interativo no HTML Offline (`html_report.py`) e na GUI Flet (`results_view.py`, `scan_view.py`, `settings_view.py`):** KPIs voltados à remoção (*Quick Wins*, *Só .cpp*, *API Pública .h*), **Lente de Visualização sem re-escanear** (*Remoção Total* vs. *Foco no Core/Domínio*), **Atalhos de 1 Clique**, filtro de **Superfície Qt** e **Raio-X Expansível da Unidade** com links diretos para `.h`/`.cpp`/`.ui` (preservando `← Voltar para Qt Framework`) e botão **"Copiar Roteiro (Markdown p/ PR)"** (`170 passed`, `FLET_WRAP_AUDIT_CLEAN`, `node --check` OK).

## [0.10.0] — 2026-12-07 (`tag: v0.10.0`)
- **Análise Profunda do Qt Framework & Navegação Universal `← Voltar` — Onda 1 (`feat/qt-deep-analysis-and-nav-back`):**
  - **Pareamento de Unidades Lógicas (`.h/.hpp` + `.cpp/.cc/.cxx` + `.ui/.qml`) em `src/hermitcore/plugins/qt/plugin.py`:** arquivos unowned/CMake que compartilham `(pasta, stem)` agora são consolidados em uma única unidade lógica, eliminando falsos positivos como `aboutdialog.cpp` classificado como `Tier 1 (std::)` quando `Q_OBJECT`/`QDialog`/`.ui` vivem em `aboutdialog.h`/`.ui`.
  - **Fan-In Real por `#include` (`consumers`):** cálculo de consumidores de entrada a partir de `artifacts.includes_by_file` + grafo de projetos, exibindo fan-in real em projetos CMake/qmake em vez de `0` em todas as linhas.
  - **Diagnósticos Profundos de Acoplamento Qt (`metrics["qt_deep"]` e `metrics["qt_units"]`):** Event Loop & Threading (`QThread`, `QTimer`, `moveToThread`, `QEventLoop`, `Qt::QueuedConnection`, `processEvents`, `invokeMethod`), comparativo `connect()` moderno vs. `SIGNAL()`/`SLOT()` legado, detecção de **Vazamentos Domínio → UI** (arquivos em `base/core/domain/model/net/service` importando `QtWidgets`/`QtGui`/`QWidget`), subsistemas (`.ui/.qrc/.qml`, `tr()`/i18n, `QSettings`, `QtNetwork`, `QtSql`) e APIs removidas Qt 4/5 → Qt 6, respeitando `--anonymize-paths`.
  - **Navegação Universal `← Voltar para <Origem>` (HTML + GUI Flet):** pilha de navegação (`window._navBackStack` + `window.navBackFromExplorer` no HTML; `nav_back_stack` + `_pop_nav_back` no Flet) ao saltar para **Arquivos & Código** a partir de *Issues/Findings*, *Qualidade*, *Segurança CWE*, *Patches `.diff`* ou *Qt Framework*, com retorno direto à aba e posição original.
- **Aba Condicional Dedicada `Qt Framework` — Onda 2 (`feat/qt-dedicated-tab-html-and-gui`):**
  - **Relatório HTML Offline (`html_report.py`) & GUI Flet (`results_view.py`):** nova aba dedicada **`Qt Framework`** (com ícone Qt verde) exibida **somente** quando `plugin.qt` detecta uso de Qt no projeto (permanece oculta em projetos sem Qt e removida da aba genérica *Componentes & Matrizes* para evitar duplicação). Inclui 6 KPIs, cards clicáveis de diagnóstico profundo, tabela interativa filtrável por Camada/Módulo/Diagnóstico/Busca com links `Ver no Código` + `VS Code`, e tabela concreta `Qt → C++ std::`.
- **Correções de Layout & Filtro por Natureza (`fix/patches-wrap-blank-and-findings-domain-filter`):**
  - Corrigido retângulo cinza inicial na aba **Patches `.diff`** da GUI Flet (`patch_filter_tf` migrado de `expand=True` para `width=320` dentro de `ft.Row(wrap=True)` + auditoria AST em toda `frontend/flet_app/`).
  - Adicionado filtro de **Natureza** (*Todas / Apenas Migração / Apenas Segurança CWE / Apenas Qualidade & AST / Apenas ABI / Build*) na aba **Findings** da GUI Flet e preservada ordenação estrita por severidade (`Critical → High → Medium → Low → Informational`) no Flet e no HTML (`168 passed`).

## [0.9.1] — 2026-12-06 (`tag: v0.9.1`)
- **Correções de UX, Prioridade Visual & Persistência (`fix/ux-tabs-patches-priority-and-prefs-isolation`):**
  - **Bugfix Persistência do Diretório Raiz:** isolado `HERMITCORE_HOME` em nível de sessão e por teste em `tests/conftest.py` + eliminada thread órfã em `test_wave1_and_project_history.py`, impedindo que execuções do `pytest` sobrescrevessem o `C:\Users\<user>\.hermitcore\preferences.json` real com caminhos temporários (`pytest-of-*`).
  - **Ordem das Abas (`Findings` em 2º lugar):** na GUI Flet (`results_view.py`), a aba **Findings** passou a ser a **2ª aba** (alinhada com **Issues** no HTML), com redirecionamento `_jump_to_code` atualizado para a aba **Arquivos & Código** (índice 2).
  - **Bloqueadores / Critical / High em Destaque e no Topo:** em **Arquivos & Código** (lista plana e árvore de pastas) e **Tarefas & Horas**, itens bloqueadores, `Critical` e `High` agora são ordenados automaticamente no topo com badges coloridos (`BLOQUEADOR / CRÍTICO`, `ALTA PRIORIDADE`), bordas destacadas e filtro rápido **"Só Bloqueadores / Critical & High"** (HTML + GUI Flet).
  - **Nova Aba Interativa de Patches `.diff`:** substituído o bloco bruto por cards por arquivo e por alteração (lado a lado **ANTES / Remover** vs. **DEPOIS / Substituir por** com linha exata), filtro por arquivo e botões diretos **"Ver no Código (L#)"**, **"Abrir no VS Code"**, **"Abrir Arquivo"** e **"Copiar trecho novo"** (HTML + GUI Flet, mantendo `.diff` bruto expansível e botão Sandbox).

## [0.9.0] — 2026-12-06 (`tag: v0.9.0`)
- **Knowledge Base Update Manager — Onda 1 (`feat/kb-update-manager-core`):**
  - **Reference Snapshot Obrigatório em Toda Auditoria (`src/hermitcore/knowledge/snapshots.py`):** 100% stdlib/offline/read-only; resolve snapshots locais verificados por SHA-256 (com fallback para o catálogo embutido) e congela `reference_snapshot` (versão/schema CWE, commit SHA completo C++ Core Guidelines, norma/status ISO C++ + flag `normative_text_imported: false` + WG21 draft, SEI CERT e OSV/KEV) em `AuditMetadata`, `00_executive_summary.md`, `html/audit_report.html` (validado via `node --check`, zero `http://`/`https://`) e `AuditDetailView`.
  - **Motor Transacional Comum de 7 Etapas (`tools/kb_manager/` — estritamente externo a `src/hermitcore/`):** consulta remota → comparação local → pré-visualização antes de instalar → download em staging → validação de estrutura/schema/licença/SHA-256 → gravação em snapshot imutável sem apagar versão anterior → ativação atômica com **rollback em 1 clique** e **importação air-gapped offline** (`py -3.11 -m tools.kb_manager status|check|update|import-offline|rollback|snapshots`).
  - **Adaptadores Plugáveis:** **MITRE CWE** (ZIP/XML oficial), **ISO C++** (RSS/metadados + WG21 draft rotulado explicitamente como rascunho não-normativo), **C++ Core Guidelines** (commit SHA completo + hash de conteúdo no GitHub), **SEI CERT** (pacote curado/offline) e **OSV + CISA KEV** (integrado a `tools/ref_sync/`).
- **Aba *Fontes de Conhecimento* na GUI Flet — Onda 2 (`feat/gui-knowledge-sources-tab`):**
  - Nova ponte externa `frontend/flet_app/kb_manager_bridge.py` e aba dedicada **Fontes de Conhecimento** em **Configurações** (`frontend/flet_app/views/settings_view.py`) com cards por fonte, pílulas de status, modal de preview antes de instalar, botão **"Verificar todas as fontes"**, **Importar offline** e **Reverter snapshot**, preservando 100% dos invariantes AST (`165 passed`).

## [0.8.0] — 2026-12-06 (`tag: v0.8.0`)
- **Onda 1 — Ícones em Todas as Abas & Separação Visual Migração vs. Qualidade (`feat/ui-domain-badges-and-all-tab-icons`):**
  - **Ícones SVG em todas as 9 abas** do relatório HTML offline (`html_report.py`), alinhados visualmente com as abas da GUI Flet.
  - **Distinção Clara por Natureza (Migração vs. Qualidade vs. Segurança CWE vs. ABI / Build):** badges coloridos com ícones em cada anotação inline do código (**Arquivos & Código**), na lista/detalhe de **Issues**, no novo card clicável por natureza em **Início & Evolução** e na GUI Flet (`results_view.py`), acompanhados de filtros interativos por natureza tanto em **Issues** quanto direto no visualizador de **Arquivos & Código**.
- **Onda 2 — Expansão de Bibliotecas C/C++, Preset OSV & Catálogo de Referências `v1.1.0` (`feat/expand-cpp-libraries-and-intel-catalog`):**
  - **35+ Bibliotecas C/C++ com Extração Estrita de Versão (`analyzers/component_versions.py`):** expandido de 8 para 35+ bibliotecas (`libtorrent`, `LibreSSL`, `mbedTLS`, `wolfSSL`, `libjpeg-turbo`, `libtiff`, `bzip2`, `zstd`, `lz4`, `xz`, `Expat`, `Protobuf`, `nlohmann/json`, `RapidJSON`, `fmt`, `spdlog`, `PCRE2`, `ICU`, `c-ares`, `nghttp2`, `OpenCV`, `SDL2/SDL3`, `wxWidgets`, `POCO`, `Eigen`, `FFmpeg`, `Codejock`), além de suporte a `pkg-config` (`*.pc`) e `CMake FetchContent_Declare(... GIT_TAG ...)`.
  - **Preset `--preset cpp-core` no `tools/ref_sync/`:** 32 pacotes C/C++ curados (`OSS-Fuzz`) sincronizáveis com um comando (`py -3.11 -m tools.ref_sync build -o ~/.hermitcore/vuln_intel --preset cpp-core --fetch-kev`) + aliases canônicos ampliados em `vuln_intel.py` e `tools/ref_sync/builder.py`.
  - **Catálogo Offline Reference Intelligence `v1.1.0`:** expandido de 54 para **72 referências curadas** verificadas por SHA-256 canônico (46 normas/guidelines ISO/Core Guidelines/SEI CERT + 26 MITRE CWE 4.16, `162 passed`).

## [0.7.0] — 2026-12-06 (`tag: v0.7.0`)
- **Reference Intelligence — Fase 2 (`feat/reference-intelligence-phase2`):**
  - **Sincronizador/Construtor Externo (`tools/ref_sync/` — fora de `src/hermitcore/`):** gera e valida o pacote offline `vuln_intel.sqlite` + `manifest.json` (SHA-256) a partir de **OSV**, **CISA KEV** e cálculo **FIRST CVSS v3.1** em Python puro (`py -3.11 -m tools.ref_sync build|verify`).
  - **Leitor Offline Read-Only no Core (`src/hermitcore/knowledge/vuln_intel.py`):** 100% stdlib (`sqlite3`, `hashlib`), valida SHA-256 antes de abrir em modo read-only (`mode=ro`) e rejeita arquivos adulterados.
  - **Extração Estrita de Versões + Evidence Gate (`src/hermitcore/analyzers/component_versions.py`):** extrai versões observadas de headers oficiais (`zlib.h`, `opensslv.h`, `boost/version.hpp`, `sqlite3.h`, `curlver.h`, `png.h`, `xmlversion.h`, `qglobal.h`), `vcpkg.json`, `conanfile.txt`/`conanfile.py` e `CMakeLists.txt` (`EXACT` vs. piso mínimo), bloqueando estritamente qualquer declaração de CVE quando a versão exata não é confirmada.
  - **Integração Ponta-a-Ponta:** `hermitcore doctor` (`vuln_intel_db`), CLI (`--vuln-db-dir`), Markdown (`10_risk_assessment.md`), HTML offline (validado via `node --check`, zero `http://`/`https://`) e GUI Flet (`results_view.py`), mantendo separação ontológica (`published_vulnerability` vs. CWE/normas).
- **Suporte a `clang-tidy` & Botão Opcional Sandbox na GUI Flet (`feat/verifier-clang-tidy-and-gui-sandbox`):**
  - **`tools/verifier/`:** detecção de `clang-tidy`, execução sandboxed (`--clang-tidy`, `--clang-tidy-checks`, uso automático de `compile_commands.json` com `-p` ou fallback `-- -std=...`), parser estruturado de diagnósticos e seção dedicada em `VERIFICATION_REPORT.md` / `verification_report.json`.
  - **GUI Flet (`frontend/flet_app/verifier_bridge.py` + `results_view.py`):** botão opcional **"Validar com Clang/Compilador (Sandbox)"** na barra de ações e na aba Patches `.diff` com modal interativo thread-safe e prova criptográfica SHA-256 de `<ROOT>` intacto, preservando 100% dos invariantes AST (`161 passed`).

## [0.6.0] — 2026-12-06 (`tag: v0.6.0`)
- **Reference Intelligence — Fase 1 (`feat/reference-intelligence-phase1`):**
  - **Catálogo Offline Versionado & Verificado por SHA-256 (`src/hermitcore/knowledge/references/`):** 54 referências técnicas e de segurança 100% offline e em stdlib (`standards_iso_cg.json`: 21 entradas ISO C/C++ e C++ Core Guidelines; `sei_cert.json`: 15 regras SEI CERT C/C++; `mitre_cwe.json`: 18 fraquezas MITRE CWE 4.16) com `manifest.json` (versão `1.0.0`, datas, licenças, proveniência e checksums `canonical_json_sha256` cross-platform).
  - **Separação Ontológica Estrita:** distinção explícita entre normas/recomendações (`standard_guideline`) e taxonomias de fraquezas (`weakness_taxonomy`), sem jamais afirmar CVEs aplicáveis sem evidência confirmada de componente + versão.
  - **Integração Ponta-a-Ponta:** mapeamento automático em `rules/__init__.py` (`get_rule_references`), verificação de integridade exibida em `hermitcore doctor` (`reference_intel_catalog: ... SHA-256 OK`), exposição nos DTOs (`FindingItemDTO.references`), pills estruturados no HTML offline (`reporting/html_report.py` com zero `http://`/`https://` e validação `node --check`) e chips de referência nas abas **Qualidade & Complexidade** e **Segurança CWE** da GUI Flet (`frontend/flet_app/views/results_view.py`).
  - **Cobertura de Testes:** nova suíte `tests/unit/test_reference_intelligence_phase1.py` e inclusão dos novos JSONs no manifesto estático `ALL_KNOWLEDGE_MANIFEST_FILES` (`155 passed`).

## [0.5.1] — 2026-12-06 (`tag: v0.5.1`)
- **Bugfix Crítico HTML (`fix/html-js-newline-syntax`):** corrigido `SyntaxError` no JavaScript inline de `html_report.py` causado por `\n` não escapado em string Python `"""..."""` (`split("\n")` → `split(/\\r?\\n/)`), e adicionada validação real via `node --check` na suíte de testes (`test_html_report_integrity.py`).
- **Abas Dedicadas com Ícones Significativos (`feat/quality-and-cwe-dedicated-tabs`):**
  - Nova aba **`Qualidade & Complexidade`** (HTML com ícones SVG vetoriais + GUI Flet com ícones `SPEED`, `ACCOUNT_TREE`, `LAYERS`, `STRAIGHTEN`, `VIEW_IN_AR`).
  - Nova aba **`Segurança CWE`** (HTML com ícones SVG vetoriais + GUI Flet com ícones `SECURITY`, `TERMINAL`, `MEMORY`, `TEXT_FIELDS`, `BUG_REPORT`, `CALCULATE`, `LOCK_OPEN` e salto direto para a linha no código).

## [0.5.0] — 2026-12-06 (`tag: v0.5.0`)
- **Bugfixes Críticos (em branches `fix/*` dedicadas):**
  - `fix/html-report-broken-render`: corrigida ausência de `sevBadge()` no JavaScript inline de `html_report.py` que causava `ReferenceError` e quebrava a renderização abaixo das abas em projetos `BLOQUEADO`/`ATENÇÃO`.
  - `fix/gui-progress-repaint`: refatorado o modal de progresso em `frontend/flet_app/views/scan_view.py` para `page.run_task` (`asyncio`) + fila thread-safe `queue.Queue` + cronômetro vivo + `loading_dialog.update()`, eliminando o congelamento de repaint que exigia sair/voltar da tela cheia.
- **Relatórios Unificados, Ícones Semafóricos, Precisão de Fatos & UX (`feat/unified-reports-autodetect-ux-and-gui`):**
  - **Fonte Única de Verdade (`reporting/report_model.py`):** `CanonicalReportModel` compartilhado por Markdown, HTML, PDF (`presentation.py`) e `AuditBackendService` garantindo 100% de paridade entre veredito, stack, seções ativas e patches `.diff`.
  - **Indicadores Visuais Intuitivos (🔴 / 🟡 / 🟢):** ícones SVG vetoriais no HTML, badges vetoriais coloridos desenhados em `fpdf2` no PDF, ícones `🔴`/`🟡`/`🟢` no Markdown e `CANCEL`/`WARNING_AMBER`/`CHECK_CIRCLE` na GUI Flet.
  - **Auto-Detecção Inteligente & Nova Aba "Plugins & Linguagens" em Configurações:** módulos de linguagem sem arquivos no projeto (ex.: Ada/C em projeto C++ puro) são pulados automaticamente sem desperdiçar CPU; tela de Nova Auditoria simplificada para escolha de pasta + alvo, com controle granular de plugins movido para **Configurações → Plugins & Linguagens**.
  - **Precisão & Rastreabilidade:** parser CMake ampliado (`set_target_properties`/`set_property`/`CXX_STANDARD`/`cxx_std_XX` com origem do arquivo); tabela `Stack e Versões` com contagem exata de arquivos por linguagem, origem do padrão de build e ocorrências por família de API; fim das recomendações genéricas (recomendações C/C++ geradas exclusivamente dos findings reais detectados).
  - **Acesso Direto & Patches `.diff` na GUI/HTML:** links clicáveis diretos (`Abrir relatório →` no HTML e botão `Abrir` na GUI) para execuções com outros parâmetros; nova aba colorida **Patches `.diff`** e cards de destaque para AST, ABI, Qualidade, CWE e Supressões na GUI Flet e no HTML.
  - **Documentação:** links legados corrigidos em `README.md` e `docs/ARCHITECTURE_AND_EXTENSION_GUIDE.md`.

## [0.4.0] — 2026-12-06 (`tag: v0.4.0`)
- **Onda 4 (Cenário B — Companion Sandbox Verifier externo em `tools/verifier/`):**
  - Módulo estritamente externo a `src/hermitcore/` (preservando 100% dos invariantes AST D-01: zero `subprocess`/rede no Core e zero mutação em `<ROOT>`).
  - Cópia isolada descartável fora de `<ROOT>` (`tools/verifier/sandbox.py`) com **prova criptográfica SHA-256** de `<ROOT>` antes e depois da execução.
  - Aplicador unified `.diff` 100% Python puro (`tools/verifier/patch_applier.py`, sem exigir `git` no PATH) com bloqueio de path traversal e suporte a diffs anonimizados (`<ROOT>/...`).
  - Executor sandboxed de compiladores (`clang++`, `g++`, `cl`, `clang`, `gcc`), instrumentação (**ASan/UBSan** `-fsanitize=address,undefined` e MSVC `/fsanitize=address`) e comandos de teste customizados (`--test-cmd`) com `shell=False` e timeout estrito (`tools/verifier/compiler_runner.py`).
  - Verificação A/B completa (`tools/verifier/runner.py`): compara Before vs. After do patch (erros de compilação, testes e re-auditoria estática HermitCore) e emite `verification_report.json` + `VERIFICATION_REPORT.md` via `py -3.11 -m tools.verifier`.

## [0.3.0] — 2026-12-06 (`tag: v0.3.0`)
- **Onda 3 (Qualidade de Código AST + Segurança CWE + Supressões Inline/Baseline + Patches `.diff` Read-Only):**
  - **Code Quality via AST** (`analyzers/code_quality.py` + `rules/core/code_quality.json`): complexidade ciclomática McCabe (`QUAL-HIGH-CYCLOMATIC-COMPLEXITY`), profundidade de aninhamento (`QUAL-DEEP-NESTING-DEPTH`), funções longas (`QUAL-OVERSIZED-FUNCTION`) e classes monolíticas (`QUAL-GOD-CLASS-SURFACE`), com métricas extraídas em ambos os backends (`tree-sitter` e `stdlib_fallback`).
  - **Segurança Estática Offline (CWE)** (`analyzers/security_cwe.py` + `rules/core/security_cwe.json`): `SEC-CWE120-UNBOUNDED-COPY`, `SEC-CWE134-FORMAT-STRING`, `SEC-CWE78-COMMAND-INJECTION`, `SEC-CWE416-USE-AFTER-FREE-PATTERN` (análise intra-função de use-after-free/double-free), `SEC-CWE190-ALLOC-INTEGER-OVERFLOW` e `SEC-CWE327-WEAK-CRYPTO-OR-PRNG`.
  - **Supressões Transparentes & Baseline** (`analyzers/suppressions.py`): comentários inline `// hermitcore-ignore: <RULE-ID>` / `hermitcore-ignore-next-line`, flag `--baseline` no CLI `scan`, emissão automática de `inventory/baseline_snapshot.json` e trilha auditável `core.suppressions`.
  - **Patches `.diff` Sugeridos Read-Only** (`reporting/patch_suggestions.py`): gera `<run_dir>/patches/suggested_fixes.diff` + `README.md` via `difflib.unified_diff` sem jamais alterar `<ROOT>`, respeitando `--anonymize-paths`.
  - Alvo dedicado `Segurança (CWE) & Qualidade` (`security_quality`) integrado à Matriz de Prontidão (`risk_readiness.py`).
  - Catálogo centralizado expandido para **141 regras** em 20 JSONs com schema v2.0.

## [0.2.0] — 2026-12-06 (`tag: v0.2.0`)
- **Onda 2 (AST Offline + Declarações/Definições + Dependências & ABI):**
  - Engine AST offline plugável (`src/hermitcore/ast_engine/`) usando `tree-sitter` + `tree-sitter-c` + `tree-sitter-cpp` como extra opcional (`pip install hermitcore[ast]`, mantendo Core 100% `dependencies = []`) com fallback transparente em Python stdlib e diagnóstico em `hermitcore doctor`.
  - **Declaration & Definition Analysis** (`analyzers/ast_declarations.py` + `rules/core/ast_declarations.json`): `AST-VIRTUAL-DTOR-MISSING`, `AST-RULE-OF-THREE-FIVE`, `AST-MISSING-OVERRIDE`, `AST-HEADER-NON-INLINE-DEF`, `AST-IMPLICIT-SINGLE-ARG-CTOR`.
  - **Dependency & ABI Compatibility Analysis** (`analyzers/abi_dependencies.py` + `rules/core/abi_dependencies.json`): `ABI-DLLEXPORT-STL-MEMBER`, `ABI-EXTERN-C-CPP-SIGNATURE`, `ABI-PRAGMA-PACK-UNBALANCED`, `ABI-PACKED-EXPORTED-LAYOUT-DRIFT`, `ABI-CROSS-PROJECT-CRT-DRIFT`.
  - Alvo dedicado `Estabilidade ABI & Declarações` (`abi_stability`) integrado à Matriz de Prontidão (`risk_readiness.py`).
  - Catálogo centralizado expandido para **131 regras** em 18 JSONs com schema v2.0.
  - Fluxo Git permanente `main` ↔ `develop` com releases SemVer e tags anotadas.

## [0.1.0] — 2026-12-06 (`tag: v0.1.0`)
- Núcleo 100% offline, somente leitura e zero dependências obrigatórias (`hermitcore`).
- Descoberta multi-build (Visual Studio `.sln`/`.vcproj`/`.vcxproj`, CMake, Makefile, GNAT `.gpr`), multigrafo com ciclos (Tarjan SCC) e blast radius.
- Linguagens C (C89–C23), C++ (C++98–C++23), Ada (Ada 83–2022 + Ada → C++), Plataforma Windows (Win32/MFC/ATL/COM, PE/COFF, x64) e Plugins (`boost`, `codejock`, `qt`, `misra_iso`).
- Onda 1: `TranslationUnitContext` + `compile_commands.json`, Include Analysis v2, Preprocessor Analysis, Compiler Compatibility (Camada 1), Compile Risk Prediction, Modernization Readiness Matrix e **Veredito Executivo de Prontidão para Upgrade** no topo do HTML, Markdown, PDF e GUI Flet.
- Catálogo centralizado de Regras (`src/hermitcore/rules/`) e Knowledge Bases (`src/hermitcore/knowledge/`) em schema v2.0 (121 regras, 100% com explicações didáticas e perfis de esforço).
- Histórico isolado por projeto (`<out>/<projeto>/analysis-*` + `project_history.json`) com comparabilidade estrita por `analysis_profile_hash`.
- GUI Desktop Flet 1.1.4 com loading granular corrigido, Editor Seguro de Regras e configuração unificada JSON v2.0.
