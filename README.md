# `hermitcore` — Plataforma Modular de Auditoria Estática Offline (C e C++)

`hermitcore` é uma ferramenta **standalone em Python 3.11+ com interface CLI, 100% offline e estritamente somente leitura**, para auditoria técnica, análise arquitetural, grafo de dependências, compatibilidade de linguagens/plataformas e planejamento de modernização de ecossistemas **C e C++** (e Ada).

> **Garantia Inegociável de Segurança:** A ferramenta **jamais** edita, converte, formata, renomeia ou cria arquivos dentro da árvore auditada; **jamais** invoca compiladores (`cl.exe`, MSBuild, CMake) ou executa binários/scripts/código arbitrário; **jamais** realiza conexões de rede/DNS ou consultas externas.

---

## 1. Arquitetura Modular

O sistema separa responsabilidades em dimensões técnicas desacopladas (detalhes em [docs/ARCHITECTURE_AND_EXTENSION_GUIDE.md](docs/ARCHITECTURE_AND_EXTENSION_GUIDE.md), [docs/RULE_PIPELINE_AND_AUTHORING.md](docs/RULE_PIPELINE_AND_AUTHORING.md) e [AGENTS.md](AGENTS.md)):

- **Core (`core/`, `models/`, `graph/`, `reporting/`, `service/`, `cache.py`, `history.py`, `validator.py`):** CLI, configuração, varredura segura, identidade canônica de projetos por `project.id`, multigrafo global, consolidação/deduplicação com rastreabilidade de origem (`AuditConsolidator`), cache incremental SQLite (`SqliteIncrementalCache`), histórico/comparação entre execuções, relatórios agnósticos e fachada de serviço (`service/AuditBackendService`) desacoplada para qualquer GUI.
- **Interface Gráfica Opcional (`frontend/flet_app/`):** GUI Desktop/Web em Flet totalmente separada do núcleo (comunica-se exclusivamente com `hermitcore.service.AuditBackendProtocol`, permitindo trocar facilmente para PySide6/Qt, Tauri, Electron ou WPF). Detalhes em [frontend/flet_app/README.md](frontend/flet_app/README.md).
- **Módulos de Linguagem (`languages/c/`, `languages/cpp/`, `languages/ada/`, `languages/common/`):** C, C++ (matriz multi-padrão `C++98 -> C++14/17/20/23` com filtragem automática por alvo) e Ada (suportando tanto upgrade `Ada 83/95/2005/2012 -> Ada 2022` quanto migração cross-language `Ada -> C++`), governados por um `[migration]` agnóstico à linguagem (`mode`, `source_language`, `target_language`, `source_standard`, `target_standard`).
- **Plugins Tecnológicos (`plugins/boost/`, `plugins/codejock/`, `plugins/qt/`):** plugins independentes com bases de conhecimento e regras próprias (ativáveis/desativáveis sem editar o Core), incluindo suporte agnóstico a Qt 4/5/6 com estratégia configurável (`[plugins.qt] strategy = "remove_framework" | "upgrade" | "audit_only"`).
- **Integrações de Build (`build_systems/`):** Visual Studio / MSBuild (`.sln`, `.vcproj`/`.vsprops`, `.vcxproj`), CMake (`CMakeLists.txt`), Makefile/NMake e GNAT Project (`.gpr` para ecossistemas Ada).
- **Plataforma e Arquitetura (`platform/windows/`):** APIs Win32/MFC/ATL/COM, portabilidade LLP64/x64, inspeção PE/COFF (`.exe`, `.dll`, `.ocx`, `.lib`, `.obj`) e matriz arquitetural x86/x64.

---

## 2. Pipeline de Regras e Autoria Extensível

O fluxo de aplicação de regras segue **6 estágios determinísticos** (documentados em [docs/RULE_PIPELINE_AND_AUTHORING.md](docs/RULE_PIPELINE_AND_AUTHORING.md)):

1. **Descoberta & Leitura (`discovery/`):** enumera arquivos respeitando exclusões e decodifica com segurança.
2. **Sanitização em 2 Camadas (`languages/common/lexer.py`):** preserva linhas exatas e diretivas `#ifdef`, separando `sanitized_code_by_file` (sem comentários nem strings, para `regex_code`) de `raw_no_comments_by_file` (sem comentários, mantendo strings, para `regex_raw`).
3. **Resolução do Catálogo (`rules/__init__.py`):** carrega os 20 domínios JSON built-in, valida e mescla **Rule Packs JSON externos** (`external_rule_files` e `external_rule_dirs`) e aplica `rule_overrides`.
4. **Avaliação em 3 Trilhas (`analyzers/orchestrator.py`):** executa a trilha lexical (`languages/common/rule_runner.py` com índice por extensão e lookup de linha em $O(\log N)$), a trilha de unidades normalizadas (`analyzers/unit_rule_stage.py` com registro declarativo via `@register_unit_rule` em `analyzers/rules/`) e a trilha programática (AST, grafo, build e plugins).
5. **Consolidação & Overrides (`core/consolidator.py`):** deduplica achados, aplica overrides de severidade/habilitação e gera `finding_id` determinístico.
6. **Supressões & Baseline (`analyzers/suppressions.py`):** aplica comentários inline `hermitcore-ignore` e comparação de baseline antes de gerar relatórios.

---

## 3. Requisitos e Dependências

- **Python:** `>= 3.11`.
- **Núcleo (CLI, análise, JSON, CSV, Markdown, DOT, Mermaid):** **zero** dependências externas (`dependencies = []` — 100% biblioteca padrão do Python).
- **Exportação PDF (opcional, 100% offline):** utiliza `fpdf2==2.8.2` com gráficos vetoriais nativos (sem exigir `matplotlib`). As wheels offline estão incluídas em `wheelhouse/pdf/`:
  ```powershell
  python -m pip install --no-index --find-links wheelhouse/pdf fpdf2==2.8.2
  ```

---

## 4. Instalação, Testes e Execução Offline

### Execução direta sem instalação
```powershell
$env:PYTHONPATH = "src"
python -m hermitcore --help
python -m hermitcore doctor
python -m pytest
```

### Instalação offline via wheelhouse local
```powershell
python -m pip wheel --no-deps . -w .\dist\wheelhouse
python -m pip install --no-index --find-links .\dist\wheelhouse hermitcore
hermitcore --version
```

### Executável Windows Standalone (`.exe` via PyInstaller — Opcional)
```powershell
pyinstaller --clean --noconfirm hermitcore.spec
# Saída portátil onedir: .\dist\HermitCore\HermitCore.exe (GUI) e .\dist\HermitCore\hermitcore-cli.exe (CLI)
```

---

## 5. Comandos CLI e Diagnóstico Cirúrgico

```text
hermitcore --help
hermitcore --version
hermitcore doctor
hermitcore init-config <TARGET_TOML> [--force]
hermitcore show-config [--config FILE] [--format toml|json]
hermitcore scan <ROOT> --output <DIR> [opções]
hermitcore validate <AUDIT_DIR>
hermitcore export-pdf <AUDIT_DIR> [--mode all|individual|dossier] [--view full|executive|technical]
hermitcore export-html <AUDIT_DIR>
hermitcore history <OUTPUT_DIR> [--json]
hermitcore compare <BASELINE_DIR> <CURRENT_DIR> [--json]
```

### Exemplo de Auditoria com Trace Cirúrgico e PDF
```powershell
hermitcore scan D:\ProjetosLegados --output D:\RelatoriosAuditoria `
    --config .\examples\sample_config.toml `
    --include-root D:\SDKsCompartilhados `
    --trace-rule CPP-AUTO-PTR `
    --trace-file legacy.cpp `
    --debug-jsonl `
    --hash-binaries `
    --pdf --pdf-mode all --pdf-view full
```

### Opções Principais de `scan`

| Opção | Descrição |
|---|---|
| `--output, -o DIR` | **Obrigatório.** Diretório externo onde será criada a pasta de execução fora de `<ROOT>`. Recusa escrita dentro ou contendo `<ROOT>`. |
| `--config FILE` | Arquivo opcional `.toml` ou `.json` com exclusões, aliases, plugins, overrides de regras, rule packs externos (`external_rule_files`/`external_rule_dirs`) e dicas da lib 32-bit. |
| `--include-root DIR` | Raiz externa autorizada (somente leitura) para resolver headers/libs fora de `<ROOT>` (repetível). |
| `--exclude GLOB` | Diretório ou padrão glob adicional a ignorar na varredura textual profunda (repetível). |
| `--max-file-size MB` | Limite máximo em MB para leitura de arquivos textuais (padrão: `16.0`). |
| `--hash-binaries` | Calcula SHA-256 dos artefatos binários encontrados. |
| `--no-binary-inspection` | Desativa a inspeção de cabeçalhos PE/COFF. |
| `--anonymize-paths` | Anonimiza prefixos de caminhos locais nos relatórios Markdown e PDF. |
| `--pdf` | Gera relatórios PDF profissionais em `<run_dir>/pdf/` (requer `fpdf2`). |
| `--pdf-mode` | `all`, `individual` ou `dossier` (padrão: `all`). |
| `--pdf-view` | Visão do relatório PDF: `full`, `executive` ou `technical` (padrão: `full`). |
| `--enable-plugin ID` | Restringe os plugins tecnológicos ativos aos IDs indicados (repetível). |
| `--disable-plugin ID` | Desativa um plugin tecnológico específico (ex.: `boost`, `codejock`, `qt`; repetível). |
| `--enable-language ID` | Restringe os módulos de linguagem ativos (ex.: `cpp`, `c`, `ada`; repetível). |
| `--disable-language ID` | Desativa um módulo de linguagem específico (repetível). |
| `--migration-mode` | Direção da migração: `upgrade`, `cross_language` ou `audit_only`. |
| `--source-language` / `--target-language` | Linguagem de origem e destino (ex.: `cpp`/`same`, `ada`/`same`, `ada`/`cpp`). |
| `--source-standard` / `--target-standard` | Padrão de origem e destino (ex.: `c++11` -> `c++20`, `ada83` -> `ada2022`, `ada2012` -> `c++20`). |
| `--log-level LEVEL` | Nível explícito de log no console (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`); sobrepõe `--verbose`/`--quiet`. |
| `--trace-rule RULE_ID` | Rastreia avaliação/consolidação de um `rule_id` específico (repetível; ativa `metadata/debug.jsonl`). |
| `--trace-file SUBSTR` | Filtra eventos de trace para caminhos contendo `SUBSTR` (repetível; ativa `metadata/debug.jsonl`). |
| `--debug-jsonl` | Grava eventos estruturados em JSON Lines em `<run_dir>/metadata/debug.jsonl`. |
| `--verbose` / `--quiet` | Controla detalhamento de log no console (`audit.log` completo é salvo em `metadata/`). |

### Códigos de Saída (Exit Codes)

| Código | Significado |
|---|---|
| `0` | Operação concluída sem erros de leitura/parsing (findings podem existir). |
| `1` | Erro de uso da CLI, configuração inválida, `--output` inseguro, dependência PDF ausente ou `validate` reprovado. |
| `2` | Falha fatal inesperada durante a execução. |
| `3` | Auditoria concluída **parcialmente** (lacunas registradas em `metadata/coverage.json`). |

---

## 6. Relatórios e Logs Gerados

Cada execução cria um diretório isolado fora da árvore auditada contendo:
- `summary.json` e `findings.json` com o consolidado estruturado da auditoria.
- `REPORT.md` (e opcionalmente `html/` e `pdf/`).
- `metadata/audit.log` (log textual completo), `metadata/coverage.json` e, quando habilitado por `--debug-jsonl`, `--trace-rule` ou `--trace-file`, `metadata/debug.jsonl`.
