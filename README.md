# `hermitcore` — Plataforma Modular de Auditoria Estática Offline (C e C++)

`hermitcore` é uma ferramenta **standalone em Python 3.11+ com interface CLI, 100% offline e estritamente somente leitura**, para auditoria técnica, análise arquitetural, grafo de dependências, compatibilidade de linguagens/plataformas e planejamento de modernização de ecossistemas **C e C++**.

> **Garantia Inegociável de Segurança:** A ferramenta **jamais** edita, converte, formata, renomeia ou cria arquivos dentro da árvore auditada; **jamais** invoca compiladores (`cl.exe`, MSBuild, CMake) ou executa binários/scripts/código arbitrário; **jamais** realiza conexões de rede/DNS ou consultas externas.

---

## 1. Arquitetura Modular

O sistema separa responsabilidades em dimensões técnicas desacopladas (detalhes em [docs/ARCHITECTURE_AND_EXTENSION_GUIDE.md](docs/ARCHITECTURE_AND_EXTENSION_GUIDE.md) e [AGENTS.md](AGENTS.md)):

- **Core (`core/`, `models/`, `graph/`, `reporting/`, `service/`, `history.py`, `validator.py`):** CLI, configuração, varredura segura, identidade canônica de projetos por `project.id`, multigrafo global, consolidação/deduplicação com rastreabilidade de origem (`AuditConsolidator`), histórico/comparação entre execuções, relatórios agnósticos e fachada de serviço (`service/AuditBackendService`) desacoplada para qualquer GUI.
- **Interface Gráfica Opcional (`frontend/flet_app/`):** GUI Desktop/Web em Flet totalmente separada do núcleo (comunica-se exclusivamente com `hermitcore.service.AuditBackendProtocol`, permitindo trocar facilmente para PySide6/Qt, Tauri, Electron ou WPF). Detalhes em [frontend/flet_app/README.md](frontend/flet_app/README.md).
- **Módulos de Linguagem (`languages/c/`, `languages/cpp/`, `languages/ada/`, `languages/common/`):** C, C++ (matriz multi-padrão `C++98 -> C++14/17/20/23` com filtragem automática por alvo) e Ada (suportando tanto upgrade `Ada 83/95/2005/2012 -> Ada 2022` quanto migração cross-language `Ada -> C++`), governados por um `[migration]` agnóstico à linguagem (`mode`, `source_language`, `target_language`, `source_standard`, `target_standard`).
- **Plugins Tecnológicos (`plugins/boost/`, `plugins/codejock/`, `plugins/qt/`):** plugins independentes com bases de conhecimento e regras próprias (ativáveis/desativáveis sem editar o Core), incluindo suporte agnóstico a Qt 4/5/6 com estratégia configurável (`[plugins.qt] strategy = "remove_framework" | "upgrade" | "audit_only"`).
- **Integrações de Build (`build_systems/`):** Visual Studio / MSBuild (`.sln`, `.vcproj`/`.vsprops`, `.vcxproj`), CMake (`CMakeLists.txt`), Makefile/NMake e GNAT Project (`.gpr` para ecossistemas Ada).
- **Plataforma e Arquitetura (`platform/windows/`):** APIs Win32/MFC/ATL/COM, portabilidade LLP64/x64, inspeção PE/COFF (`.exe`, `.dll`, `.ocx`, `.lib`, `.obj`) e matriz arquitetural x86/x64.

---

## 2. Requisitos e Dependências

- **Python:** `>= 3.11`.
- **Núcleo (CLI, análise, JSON, CSV, Markdown, DOT, Mermaid):** **zero** dependências externas (`dependencies = []` — 100% biblioteca padrão do Python).
- **Exportação PDF (opcional, 100% offline):** utiliza `fpdf2==2.8.2` com gráficos vetoriais nativos (sem exigir `matplotlib`). As wheels offline estão incluídas em `wheelhouse/pdf/`:
  ```powershell
  python -m pip install --no-index --find-links wheelhouse/pdf fpdf2==2.8.2
  ```

---

## 3. Instalação e Execução Offline

### Execução direta sem instalação
```powershell
$env:PYTHONPATH = "C:\caminho\para\hermitcore\src"
python -m hermitcore --help
python -m hermitcore doctor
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

## 4. Comandos CLI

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

### Exemplo de Auditoria Completa com PDF
```powershell
hermitcore scan D:\ProjetosLegados --output D:\RelatoriosAuditoria `
    --config .\examples\sample_config.toml `
    --include-root D:\SDKsCompartilhados `
    --hash-binaries `
    --pdf --pdf-mode all --pdf-view full `
    --verbose
```

### Opções Principais de `scan`

| Opção | Descrição |
|---|---|
| `--output, -o DIR` | **Obrigatório.** Diretório externo onde será criada a pasta `audit_YYYYMMDD_HHMMSS_<id>`. Recusa escrita dentro ou contendo `<ROOT>`. |
| `--config FILE` | Arquivo opcional `.toml` ou `.json` com exclusões, aliases, plugins, overrides de regras e dicas da lib 32-bit. |
| `--include-root DIR` | Raiz externa autorizada (somente leitura) para resolver headers/libs fora de `<ROOT>` (repetível). |
| `--exclude GLOB` | Diretório ou padrão glob adicional a ignorar na varredura textual profunda (repetível). |
| `--max-file-size MB` | Limite máximo em MB para leitura de arquivos textuais (padrão: `16.0`). |
| `--hash-binaries` | Calcula SHA-256 dos artefatos binários encontrados. |
| `--no-binary-inspection` | Desativa a inspeção de cabeçalhos PE/COFF. |
| `--anonymize-paths` | Anonimiza prefixos de caminhos locais nos relatórios Markdown e PDF. |
| `--pdf` | Gera relatórios PDF profissionais em `<audit_dir>/pdf/` (requer `fpdf2`). |
| `--pdf-mode` | `all`, `individual` ou `dossier` (padrão: `all`). |
| `--pdf-view` | Visão do relatório PDF: `full`, `executive` ou `technical` (padrão: `full`). |
| `--enable-plugin ID` | Restringe os plugins tecnológicos ativos aos IDs indicados (repetível). |
| `--disable-plugin ID` | Desativa um plugin tecnológico específico (ex.: `boost`, `codejock`, `qt`; repetível). |
| `--enable-language ID` | Restringe os módulos de linguagem ativos (ex.: `cpp`, `c`, `ada`; repetível). |
| `--disable-language ID` | Desativa um módulo de linguagem específico (repetível). |
| `--migration-mode` | Direção da migração: `upgrade`, `cross_language` ou `audit_only`. |
| `--source-language` / `--target-language` | Linguagem de origem e destino (ex.: `cpp`/`same`, `ada`/`same`, `ada`/`cpp`). |
| `--source-standard` / `--target-standard` | Padrão de origem e destino (ex.: `c++11` -> `c++20`, `ada83` -> `ada2022`, `ada2012` -> `c++20`). |
| `--verbose` / `--quiet` | Controla detalhamento de log no console (`audit.log` completo é salvo em `metadata/`). |

### Códigos de Saída (Exit Codes)

| Código | Significado |
|---|---|
| `0` | Operação concluída sem erros de leitura/parsing (findings podem existir). |
| `1` | Erro de uso da CLI, configuração inválida, `--output` inseguro, dependência PDF ausente ou `validate` reprovado. |
| `2` | Falha fatal inesperada durante a execução. |
| `3` | Auditoria concluída **parcialmente** (lacunas registradas em `metadata/coverage.json`). |

---

## 5. Relatórios Gerados

Cada execução cria `audit_YYYYMMDD_HHMMSS_<id>/`:

- **Markdown:** `00_executive_summary.md` .. `12_unresolved_questions.md` e `instructions/phase_00_baseline.md` .. `phase_06_validation.md`.
- **Inventários & Dados Canônicos:** `inventory/inventory.json` (incluindo `active_components` e `component_sections`), `inventory/*.csv`, `findings/findings.json`, `findings/findings.csv`.
- **Grafo:** `graph/dependency_graph.dot` (Graphviz DOT) e `graph/dependency_graph.mmd` (Mermaid).
- **Metadados:** `metadata/audit_metadata.json`, `metadata/coverage.json`, `metadata/ruleset_version.json`, `metadata/audit.log`.
- **Relatório HTML Interativo estilo SonarQube (100% offline):** `html/audit_report.html` (arquivo único sem CDN, com hiperlinks `file:///` e `vscode://file/...:linha`, visualizador de código anotado por linha, filtros ao vivo, tarefas/horas estimadas e todos os relatórios `.md` embarcados).
- **PDFs (quando `--pdf` ou `export-pdf`):** `pdf/audit_report[_executive|_technical].pdf` (capa, sumário com paginação real 2-pass, KPIs, gráficos vetoriais nativos, tabelas proporcionais e cartões de findings sem capítulos vazios) e capítulos individuais `pdf/01_*.pdf` .. `pdf/0N_*.pdf`.

---

## 6. Executando a Suíte de Testes Local

A suíte completa utiliza `pytest` (Python 3.11+):

```powershell
python -m pytest -v
# Com relatório de cobertura (quando pytest-cov estiver instalado):
python -m pytest --cov=hermitcore --cov-report=term-missing
```

*(Nota: em máquinas com múltiplas versões do Python no Windows, utilize o interpretador onde `pytest` e `fpdf2` estão instalados, por exemplo `py -3.11 -m pytest -v`.)*

---

## 7. Limitações Metodológicas

1. **Análise estática/lexical não substitui compilação, testes ou revisão humana:** os módulos C e C++ não executam pré-processamento completo nem constroem AST semântica de templates/sobrecargas.
2. **Headers `.h`:** a extensão `.h` sozinha não define se o arquivo é C ou C++; quando o contexto é insuficiente, a incerteza é registrada explicitamente em `detected_language` / `language_uncertainty`.
3. **Ausência de finding não é certificado de compatibilidade:** compatibilidade funcional, ABI, CRT, licenciamento (ex.: Codejock) e comportamento em runtime exigem validação humana controlada em branch/cópia de migração.
4. **Bibliotecas 32-bit sem código-fonte:** tratadas como caixa-preta; viabilidade de isolamento via processo auxiliar `x86` + IPC depende de verificação humana da API e restrições do fornecedor.
