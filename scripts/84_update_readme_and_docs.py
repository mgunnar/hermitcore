"""Wave 23 (Script 84): Update README.md and docs/ARCHITECTURE_AND_EXTENSION_GUIDE.md
to reflect the 6-stage rule pipeline, external JSON rule packs, declarative unit-rule
registration, structured logging/debug.jsonl, and CLI trace flags.

Idempotent script validated with ast.parse, compile(), and symtable.
"""

from __future__ import annotations

import ast
import symtable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README_PATH = ROOT / "README.md"
ARCH_GUIDE_PATH = ROOT / "docs" / "ARCHITECTURE_AND_EXTENSION_GUIDE.md"

_F = "\x60" * 3

README_CONTENT = f"""# {_F[0]}hermitcore{_F[0]} — Plataforma Modular de Auditoria Estática Offline (C e C++)

{_F[0]}hermitcore{_F[0]} é uma ferramenta **standalone em Python 3.11+ com interface CLI, 100% offline e estritamente somente leitura**, para auditoria técnica, análise arquitetural, grafo de dependências, compatibilidade de linguagens/plataformas e planejamento de modernização de ecossistemas **C e C++** (e Ada).

> **Garantia Inegociável de Segurança:** A ferramenta **jamais** edita, converte, formata, renomeia ou cria arquivos dentro da árvore auditada; **jamais** invoca compiladores ({_F[0]}cl.exe{_F[0]}, MSBuild, CMake) ou executa binários/scripts/código arbitrário; **jamais** realiza conexões de rede/DNS ou consultas externas.

---

## 1. Arquitetura Modular

O sistema separa responsabilidades em dimensões técnicas desacopladas (detalhes em [docs/ARCHITECTURE_AND_EXTENSION_GUIDE.md](docs/ARCHITECTURE_AND_EXTENSION_GUIDE.md), [docs/RULE_PIPELINE_AND_AUTHORING.md](docs/RULE_PIPELINE_AND_AUTHORING.md) e [AGENTS.md](AGENTS.md)):

- **Core ({_F[0]}core/{_F[0]}, {_F[0]}models/{_F[0]}, {_F[0]}graph/{_F[0]}, {_F[0]}reporting/{_F[0]}, {_F[0]}service/{_F[0]}, {_F[0]}cache.py{_F[0]}, {_F[0]}history.py{_F[0]}, {_F[0]}validator.py{_F[0]}):** CLI, configuração, varredura segura, identidade canônica de projetos por {_F[0]}project.id{_F[0]}, multigrafo global, consolidação/deduplicação com rastreabilidade de origem ({_F[0]}AuditConsolidator{_F[0]}), cache incremental SQLite ({_F[0]}SqliteIncrementalCache{_F[0]}), histórico/comparação entre execuções, relatórios agnósticos e fachada de serviço ({_F[0]}service/AuditBackendService{_F[0]}) desacoplada para qualquer GUI.
- **Interface Gráfica Opcional ({_F[0]}frontend/flet_app/{_F[0]}):** GUI Desktop/Web em Flet totalmente separada do núcleo (comunica-se exclusivamente com {_F[0]}hermitcore.service.AuditBackendProtocol{_F[0]}, permitindo trocar facilmente para PySide6/Qt, Tauri, Electron ou WPF). Detalhes em [frontend/flet_app/README.md](frontend/flet_app/README.md).
- **Módulos de Linguagem ({_F[0]}languages/c/{_F[0]}, {_F[0]}languages/cpp/{_F[0]}, {_F[0]}languages/ada/{_F[0]}, {_F[0]}languages/common/{_F[0]}):** C, C++ (matriz multi-padrão {_F[0]}C++98 -> C++14/17/20/23{_F[0]} com filtragem automática por alvo) e Ada (suportando tanto upgrade {_F[0]}Ada 83/95/2005/2012 -> Ada 2022{_F[0]} quanto migração cross-language {_F[0]}Ada -> C++{_F[0]}), governados por um {_F[0]}[migration]{_F[0]} agnóstico à linguagem ({_F[0]}mode{_F[0]}, {_F[0]}source_language{_F[0]}, {_F[0]}target_language{_F[0]}, {_F[0]}source_standard{_F[0]}, {_F[0]}target_standard{_F[0]}).
- **Plugins Tecnológicos ({_F[0]}plugins/boost/{_F[0]}, {_F[0]}plugins/codejock/{_F[0]}, {_F[0]}plugins/qt/{_F[0]}):** plugins independentes com bases de conhecimento e regras próprias (ativáveis/desativáveis sem editar o Core), incluindo suporte agnóstico a Qt 4/5/6 com estratégia configurável ({_F[0]}[plugins.qt] strategy = "remove_framework" | "upgrade" | "audit_only"{_F[0]}).
- **Integrações de Build ({_F[0]}build_systems/{_F[0]}):** Visual Studio / MSBuild ({_F[0]}.sln{_F[0]}, {_F[0]}.vcproj{_F[0]}/{_F[0]}.vsprops{_F[0]}, {_F[0]}.vcxproj{_F[0]}), CMake ({_F[0]}CMakeLists.txt{_F[0]}), Makefile/NMake e GNAT Project ({_F[0]}.gpr{_F[0]} para ecossistemas Ada).
- **Plataforma e Arquitetura ({_F[0]}platform/windows/{_F[0]}):** APIs Win32/MFC/ATL/COM, portabilidade LLP64/x64, inspeção PE/COFF ({_F[0]}.exe{_F[0]}, {_F[0]}.dll{_F[0]}, {_F[0]}.ocx{_F[0]}, {_F[0]}.lib{_F[0]}, {_F[0]}.obj{_F[0]}) e matriz arquitetural x86/x64.

---

## 2. Pipeline de Regras e Autoria Extensível

O fluxo de aplicação de regras segue **6 estágios determinísticos** (documentados em [docs/RULE_PIPELINE_AND_AUTHORING.md](docs/RULE_PIPELINE_AND_AUTHORING.md)):

1. **Descoberta & Leitura ({_F[0]}discovery/{_F[0]}):** enumera arquivos respeitando exclusões e decodifica com segurança.
2. **Sanitização em 2 Camadas ({_F[0]}languages/common/lexer.py{_F[0]}):** preserva linhas exatas e diretivas {_F[0]}#ifdef{_F[0]}, separando {_F[0]}sanitized_code_by_file{_F[0]} (sem comentários nem strings, para {_F[0]}regex_code{_F[0]}) de {_F[0]}raw_no_comments_by_file{_F[0]} (sem comentários, mantendo strings, para {_F[0]}regex_raw{_F[0]}).
3. **Resolução do Catálogo ({_F[0]}rules/__init__.py{_F[0]}):** carrega os 20 domínios JSON built-in, valida e mescla **Rule Packs JSON externos** ({_F[0]}external_rule_files{_F[0]} e {_F[0]}external_rule_dirs{_F[0]}) e aplica {_F[0]}rule_overrides{_F[0]}.
4. **Avaliação em 3 Trilhas ({_F[0]}analyzers/orchestrator.py{_F[0]}):** executa a trilha lexical ({_F[0]}languages/common/rule_runner.py{_F[0]} com índice por extensão e lookup de linha em $O(\\log N)$), a trilha de unidades normalizadas ({_F[0]}analyzers/unit_rule_stage.py{_F[0]} com registro declarativo via {_F[0]}@register_unit_rule{_F[0]} em {_F[0]}analyzers/rules/{_F[0]}) e a trilha programática (AST, grafo, build e plugins).
5. **Consolidação & Overrides ({_F[0]}core/consolidator.py{_F[0]}):** deduplica achados, aplica overrides de severidade/habilitação e gera {_F[0]}finding_id{_F[0]} determinístico.
6. **Supressões & Baseline ({_F[0]}analyzers/suppressions.py{_F[0]}):** aplica comentários inline {_F[0]}hermitcore-ignore{_F[0]} e comparação de baseline antes de gerar relatórios.

---

## 3. Requisitos e Dependências

- **Python:** {_F[0]}>= 3.11{_F[0]}.
- **Núcleo (CLI, análise, JSON, CSV, Markdown, DOT, Mermaid):** **zero** dependências externas ({_F[0]}dependencies = []{_F[0]} — 100% biblioteca padrão do Python).
- **Exportação PDF (opcional, 100% offline):** utiliza {_F[0]}fpdf2==2.8.2{_F[0]} com gráficos vetoriais nativos (sem exigir {_F[0]}matplotlib{_F[0]}). As wheels offline estão incluídas em {_F[0]}wheelhouse/pdf/{_F[0]}:
  {_F}powershell
  python -m pip install --no-index --find-links wheelhouse/pdf fpdf2==2.8.2
  {_F}

---

## 4. Instalação, Testes e Execução Offline

### Execução direta sem instalação
{_F}powershell
$env:PYTHONPATH = "src"
python -m hermitcore --help
python -m hermitcore doctor
python -m pytest
{_F}

### Instalação offline via wheelhouse local
{_F}powershell
python -m pip wheel --no-deps . -w .\\dist\\wheelhouse
python -m pip install --no-index --find-links .\\dist\\wheelhouse hermitcore
hermitcore --version
{_F}

### Executável Windows Standalone ({_F[0]}.exe{_F[0]} via PyInstaller — Opcional)
{_F}powershell
pyinstaller --clean --noconfirm hermitcore.spec
# Saída portátil onedir: .\\dist\\HermitCore\\HermitCore.exe (GUI) e .\\dist\\HermitCore\\hermitcore-cli.exe (CLI)
{_F}

---

## 5. Comandos CLI e Diagnóstico Cirúrgico

{_F}text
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
{_F}

### Exemplo de Auditoria com Trace Cirúrgico e PDF
{_F}powershell
hermitcore scan D:\\ProjetosLegados --output D:\\RelatoriosAuditoria `
    --config .\\examples\\sample_config.toml `
    --include-root D:\\SDKsCompartilhados `
    --trace-rule CPP-AUTO-PTR `
    --trace-file legacy.cpp `
    --debug-jsonl `
    --hash-binaries `
    --pdf --pdf-mode all --pdf-view full
{_F}

### Opções Principais de {_F[0]}scan{_F[0]}

| Opção | Descrição |
|---|---|
| {_F[0]}--output, -o DIR{_F[0]} | **Obrigatório.** Diretório externo onde será criada a pasta de execução fora de {_F[0]}<ROOT>{_F[0]}. Recusa escrita dentro ou contendo {_F[0]}<ROOT>{_F[0]}. |
| {_F[0]}--config FILE{_F[0]} | Arquivo opcional {_F[0]}.toml{_F[0]} ou {_F[0]}.json{_F[0]} com exclusões, aliases, plugins, overrides de regras, rule packs externos ({_F[0]}external_rule_files{_F[0]}/{_F[0]}external_rule_dirs{_F[0]}) e dicas da lib 32-bit. |
| {_F[0]}--include-root DIR{_F[0]} | Raiz externa autorizada (somente leitura) para resolver headers/libs fora de {_F[0]}<ROOT>{_F[0]} (repetível). |
| {_F[0]}--exclude GLOB{_F[0]} | Diretório ou padrão glob adicional a ignorar na varredura textual profunda (repetível). |
| {_F[0]}--max-file-size MB{_F[0]} | Limite máximo em MB para leitura de arquivos textuais (padrão: {_F[0]}16.0{_F[0]}). |
| {_F[0]}--hash-binaries{_F[0]} | Calcula SHA-256 dos artefatos binários encontrados. |
| {_F[0]}--no-binary-inspection{_F[0]} | Desativa a inspeção de cabeçalhos PE/COFF. |
| {_F[0]}--anonymize-paths{_F[0]} | Anonimiza prefixos de caminhos locais nos relatórios Markdown e PDF. |
| {_F[0]}--pdf{_F[0]} | Gera relatórios PDF profissionais em {_F[0]}<run_dir>/pdf/{_F[0]} (requer {_F[0]}fpdf2{_F[0]}). |
| {_F[0]}--pdf-mode{_F[0]} | {_F[0]}all{_F[0]}, {_F[0]}individual{_F[0]} ou {_F[0]}dossier{_F[0]} (padrão: {_F[0]}all{_F[0]}). |
| {_F[0]}--pdf-view{_F[0]} | Visão do relatório PDF: {_F[0]}full{_F[0]}, {_F[0]}executive{_F[0]} ou {_F[0]}technical{_F[0]} (padrão: {_F[0]}full{_F[0]}). |
| {_F[0]}--enable-plugin ID{_F[0]} | Restringe os plugins tecnológicos ativos aos IDs indicados (repetível). |
| {_F[0]}--disable-plugin ID{_F[0]} | Desativa um plugin tecnológico específico (ex.: {_F[0]}boost{_F[0]}, {_F[0]}codejock{_F[0]}, {_F[0]}qt{_F[0]}; repetível). |
| {_F[0]}--enable-language ID{_F[0]} | Restringe os módulos de linguagem ativos (ex.: {_F[0]}cpp{_F[0]}, {_F[0]}c{_F[0]}, {_F[0]}ada{_F[0]}; repetível). |
| {_F[0]}--disable-language ID{_F[0]} | Desativa um módulo de linguagem específico (repetível). |
| {_F[0]}--migration-mode{_F[0]} | Direção da migração: {_F[0]}upgrade{_F[0]}, {_F[0]}cross_language{_F[0]} ou {_F[0]}audit_only{_F[0]}. |
| {_F[0]}--source-language{_F[0]} / {_F[0]}--target-language{_F[0]} | Linguagem de origem e destino (ex.: {_F[0]}cpp{_F[0]}/{_F[0]}same{_F[0]}, {_F[0]}ada{_F[0]}/{_F[0]}same{_F[0]}, {_F[0]}ada{_F[0]}/{_F[0]}cpp{_F[0]}). |
| {_F[0]}--source-standard{_F[0]} / {_F[0]}--target-standard{_F[0]} | Padrão de origem e destino (ex.: {_F[0]}c++11{_F[0]} -> {_F[0]}c++20{_F[0]}, {_F[0]}ada83{_F[0]} -> {_F[0]}ada2022{_F[0]}, {_F[0]}ada2012{_F[0]} -> {_F[0]}c++20{_F[0]}). |
| {_F[0]}--log-level LEVEL{_F[0]} | Nível explícito de log no console ({_F[0]}DEBUG{_F[0]}, {_F[0]}INFO{_F[0]}, {_F[0]}WARNING{_F[0]}, {_F[0]}ERROR{_F[0]}, {_F[0]}CRITICAL{_F[0]}); sobrepõe {_F[0]}--verbose{_F[0]}/{_F[0]}--quiet{_F[0]}. |
| {_F[0]}--trace-rule RULE_ID{_F[0]} | Rastreia avaliação/consolidação de um {_F[0]}rule_id{_F[0]} específico (repetível; ativa {_F[0]}metadata/debug.jsonl{_F[0]}). |
| {_F[0]}--trace-file SUBSTR{_F[0]} | Filtra eventos de trace para caminhos contendo {_F[0]}SUBSTR{_F[0]} (repetível; ativa {_F[0]}metadata/debug.jsonl{_F[0]}). |
| {_F[0]}--debug-jsonl{_F[0]} | Grava eventos estruturados em JSON Lines em {_F[0]}<run_dir>/metadata/debug.jsonl{_F[0]}. |
| {_F[0]}--verbose{_F[0]} / {_F[0]}--quiet{_F[0]} | Controla detalhamento de log no console ({_F[0]}audit.log{_F[0]} completo é salvo em {_F[0]}metadata/{_F[0]}). |

### Códigos de Saída (Exit Codes)

| Código | Significado |
|---|---|
| {_F[0]}0{_F[0]} | Operação concluída sem erros de leitura/parsing (findings podem existir). |
| {_F[0]}1{_F[0]} | Erro de uso da CLI, configuração inválida, {_F[0]}--output{_F[0]} inseguro, dependência PDF ausente ou {_F[0]}validate{_F[0]} reprovado. |
| {_F[0]}2{_F[0]} | Falha fatal inesperada durante a execução. |
| {_F[0]}3{_F[0]} | Auditoria concluída **parcialmente** (lacunas registradas em {_F[0]}metadata/coverage.json{_F[0]}). |

---

## 6. Relatórios e Logs Gerados

Cada execução cria um diretório isolado fora da árvore auditada contendo:
- {_F[0]}summary.json{_F[0]} e {_F[0]}findings.json{_F[0]} com o consolidado estruturado da auditoria.
- {_F[0]}REPORT.md{_F[0]} (e opcionalmente {_F[0]}html/{_F[0]} e {_F[0]}pdf/{_F[0]}).
- {_F[0]}metadata/audit.log{_F[0]} (log textual completo), {_F[0]}metadata/coverage.json{_F[0]} e, quando habilitado por {_F[0]}--debug-jsonl{_F[0]}, {_F[0]}--trace-rule{_F[0]} ou {_F[0]}--trace-file{_F[0]}, {_F[0]}metadata/debug.jsonl{_F[0]}.
"""


def validate_python_file(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    ast.parse(source, filename=str(path))
    compile(source, str(path), "exec")
    symtable.symtable(source, str(path), "exec")


def write_if_changed(path: Path, content: str) -> bool:
    if path.exists() and path.read_text(encoding="utf-8") == content:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return True


def update_arch_guide_cross_refs() -> bool:
    if not ARCH_GUIDE_PATH.exists():
        return False
    text = ARCH_GUIDE_PATH.read_text(encoding="utf-8")
    anchor = "RULE_PIPELINE_AND_AUTHORING.md"
    if anchor in text:
        return False
    addition = (
        "\n\n## Pipeline de Regras e Autoria Extensível\n\n"
        "Consulte [RULE_PIPELINE_AND_AUTHORING.md](RULE_PIPELINE_AND_AUTHORING.md) "
        "para o fluxo de 6 estágios, validação de Rule Packs JSON externos, registro "
        "declarativo `@register_unit_rule` e flags de trace (`--trace-rule`, `--trace-file`, `--debug-jsonl`).\n"
    )
    ARCH_GUIDE_PATH.write_text(text.rstrip() + addition, encoding="utf-8")
    return True


def main() -> None:
    changed: list[Path] = []
    if write_if_changed(README_PATH, README_CONTENT):
        changed.append(README_PATH)
    if update_arch_guide_cross_refs():
        changed.append(ARCH_GUIDE_PATH)

    validate_python_file(Path(__file__))
    if changed:
        print("Updated and validated:")
        for p in changed:
            print(f"  - {p.relative_to(ROOT).as_posix()}")
    else:
        print("No changes needed (already idempotent).")


if __name__ == "__main__":
    main()