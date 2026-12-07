# AGENTS.md — Instruções Permanentes para Agentes (HermitCore)

> **Leitura inicial obrigatória em novas conversas:**
> 1. Este arquivo (`AGENTS.md`)
> 2. `docs/antigravity/NEXT_TASKS.md` (estado atual e próximo passo)
> 3. `docs/antigravity/ARCHITECTURE.md` e `docs/antigravity/IMPLEMENTATION_STATUS.md` (conforme a tarefa)
> 4. `docs/antigravity/DECISIONS.md` e `docs/antigravity/PROJECT_CONTEXT.md` (quando tomar decisões arquiteturais)

---

## 1. Identidade e Ambiente
- **Projeto:** `hermitcore` (v0.11.0), workspace atual em `C:\dev\hermitcore\hermitcore`.
- **Interpretador:** Python `3.11+` (`py -3.11` no Windows).
- **Núcleo (`src/hermitcore/`):** **zero** dependências externas obrigatórias (`dependencies = []`, 100% stdlib).
- **Opcionais:** `fpdf2==2.8.2` (PDF offline em `wheelhouse/pdf/`), `flet==1.1.4` (GUI isolada em `frontend/flet_app/`), `pytest>=8.0`.

---

## 2. Restrições Inegociáveis (Verificadas por Testes AST)

1. **Estritamente somente leitura sobre o projeto auditado:** nunca modificar, criar, renomear ou compilar arquivos dentro da árvore auditada; todo output deve ser gravado em diretório externo validado por `validate_output_outside_roots()`.
2. **100% Offline e sem execução externa no Core (`src/hermitcore/`):**
   - **Proibido importar** em `src/hermitcore/`: `subprocess`, `socket`, `urllib`, `http`, `ftplib`, `smtplib`, `telnetlib`, `xmlrpc`, `requests`, `httpx`, `aiohttp`, `webbrowser`.
   - **Proibido chamar** em `src/hermitcore/`: `eval`, `exec`, `compile`.
   - **Proibido** gerar HTML/PDF com links externos (`http://` ou `https://` em assets/CDNs).
   - Verificado por `tests/integration/test_phase_g_safety_offline_stability.py`.
3. **Fronteira estrita Backend ↔ Frontend:**
   - `frontend/flet_app/` **só pode importar** `hermitcore.service` (nunca `pipeline`, `core`, `config`, `analyzers`, `models`, `reporting`, `rules` ou `history`).
   - `src/hermitcore/` **nunca pode importar** `flet` ou `frontend`.
   - Verificado por `tests/unit/test_service_backend_and_gui_boundary.py`.
4. **Motor PDF agnóstico a tecnologias:**
   - `src/hermitcore/reporting/pdf_report.py` e `pdf_charts.py` não podem conter termos acoplados (`boost`, `codejock`, `vcproj`, `vs2005`, `cpp_lexical`, `toolkitpro`).
   - Verificado por `tests/unit/test_pdf_reporting.py`.
5. **Anonimização de privacidade:**
   - Quando `anonymize_paths=True`, nenhum prefixo da raiz nem o nome da pasta raiz podem vazar em Markdown/PDF (`<ROOT>`).
   - Verificado por `tests/integration/test_phase_f_reports_consistency.py`.

---

## 3. Regras Técnicas de Desenvolvimento

- **Performance de Regex (Crítico):** nunca use `^\s*` com `re.MULTILINE` em código sanitizado (causa *catastrophic backtracking* $O(N^2)$ em headers grandes com comentários removidos). Use sempre `^[ \t]*`.
- **Flet 1.1.4 (APIs obrigatórias):**
  - Entrypoint: `ft.run(app_entry)` (não `ft.app`).
  - Botões: `ft.FilledButton(content=...)` / `ft.OutlinedButton(content=...)` (não `text=`).
  - `ft.TextField` usa `helper=` (nunca `helper_text=`).
  - Nunca colocar `expand=True` em controles filhos diretos de `ft.Row(wrap=True)`.
  - `ft.FilePicker()` registrado em `page.services` com handlers `async def` (`await file_picker.get_directory_path(...)`, `save_file(...)`, `pick_files(...)`).
  - Abas: **não usar `ft.TabBarView`** em views com árvore/código (causa deslize horizontal fantasma no Flutter); usar `ft.Tabs` + `ft.TabBar` + `ft.Container(expand=True)` controlado por `on_change` com `animation_duration=0`.
  - Scroll programático: `code_scroll_col.scroll_to(...)` é `async` — agendar via `page.run_task(...)` com `ft.ScrollKey(...)`.
  - Tema padrão: `"system"` (segue Windows via `winreg`), botão de alternância no canto inferior esquerdo (`NavigationRail(..., pin_trailing_to_bottom=True)`).
- **Novas regras:** sempre cadastrar no arquivo de domínio apropriado sob `src/hermitcore/rules/{core,languages,platform,plugins}/*.json` (registrando novos arquivos em `RULE_CATALOG_FILES` de `src/hermitcore/rules/__init__.py`) com `effort_profile` e `explanation` completos (`why_problem`, `standard_ref`, `before_example`, `after_example`) — nunca hardcodar `RuleDefinition(...)` em módulos Python.
- **Regras customizadas de usuário:** nunca sobrescrever os JSONs embutidos sob `src/hermitcore/rules/` ou `src/hermitcore/knowledge/`; salvar apenas no JSON unificado (`preferences.json`) com validação prévia de regex.

---

## 4. Comandos de Verificação

```powershell
# Suíte completa de testes (obrigatório passar 100% antes de concluir alterações)
py -3.11 -m pytest -q

# CLI sem instalação editável
$env:PYTHONPATH = "src"
py -3.11 -m hermitcore --version
py -3.11 -m hermitcore doctor

# GUI Desktop Flet
py -3.11 frontend/flet_app/run_gui.py

# Build pasta portátil Windows (PyInstaller onedir)
py -3.11 -m PyInstaller --clean --noconfirm hermitcore.spec
```

- Ao finalizar alterações de código, sempre rodar `py -3.11 -m pytest -q` (e smoke-test com `-W error::RuntimeWarning` quando tocar em `frontend/flet_app/`).
- Evitar especulação: sempre distinguir fato observado, inferência, recomendação e item não determinado.

---

## 5. Fluxo Obrigatório de Git, Branches e Releases (`main` ↔ `develop`)

- **Estrutura de branches:**
  - `main`: branch estável de produção/releases. **Nunca commitar nem dar `push` direto em `main`** durante desenvolvimento.
  - `develop`: branch intermediária de integração contínua. Toda tarefa nova nasce a partir de `develop` e é mesclada de volta em `develop` via PR.
- **Branches por tarefa (a partir de `develop`):**
  - `feat/<tema>` (nova funcionalidade ou onda arquitetural)
  - `fix/<tema>` (correção de bug)
  - `refactor/<tema>` (refatoração estrutural)
  - `docs/<tema>` (alterações apenas documentais)
- **Antes de commitar:** garantir `py -3.11 -m pytest -q` 100% verde (e smoke-test Flet com `-W error::RuntimeWarning` quando alterar `frontend/flet_app/`).
- **Commit e Push:** escrever mensagem de commit objetiva resumindo *o quê* e *por quê*, e publicar a branch no GitHub via `git push -u origin <nome-da-branch>` para revisão/PR apontando para **`develop`**.
- **Promoção para `main` e Release Versionada (SemVer + Rollback):**
  - Quando `develop` estiver madura e validada (sob confirmação do usuário), promover `develop` → `main`, atualizar a versão SemVer (`MAJOR.MINOR.PATCH`) em `pyproject.toml`, `src/hermitcore/__init__.py` e `CHANGELOG.md`, e criar **tag anotada** `git tag -a vX.Y.Z -m "Release vX.Y.Z: ..."` + `git push origin vX.Y.Z`.
  - **Rollback seguro:** qualquer release anterior pode ser restaurada a qualquer momento via `git checkout vX.Y.Z` (inspeção/build) ou `git checkout -b hotfix/rollback-vX.Y.Z vX.Y.Z` / `git revert`.
