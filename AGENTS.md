# AGENTS.md — Instruções Permanentes (HermitCore)

> **Contexto curto (8K):** leia apenas este arquivo + `LOCAL_AI_TASK.md` ao iniciar. Abra `GIT_WORKFLOW.md` só na etapa de Git e `docs/antigravity/*` só se houver dúvida arquitetural pontual. **Não leia o repositório inteiro** nem presuma memória de sessões anteriores.

## 1. Ambiente e Shell
- **Projeto:** `hermitcore` (auditor estático offline/read-only p/ C/C++/Ada/Qt) em `C:\dev\hermitcore\hermitcore`.
- **Python:** `py -3.11` (Windows). Core `src/hermitcore/`: **100% stdlib** (`dependencies = []`).
- **Opcionais:** `flet==1.1.4` (`frontend/flet_app/`), `fpdf2==2.8.2`, `pytest>=8.0`.
- **PowerShell 5.1:** nunca use `&&` ou `||` (use `;` e cheque `$LASTEXITCODE`); não use utilitários/flags POSIX (`head -n`, `rm -rf`, `grep`).

## 2. Mapa Rápido (Investigue Sob Demanda)
- `src/hermitcore/`: `cli.py`, `pipeline.py`, `config.py`, `history.py` (`preferences.json` em `HERMITCORE_HOME`).
- `src/hermitcore/service/`: `contracts.py` (DTOs) e `backend.py` (`AuditBackendService`) — **única porta** da GUI.
- `src/hermitcore/{analyzers,languages,plugins,rules,reporting}/`: motores, catálogo JSON de regras e relatórios (`.md`, `html_report.py`, `pdf_report.py`, `pdf_charts.py`, `patch_suggestions.py`).
- `frontend/flet_app/`: `app.py`, `state.py`, `theme.py`, `components.py`, `views/{scan,results,history,settings}_view.py`.
- `tests/{unit,integration}/`: testes funcionais e invariantes AST.

## 3. Restrições Inegociáveis (Verificadas por Testes AST)
1. **Read-only no projeto auditado:** nunca criar/alterar/compilar arquivos na árvore auditada; outputs sempre externos (`validate_output_outside_roots()`).
2. **Core 100% offline (`src/hermitcore/`):** proibido importar `subprocess`, `socket`, `urllib`, `http`, `ftplib`, `smtplib`, `telnetlib`, `xmlrpc`, `requests`, `httpx`, `aiohttp`, `webbrowser`; proibido chamar `eval`, `exec`, `compile`; proibido `http://`/`https://` em HTML/PDF (`test_phase_g_safety_offline_stability.py`).
3. **Fronteira Backend ↔ Frontend:** `frontend/flet_app/` **só importa** `hermitcore.service`; `src/hermitcore/` nunca importa `flet` ou `frontend` (`test_service_backend_and_gui_boundary.py`).
4. **PDF agnóstico:** sem termos acoplados (`boost`, `codejock`, `vcproj`, `vs2005`, `cpp_lexical`, `toolkitpro`) em `pdf_report.py`/`pdf_charts.py`.
5. **Privacidade:** com `anonymize_paths=True`, zero vazamento do caminho/pasta raiz (`<ROOT>`).

## 4. Padrões Técnicos
- **Regex:** nunca use `^\s*` com `re.MULTILINE`; use `^[ \t]*`.
- **Flet 1.1.4 (validado por AST):** `ft.run(app_entry)`; botões com `content=` (não `text=`); `TextField` usa `helper=` (nunca `helper_text=`); `FilePicker` em `page.services` com `async def`; abas com `Tabs`+`TabBar`+`Container(expand=True)` (`animation_duration=0`, sem `TabBarView` em árvore/código); nunca `expand=True` dentro de `Row(wrap=True)`; `scroll_to` via `page.run_task` + `ScrollKey`; tema padrão atual `"system"` (`winreg`) com alternância no rodapé do `NavigationRail`.
- **Regras:** cadastrar em `src/hermitcore/rules/{core,languages,platform,plugins}/*.json` (nunca hardcodar em Python); customizações do usuário apenas em `preferences.json`.

## 5. Como Trabalhar com Autonomia (8K)
1. **Entenda primeiro:** leia `LOCAL_AI_TASK.md` e defina em 3 linhas objetivo, escopo e critérios verificáveis.
2. **Investigue incrementalmente:** busque símbolos/nomes antes de abrir arquivos; leia apenas trechos relevantes e rastreie dependências diretas (ex.: preferências = `history.py` → `service/contracts.py` → `service/backend.py` → `state.py` → `views/`).
3. **Decida sem travar:** siga o padrão do módulo vizinho; escolha a solução mais simples, local e retrocompatível (compatível com `preferences.json` existente). Não pergunte detalhes triviais ao usuário.
4. **Respeite o escopo:** altere só o necessário; não refatore código alheio, não altere versão/release nem configs sem pedido.
5. **Divida em passos curtos:** execute em etapas pequenas (investigar → serviço/estado → UI → testes → Git), validando após cada etapa. Em tarefas longas, atualize `Progresso / Resultado` em `LOCAL_AI_TASK.md` (3–5 linhas) para preservar contexto.
6. **Priorize execução sobre texto:** valide sempre com testes concretos.

## 6. Validação Obrigatória
```powershell
# Testes direcionados (rápido)
py -3.11 -m pytest tests/unit/<teste_relevante>.py -q
# Se alterou frontend/flet_app/ (fronteira + kwargs Flet + zero RuntimeWarning)
py -3.11 -W error::RuntimeWarning -m pytest tests/unit/test_service_backend_and_gui_boundary.py tests/integration/test_custom_rule_lifecycle.py -q
# Suíte completa (obrigatório 100% verde antes de commitar)
py -3.11 -m pytest -q
```
- Sempre adicione/atualize testes isolando `HERMITCORE_HOME` via `monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "hc_home"))`.
- Siga `GIT_WORKFLOW.md` para branch, commit e push: **sempre** integre com `merge --no-ff` em `develop` e execute `git push origin develop` após testes 100% verdes (sem precisar perguntar). **Nunca trabalhe nem faça push na `main`.**

## 7. Quando Parar e Perguntar
Pare **somente** se:
1. A tarefa exigir quebrar a Seção 3 ou instalar dependência externa nova.
2. Houver ambiguidade de negócio/UX com alto impacto difícil de reverter.
3. Houver alterações inesperadas em código no `git status`, conflito de merge ou falha de `git push`.
4. Um teste continuar falhando após 2 tentativas concretas de correção.
5. Envolver promoção para `main` ou tag/release `vX.Y.Z`.

## 8. Registro Final
No resumo final e em `LOCAL_AI_TASK.md` (`Progresso / Resultado`), informe de forma concisa: **arquivos alterados**, **testes executados e resultado exato**, **decisões assumidas** e **limitações não verificadas** (nunca afirme como testado o que não foi executado).
