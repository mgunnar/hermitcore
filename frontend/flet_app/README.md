# GUI Flet — `hermitcore` (Frontend Substituível)

Esta pasta contém uma interface gráfica desktop/web em **Flet**, 100% desacoplada do núcleo da ferramenta.

## Arquitetura de Separação Backend ↔ Frontend

```text
frontend/flet_app/                  (substituível: Flet, PySide6/Qt, Tauri, Electron, WPF...)
   ├── app.py / views/*.py          -> Widgets e navegação Flet
   └── state.py                     -> ViewModel Python puro (sem imports de Flet)
          │
          ▼  (única fronteira permitida — validada via AST nos testes!)
src/hermitcore/service/       (Backend Application Service — 100% stdlib)
   ├── contracts.py                 -> AuditBackendProtocol + DTOs serializáveis em JSON
   └── backend.py                   -> AuditBackendService (orquestra pipeline, histórico, PDF, doctor)
```

- O diretório `frontend/flet_app/` **só importa** `hermitcore.service` — nunca toca diretamente em `pipeline`, `core`, `config`, `analyzers`, `models` ou `reporting`.
- O diretório `src/hermitcore/` **nunca importa** `flet` nem `frontend`, preservando o Core 100% stdlib, offline e somente leitura.
- Para trocar o Flet por outra GUI desktop (ex.: **PySide6/Qt**, **Tkinter/CustomTkinter**, **Tauri/Electron** ou **C#/WPF**), basta:
  1. Em Python desktop: instanciar `AuditBackendService()` e reutilizar `AuditAppState` (`state.py`) ou implementar diretamente sobre `AuditBackendProtocol`.
  2. Em Tauri/Electron/Web/C#: expor os métodos de `AuditBackendService` via IPC (JSON-RPC/stdio) ou FastAPI local usando exatamente os mesmos DTOs (`.to_dict()`).

## Instalação e Execução

```powershell
# 1. Instalar dependência da GUI (isolada do Core)
py -3.11 -m pip install -r frontend/flet_app/requirements.txt

# 2. Abrir como aplicativo Desktop nativo (Flutter/Flet)
py -3.11 frontend/flet_app/run_gui.py

# Ou abrir no navegador local:
py -3.11 frontend/flet_app/run_gui.py --web --port 8550
```

## Telas Incluídas

1. **Auditoria (`scan_view.py`):** seleção de pastas via `FilePicker`, perfil de migração (`C++98 -> C++23`, `Ada 83 -> Ada 2022`, `Ada -> C++20`), seleção de linguagens/plugins/estratégia Qt (`remove_framework`/`upgrade`/`audit_only`), pré-visualização do TOML efetivo e execução em background com barra de progresso.
2. **Resultados (`results_view.py`):** KPIs, tabelas dinâmicas de todos os componentes detectados (C++, C, Ada, Qt 3 Tiers/Ondas, Boost, Build, x64), explorador interativo de findings com filtros + evidências linha a linha, leitor Markdown embutido e exportador PDF.
3. **Histórico (`history_view.py`):** listagem de execuções `audit_*` e comparação Baseline vs Atual (findings resolvidos vs novos).
4. **Ambiente (`settings_view.py`):** diagnóstico passivo (`doctor`) e catálogo de dimensões registradas no backend.
