# LOCAL_AI_TASK.md — Tarefa Atual

> Leia `AGENTS.md` e este arquivo. Siga `GIT_WORKFLOW.md` para Git. Investigue arquivos/dependências incrementalmente, implemente em etapas pequenas, valide com `py -3.11 -m pytest -q` e atualize `Progresso / Resultado`.

## Objetivo
Implementar **temas de cores alternativos** para o HermitCore, preservando o tema atual e respeitando a arquitetura existente.

## Diretrizes da Tarefa
- Preservar integralmente o tema atual (padrão e compatível com `preferences.json` existente).
- Investigar autonomamente como tema, paleta, estado, preferências (`hermitcore.service` / `preferences.json`) e views Flet funcionam hoje, definindo uma arquitetura limpa e extensível para os novos temas.
- Respeitar a fronteira `frontend/flet_app/` ↔ `hermitcore.service`, zero dependências novas no core e regras Flet 1.1.4.
- Manter foco estrito na funcionalidade de temas (sem alterar pipeline de auditoria ou código não relacionado).

## Critérios de Aceite
- [ ] Tema atual preservado como padrão e retrocompatível com `preferences.json` já salvo.
- [ ] Temas de cores alternativos (ex.: 2–3 paletas distintas e legíveis) selecionáveis na interface e aplicados dinamicamente sem reiniciar.
- [ ] Preferência persistida via `hermitcore.service` + fallback seguro para valor inválido/ausente.
- [ ] Testes automatizados (com `HERMITCORE_HOME` isolado) e `py -3.11 -m pytest -q` + `-W error::RuntimeWarning` 100% verdes.

## Modo Git
Padrão (`GIT_WORKFLOW.md`): branch `feat/<tema>` a partir de `develop`, push e `merge --no-ff` em `develop` após testes 100% verdes. Nunca tocar em `main`.

## Progresso / Resultado
- **Status:** `PENDENTE`
- **Branch:** *(a criar)*
- **Etapas:** *(atualizar durante a execução)*
- **Arquivos alterados:** *(nenhum)*
- **Testes:** *(pendente)*
- **Decisões / Limitações:** *(nenhuma)*

<!--
PRÓXIMAS TAREFAS: substitua apenas Objetivo, Diretrizes (opcional), Critérios de Aceite (opcional) e zere Progresso / Resultado.
-->
