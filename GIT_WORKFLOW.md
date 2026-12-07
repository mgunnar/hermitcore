# GIT_WORKFLOW.md — Fluxo Git Real do HermitCore

> Leia este arquivo apenas na etapa de Git. Comandos para **PowerShell 5.1** (use `;` e `$LASTEXITCODE`, nunca `&&`/`||`).

## 1. Branches e Regras Reais
- **`main`:** produção/releases (`v0.1.0`..`v0.11.0`). **PROIBIDO** commitar, mesclar ou dar `push` direto em `main` (releases e tags `vX.Y.Z` exigem confirmação do usuário).
- **`develop`:** integração contínua (`origin/develop`). Toda tarefa nasce de `develop`.
- **Branches de tarefa (kebab-case a partir de `develop`):** `feat/<tema>`, `fix/<tema>`, `refactor/<tema>`, `docs/<tema>`.
- **Remote:** `origin` (`https://github.com/mgunnar/hermitcore.git`).
- **Proibido:** `git push --force`, `git reset --hard` sobre trabalho alheio, commits em `main`.

## 2. Estado Inicial (Antes de Editar)
```powershell
git status -sb; git branch --show-current; git fetch origin
```
- `LOCAL_AI_TASK.md` modificado/não rastreado é **esperado** e não bloqueia a tarefa (`docs/antigravity/` é ignorado pelo `.gitignore`).
- Se houver alterações pendentes em **outros** arquivos de código/config: **PARE** e avise o usuário (não descarte).

## 3. Criar Branch a partir de `develop`
```powershell
git checkout develop
if ($LASTEXITCODE -eq 0) { git pull --ff-only origin develop }
if ($LASTEXITCODE -eq 0) { git checkout -b feat/<tema> }
```
Confirme com `git branch --show-current` que não está em `main` nem em `develop`.

## 4. Verificação Pré-Commit
```powershell
git status -sb; git diff --stat
py -3.11 -W error::RuntimeWarning -m pytest tests/unit/test_service_backend_and_gui_boundary.py tests/integration/test_custom_rule_lifecycle.py -q
py -3.11 -m pytest -q
```
Só commite com **100% dos testes verdes** e sem arquivos fora do escopo.

## 5. Commit e Push da Branch
Use **stage seletivo** (liste apenas arquivos da tarefa; **não** use `git add -A` e **não** inclua `LOCAL_AI_TASK.md` no commit de código, salvo pedido explícito). Padrão real de commit: `tipo(escopo): resumo objetivo` (ex.: `feat(ui): add alternative color themes`).
```powershell
git add <arq1> <arq2> <teste>
if ($LASTEXITCODE -eq 0) { git commit -m "feat(<escopo>): <resumo objetivo>" }
if ($LASTEXITCODE -eq 0) { git push -u origin <branch> }
```

## 6. Integração em `develop` (Padrão Real do Repo)
Salvo se `LOCAL_AI_TASK.md` pedir *"apenas branch, sem merge"*, integre com `--no-ff` em `develop`:
```powershell
git checkout develop
if ($LASTEXITCODE -eq 0) { git pull --ff-only origin develop }
if ($LASTEXITCODE -eq 0) { git merge --no-ff <branch> -m "Merge branch '<branch>' into develop" }
if ($LASTEXITCODE -eq 0) { git push origin develop }
```

## 7. Verificação Final
```powershell
git status -sb; git log --oneline -n 4
```
Confirme: código limpo no `status` (apenas `LOCAL_AI_TASK.md` pode estar modificado), histórico atualizado em `origin/develop` e `main` intocada.

## 8. Falhas, Conflitos e Imprevistos
- **`git status` sujo em código antes de iniciar:** parar e avisar o usuário.
- **`git pull --ff-only` falha:** parar e reportar `git log --oneline -n 5 --decorate`.
- **Conflito no `merge` em `develop`:** rodar `git merge --abort`, voltar à sua branch (`git checkout <branch>`, já publicada no `origin`) e reportar os arquivos conflitantes.
- **`git push` falha:** manter commit local, **nunca** usar `--force`, reportar erro exato.
- **Alteração acidental fora do escopo:** reverter só aquele arquivo (`git checkout -- <arquivo>`) antes do `git add`.
