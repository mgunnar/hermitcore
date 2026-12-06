# HermitCore Companion Sandbox Verifier (Onda 4 — Cenário B)

Ferramenta auxiliar **estritamente externa a `src/hermitcore/`** para testar na prática as recomendações e patches `.diff` sugeridos pelo HermitCore, sem violar nenhuma restrição do núcleo (D-01: zero `subprocess`, 100% offline e read-only em `src/hermitcore/`).

## Garantias de Segurança
1. **Nunca modifica `<ROOT>`:** cria uma cópia descartável em diretório externo validado por `validate_output_outside_roots()`.
2. **Prova criptográfica SHA-256:** calcula o hash de todos os arquivos de `<ROOT>` antes e depois da execução e confirma que 0 bytes foram alterados.
3. **Bloqueio de path traversal:** o aplicador de `.diff` puro em Python recusa qualquer alvo fora da cópia sandbox.
4. **Sem `shell=True` e com timeout estrito:** comandos de compilador/sanitizer/teste rodam isolados dentro da cópia sandbox.

## Exemplos de Uso

```powershell
# 1. Detectar compiladores disponíveis no PATH
$env:PYTHONPATH = "src;."
py -3.11 -m tools.verifier detect-compilers

# 2. Verificar patch sugerido pelo HermitCore com compilação C++20 e re-auditoria A/B
py -3.11 -m tools.verifier verify C:\caminho\meu_projeto `
  --patch C:\out\meu_projeto\analysis-...\patches\suggested_fixes.diff `
  -o C:\out\verifications `
  --mode syntax_only --std c++20

# 3. Compilar e instrumentar com ASan + UBSan e rodar comando de teste A/B
py -3.11 -m tools.verifier verify C:\caminho\meu_projeto `
  --patch C:\out\meu_projeto\analysis-...\patches\suggested_fixes.diff `
  -o C:\out\verifications `
  --mode sanitizers --std c++20 --test-cmd "ctest --output-on-failure"
```
