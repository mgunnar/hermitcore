# HermitCore — Pipeline de Regras e Guia de Autoria

## 1. Fluxo Completo de Aplicação de Regras (6 Estágios)

Todo achado (`Finding`) emitido pelo HermitCore atravessa seis estágios determinísticos e **100% somente leitura**:

```text
[1] Descoberta & Leitura      (src/hermitcore/discovery/)
        |  filtra excluded_dirs/globs e decodifica com read_text_safely()
        v
[2] Sanitização em 2 Camadas  (src/hermitcore/languages/common/lexer.py)
        |  preserva contagem exata de linhas e captura diretivas #ifdef
        +- sanitized_code_by_file   (sem comentários E sem strings -> regex_code)
        +- raw_no_comments_by_file  (sem comentários, COM strings  -> regex_raw)
        v
[3] Resolução do Catálogo     (src/hermitcore/rules/__init__.py)
        |  20 domínios JSON built-in + external_rule_files/dirs + rule_overrides
        v
[4] Avaliação em 3 Trilhas    (src/hermitcore/analyzers/orchestrator.py)
        +- Trilha Lexical       -> languages/common/rule_runner.py
        +- Trilha Unit Rules    -> analyzers/unit_rule_stage.py + analyzers/rules/
        +- Trilha Programática  -> analyzers/*.py e plugins/*
        v
[5] Consolidação & Overrides  (src/hermitcore/core/consolidator.py)
        |  deduplica, aplica disable/severidade, ordena e gera finding_id estável
        v
[6] Supressões & Baseline     (src/hermitcore/analyzers/suppressions.py)
           aplica hermitcore-ignore inline e filtro de baseline antes dos relatórios
```

### Diferença entre `regex_code` e `regex_raw`
- Use **`regex_code`** para quase todas as regras de código (APIs proibidas, palavras-chave legadas, casts inseguros): literais de string e comentários já foram removidos pelo lexer, evitando falsos positivos em logs e mensagens.
- Use **`regex_raw`** quando o padrão precisa inspecionar conteúdo dentro de aspas (ex.: `#include "foo\bar.h"` ou format strings). Comentários continuam removidos.

---

## 2. Como Adicionar uma Nova Regra

### Via A — Rule Pack JSON Externo (Recomendado — zero edição em Python)

1. Crie um arquivo `.json` (ou uma pasta com vários `.json`) usando o mesmo schema dos domínios built-in:

```json
{
  "schema_version": "2.0",
  "domain": "company_cpp_standards",
  "owner_component": "external_rule_pack",
  "description": "Regras internas de modernização C++",
  "rules": [
    {
      "rule_id": "CORP-BAN-GETS",
      "title": "Uso proibido de gets()",
      "description": "gets() não limita tamanho do buffer e foi removida em C11/C++14.",
      "category": "security",
      "default_severity": "Critical",
      "default_confidence": "High",
      "applicable_extensions": [".c", ".cpp", ".h", ".hpp"],
      "detection_method": "regex_code",
      "pattern": "\\bgets\\s*\\(",
      "message": "Chamada insegura à função gets().",
      "investigation_guidance": "Substituir por fgets() ou std::getline().",
      "false_positives": "Funções-membro homônimas com escopo próprio.",
      "validation_status": "validated",
      "tags": ["security", "buffer_overflow"]
    }
  ]
}
```

2. Aponte no seu arquivo de configuração (`hermitcore.toml` ou `.json`):

```toml
external_rule_files = ["C:/regras/company_cpp.json"]
external_rule_dirs  = ["C:/regras/packs"]
```

3. O `load_catalog()` valida o schema e o regex na carga (`RuleValidationError` em caso de erro), aplica `rule_overrides` normalmente e o `orchestrator.py` avalia as regras lexicais automaticamente.

---

### Via B — Regra Declarativa Built-in (no repositório)

1. Escolha o domínio apropriado em `src/hermitcore/rules/{core,languages,platform,plugins}/*.json`.
2. Adicione a entrada no array `"rules"` com um `rule_id` único.
3. Se criar um arquivo de domínio novo, registre o caminho relativo em `RULE_CATALOG_FILES` em `src/hermitcore/rules/__init__.py` (manifesto estático explícito para determinismo e compatibilidade com PyInstaller).

---

### Via C — Regra Programática em Python (AST / multi-linha / contexto estrutural)

1. Crie um módulo em `src/hermitcore/analyzers/rules/` implementando `UnitRuleEvaluatorPort`:

```python
from hermitcore.analyzers.rules import register_unit_rule
from hermitcore.core.pipeline_contracts import NormalizedSourceUnit, RuleEvaluationContext, RuleFindingDraft


@register_unit_rule
class MyStructuralRule:
    rule_id = "CUSTOM-STRUCT-01"
    supported_languages = frozenset({"cpp", "c"})

    def evaluate(
        self,
        unit: NormalizedSourceUnit,
        context: RuleEvaluationContext,
    ) -> tuple[RuleFindingDraft, ...]:
        ...
```

2. Importe o módulo em `src/hermitcore/analyzers/rules/__init__.py`.
3. `analyzers/unit_rule_stage.py` carrega automaticamente todas as regras via `get_registered_unit_rules()`.

---

## 3. Regras de Ouro de Qualidade
- **100% `stdlib` e somente leitura:** nenhuma regra pode importar libs externas ou gravar em disco (`test_architectural_boundaries.py` bloqueia violações).
- **Determinismo:** todo resultado deve ser independente de ordem do sistema de arquivos, rede ou fuso horário.
- **Testes obrigatórios:** adicione testes positivos (match esperado) e negativos (comentário/string não dispara, schema inválido falha rápido) em `tests/unit/`.
