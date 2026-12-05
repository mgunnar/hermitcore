# Premissas, Decisões de Especificação e Limitações (`ASSUMPTIONS_AND_LIMITATIONS.md`)

Este documento registra todas as premissas adotadas, resoluções de pequenas divergências textuais entre documentos da especificação e limitações técnicas conhecidas do `hermitcore`.

## 1. Resoluções Explícitas de Ambiguidades da Especificação

1. **Nomenclatura dos CSVs de inventário (`03` §12 vs `07` §1):**
   - O documento `03_DISCOVERY_AND_DEPENDENCY_GRAPH.md` §12 cita nomes planos (`inventory_solutions.csv`, `inventory_projects.csv`, etc.), enquanto `07_REPORTS_RISK_AND_MIGRATION_ROADMAP.md` §1 organiza os arquivos em subpasta dedicada `inventory/solutions.csv`, `inventory/projects.csv`, `inventory/files.csv`, `inventory/dependencies.csv` e `inventory/unresolved_references.csv`.
   - **Decisão adotada:** Seguimos integralmente a hierarquia estruturada de `07` (`inventory/*.csv`, `findings/*.csv`, `graph/*`, `metadata/*`, `instructions/*`), validada pelo comando `hermitcore validate <AUDIT_DIR>`.
2. **Localização do repositório entregue:**
   - Para não sobrescrever o `README.md` original do pacote de especificação em `C:\dev\legacy_cpp_migration_audit_spec\README.md`, a ferramenta foi construída no subdiretório `C:\dev\legacy_cpp_migration_audit_spec\hermitcore\`, exatamente como sugerido em `02_ARCHITECTURE_AND_CLI.md` §2, mantendo todos os 11 arquivos originais da especificação intactos.
3. **Variáveis de ambiente em propriedades de projeto (`03` §9):**
   - Macros `$(VAR)` ou `%VAR%` são resolvidas primeiro contra variáveis determinísticas do Visual Studio/projeto e `.vsprops`. Caso não pertençam a esse conjunto, variáveis de ambiente locais são consultadas em modo somente leitura **exceto** variáveis cujo nome contenha termos sensíveis (`KEY`, `TOKEN`, `SECRET`, `PASS`, `PWD`, `CREDENTIAL`, `AUTH`, `COOKIE`, `PRIVATE`, `API`), evitando vazamento acidental de segredos nos relatórios. Quando resolvidas via ambiente, o `ResolvedValue` marca `env_dependent = True`.
4. **Bibliotecas padrão do Windows SDK no linker (`03` §8):**
   - Bibliotecas canônicas do Windows SDK (`kernel32.lib`, `user32.lib`, `gdi32.lib`, `advapi32.lib`, etc.) são catalogadas no resumo de subsistemas Windows (`WinSDK_Link_Libs`), sem poluir `unresolved_references.csv` como se fossem bibliotecas próprias ausentes.
5. **Agrupamento de ocorrências por regra e projeto (`04` §10 e `07` §3):**
   - Ocorrências lexicais da mesma regra dentro do mesmo projeto são consolidadas em um `Finding` por `(rule_id, projeto)` contendo todas as localizações `caminho:linha` e trechos mínimos em `evidence[]` (até 100 evidências por finding), evitando explosão de milhares de entradas repetidas em bases com ~40 soluções e permitindo estimativa de esforço mais realista por módulo.

## 2. Premissas Operacionais

- **Boost 1.42.0 e Codejock 11.1.3:** Quando `boost/version.hpp` ou `XTPVersion.h` estão acessíveis nas raízes autorizadas, a versão real é extraída e confirmada (`verified_locally`). Caso os headers de terceiros estejam fora das raízes passadas à ferramenta, a versão permanece registrada como `informed_unverified` (ou `inferred_from_lib_names` quando codificada no nome do `.lib`, como `1_42` ou `1113`), sem presumir confirmação nem incompatibilidade automática.
- **Biblioteca 32-bit sem código-fonte:** Se `[legacy_32bit_library]` não for preenchido pelo usuário no arquivo de configuração, a ferramenta sinaliza conservadoramente todos os binários `x86` externos (sem projeto-fonte correspondente na árvore e sem equivalente `x64`) como candidatos (`is_candidate_legacy_x86 = true`), sem adivinhar qual deles é a biblioteca específica.

## 3. Limitações Técnicas Conhecidas

1. **Sem pré-processador C++ completo nem AST semântica:**
   - Diretivas `#include MACRO_COMPUTADA`, instanciações complexas de templates, `typedef`s aninhados que ocultam ponteiros (ex.: `LPVOID` customizado sem prefixo usual) e sobrecargas de tipos não são avaliados como um compilador real faria.
2. **Condições MSBuild complexas em `.vcxproj`/`.props`:**
   - O parser `.vcxproj` avalia condições padrão `'$(Configuration)|$(Platform)'=='Cfg|Plat'` e propriedades incondicionais, mas não executa o motor MSBuild nem avalia funções de propriedade MSBuild arbitrárias.
3. **Inspeção binária estática:**
   - Binários ofuscados/empacotados, bibliotecas OMF antigas (não-COFF) ou `.dll`s carregadas com nomes construídos dinamicamente em tempo de execução (`LoadLibrary(strPath)`) terão alvo ou arquitetura registrados como `unknown`/`<dynamic_expr:...>`.
4. **C++23 no Visual Studio 2022:**
   - Como a auditoria é offline e não executa `cl.exe`, o suporte exato a funcionalidades de biblioteca/linguagem C++23 deve ser verificado na documentação/headers locais da subversão específica do MSVC `v143` instalada na Fase 2/4.
