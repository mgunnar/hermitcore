# Catálogo de Regras de Análise Estática (`RULE_CATALOG.md`)

Versão do catálogo embarcado (`ruleset.json`): **`1.0.0`** | Base de conhecimento (`knowledge_base.json`): **`1.0.0`**.

Todas as regras declarativas podem ser habilitadas, desabilitadas ou ter severidade ajustada via arquivo de configuração TOML/JSON (`[rules."<RULE_ID>"]`) sem modificar o código Python.

## 1. Regras Declarativas (`ruleset.json`)

| `rule_id` | Categoria | Severidade Padrão | Confiança Padrão | Método | Resumo |
|---|---|---|---|---|---|
| `PROJ-DUP-GUID` | `inventory_identity` | High | High | `structural` | Projetos em caminhos canônicos distintos compartilham o mesmo `ProjectGUID`. |
| `PROJ-DUP-NAME` | `inventory_identity` | Low | High | `structural` | Projetos distintos compartilham o mesmo nome lógico (mantidos separados por caminho canônico). |
| `BUILD-WIN32-ONLY` | `build_configuration` | Medium | High | `structural` | Projeto declara apenas `Win32` sem configuração `x64`. |
| `BUILD-LEGACY-TOOLSET` | `build_configuration` | Medium | High | `structural` | Formato legado `.vcproj` (VS2005 `vc80`) ou toolset anterior ao `v143`. |
| `BUILD-RUNTIME-MISMATCH` | `build_configuration` | High | High | `structural` | Divergência de CRT (`/MT` vs `/MD` ou Debug vs Release) entre configurações ou projetos ligados. |
| `BUILD-CHARSET-INCONSISTENCY` | `build_configuration` | Medium | High | `structural` | Uso de `MBCS` ou mistura `Unicode`/`MBCS` entre configurações. |
| `BUILD-MFC-MODE` | `build_configuration` | Informational | High | `structural` | Inventário de dependência MFC (`StaticMFC` / `SharedMFCDLL`). |
| `BUILD-ABSOLUTE-PATH` | `build_configuration` | Medium | High | `structural` | Diretório de include ou biblioteca com caminho absoluto de máquina/drive/UNC. |
| `BUILD-UNRESOLVED-PATH` | `build_configuration` | Medium | Medium | `structural` | Caminho de include/lib ausente em disco, externo não autorizado ou com macro não resolvida. |
| `BUILD-SHARED-INTDIR` | `build_configuration` | Medium | Medium | `structural` | `IntermediateDirectory` compartilhado entre múltiplas configurações/projetos. |
| `BUILD-SHARED-PROJECT-CONFLICT` | `build_configuration` | High | High | `structural` | Projeto compartilhado mapeado de modo divergente entre múltiplas soluções `.sln`. |
| `BUILD-DEPRECATED-SWITCH` | `build_configuration` | Low | High | `structural` | Opções legadas depreciadas como `Detect64BitPortabilityProblems` (`/Wp64`) ou `/Gm`. |
| `CPP-AUTO-PTR` | `cpp_compatibility` | High | High | `regex_code` | Uso de `std::auto_ptr` (removido no C++17/C++23). |
| `CPP-FUNC-ADAPTERS` | `cpp_compatibility` | High | High | `regex_code` | Uso de `bind1st`, `bind2nd`, `ptr_fun`, `mem_fun`, `unary_function`, `binary_function` (removidos no C++17). |
| `CPP-RANDOM-SHUFFLE` | `cpp_compatibility` | High | High | `regex_code` | Uso de `std::random_shuffle` (removido no C++17). |
| `CPP-TR1` | `cpp_compatibility` | High | High | `regex_code` | Uso do namespace `std::tr1` depreciado/removido no MSVC moderno. |
| `CPP-STRSTREAM` | `cpp_compatibility` | Medium | High | `regex_code` | Uso de `<strstream>` / `istrstream` / `ostrstream` depreciados. |
| `CPP-HASH-MAP` | `cpp_compatibility` | High | High | `regex_code` | Extensão não-padrão `stdext::hash_map` / `hash_set`. |
| `CPP-REGISTER-KEYWORD` | `cpp_compatibility` | Medium | Medium | `regex_code` | Especificador `register` em C++ (removido no C++17). |
| `CPP-DYNAMIC-EXCEPT-SPEC` | `cpp_compatibility` | High | Medium | `regex_code` | Especificação dinâmica de exceção `throw(...)` / `throw()` (removida no C++17/C++20). |
| `CPP-REMOVED-C-GETS` | `cpp_compatibility` | High | High | `regex_code` | Função C `gets()` removida no C11/C++14. |
| `CPP-INLINE-ASM` | `x64_portability` | Critical | High | `regex_code` | Assembly inline `__asm` (não suportado pelo compilador MSVC x64). |
| `CPP-MSVC-VERSION-LOCK` | `cpp_compatibility` | Medium | Medium | `regex_raw` | Comparação hardcoded de `_MSC_VER` com versões antigas (`1200`–`1899`). |
| `CPP-MSVC-EXTENSIONS` | `cpp_compatibility` | Medium | High | `regex_code` | Extensões MSVC (`__if_exists`, `__super`) sensíveis a `/permissive-`. |
| `CPP-POSIX-COMPAT` | `cpp_compatibility` | Low | Medium | `regex_code` | Nomes POSIX sem sublinhado depreciados no MSVC (`stricmp`, `strdup`, `itoa`, etc.). |
| `X64-PTR-TO-32BIT-CAST` | `x64_portability` | High | Medium/High | `regex_code` + contextual | Cast ou macro (`PtrToLong`, `HandleToLong`) truncando ponteiro/handle 64-bit para inteiro de 32 bits (`DWORD`, `long`, `int`). |
| `X64-INT-TO-PTR-CAST` | `x64_portability` | High | Medium | `regex_code` | Conversão suspeita de inteiro de 32 bits para ponteiro/`HANDLE`. |
| `X64-WINDOW-LONG` | `x64_portability` | High | High | `regex_code` | Uso de `GetWindowLong`/`SetWindowLong`/`ClassLong` ou índices `GWL_USERDATA`/`GWL_WNDPROC`/`DWL_*` em vez de `*LongPtr`. |
| `X64-PRINTF-SIZE-FORMAT` | `x64_portability` | Medium | Medium | `regex_raw` | Formatação `%d`/`%u`/`%lu`/`%x` combinada com `sizeof()` ou `.size()`. |
| `X64-PRAGMA-PACK` | `x64_portability` | Medium | Medium | `regex_raw` | Estruturas compactadas `#pragma pack(1/2/4)` sensíveis a mudança de largura de ponteiro/`time_t`. |
| `X64-TIME-T-32BIT` | `x64_portability` | High | High | `regex_raw` + build | Uso de `_USE_32BIT_TIME_T` (incompatível com CRT x64 no Windows). |
| `X64-ARCH-MACRO-X86` | `x64_portability` | Medium/High | Medium/High | `regex_raw` + build | Condicionais `_M_IX86` ou caminhos/opções `x86` dentro de configuração `x64`. |
| `CPP-MODERNIZATION-NULL` | `modernization_candidate` | Informational | Medium | `regex_code` | Candidatos informativos à modernização gradual RAII pós-estabilização (não tratados como erro C++23). |

## 2. Regras Especializadas de Binários e Terceiros (Fase E)

| `rule_id` | Categoria | Severidade | Confiança | Resumo |
|---|---|---|---|---|
| `BIN-X86-IN-X64` | `binary_x64` | Critical | High | Configuração `x64` vincula ou carrega via `LoadLibrary` um binário PE/COFF comprovadamente `x86`. |
| `BIN-CANDIDATE-X86-ONLY` | `binary_x64` | High | High | Projeto depende de biblioteca binária externa `x86` sem projeto-fonte correspondente na árvore nem equivalente `x64`. |
| `DEP-BOOST-SIGNALS` / `FILESYSTEM` / `ASIO` / `SERIALIZATION` | `third_party_boost` | High / Medium | High | Uso de componentes Boost 1.42 com quebras conhecidas de API/remoção (ex.: Signals v1 removido no 1.69, Filesystem v2 removido no 1.50). |
| `DEP-BOOST-TOOLSET-LIB` | `third_party_boost` | High | High | Referência explícita a `.lib` Boost acoplada a tag de compilador legado (`vc80`). |
| `DEP-BOOST-MULTI-VERSION` | `third_party_boost` | High | High | Coexistência de múltiplas versões distintas de `boost/version.hpp` nas raízes analisadas. |
| `DEP-CODEJOCK-TOOLKITPRO` | `third_party_codejock` | High | High | Uso detectado de Codejock Xtreme ToolkitPro (`CXTP*`, headers, libs `vc80`, `.rc`), marcando compatibilidade VS2022 como `unverified` para verificação controlada de pacote/licença. |

## 3. Regras do Módulo C (`languages/c/`) e Plataforma Windows (`platform/windows/`)

| `rule_id` | Origem | Severidade Padrão | Confiança | Resumo |
|---|---|---|---|---|
| `C-REMOVED-GETS` | `language.c` | High | High | Função padrão C `gets()` removida no ISO C11 (avaliada apenas em código C / headers compartilhados). |
| `C-UNBOUNDED-STRING-IO` | `language.c` | Low | Medium | Funções C de string/formatação sem limite de buffer (`strcpy`, `strcat`, `sprintf`, `vsprintf`). |
| `C-NONSTANDARD-POSIX` | `language.c` | Low | Medium | Aliases POSIX sem sublinhado depreciados em CRT moderno (`stricmp`, `strdup`, `itoa`, etc.) em código C. |
| `C-MSVC-VERSION-LOCK` | `language.c` | Medium | Medium | Diretivas `#if _MSC_VER` comparando faixas antigas em código C. |
| `X64-CONFIG-X86-MISMATCH` | `platform.windows` | High | High | Configuração `x64` apontando para `/MACHINE:X86` ou diretórios de bibliotecas marcados como `Win32`/`x86`. |
| `BIN-LEGACY-32BIT-HEADER` | `platform.windows` | High | High | Inclusão direta de header configurado em `[legacy_32bit_library].headers`. |

## 4. Regras do Plugin Qt (`plugins/qt/` — Agnóstico a Qt 4 / 5 / 6)

O plugin `qt` suporta direção configurável via `[plugins.qt]` (`strategy = "remove_framework"` [padrão], `"upgrade"` ou `"audit_only"`).

| `rule_id` | Origem | Severidade Padrão | Confiança | Resumo |
|---|---|---|---|---|
| `QT-STD-REPLACEABLE` | `plugin.qt` | Medium (Info em `audit_only`) | High | Uso de APIs Qt Core/Containers/IO/Concorrência substituíveis diretamente pela C++ Standard Library (`std::string`, `std::vector`, `std::filesystem`, `std::thread`, etc.). |
| `QT-HEADER-LEAKAGE` | `plugin.qt` | High | High | Headers (`.h`/`.hpp`) incluem ou expõem tipos Qt, propagando acoplamento de build e ABI para projetos consumidores. |
| `QT-MOC-COUPLING` | `plugin.qt` | High | High | Acoplamento ao Meta-Object Compiler (`Q_OBJECT`, `Q_GADGET`, `Q_PROPERTY`, `signals:`/`slots:`), exigindo refatoração para callbacks/interfaces antes de remover o Qt. |
| `QT-UI-NO-STD-EQUIVALENT` | `plugin.qt` | High | High | Dependência de subsistemas Qt sem equivalente na biblioteca padrão C++ (`QtWidgets`, `QtGui`, `QtQuick`/QML, `.ui`, `.qrc`, `QtNetwork`, `QtSql`, `QtXml`, `QtWebEngine`/`WebKit`). |
| `QT-LEGACY-STRING-CONNECT` | `plugin.qt` | Medium | High | Conexões antigas baseadas em strings `SIGNAL(...)`/`SLOT(...)` verificadas apenas em runtime. |
| `QT-UPGRADE-BREAKING-API` | `plugin.qt` | High | High | APIs ou módulos removidos/depreciados entre versões maiores do Qt (ex.: `QRegExp`, `QTextCodec`, `QDesktopWidget`, `QLinkedList`, `QtWebKit`, `QtScript`). |
| `DEP-QT-MULTI-VERSION` | `plugin.qt` | High | High | Coexistência de múltiplas versões maiores distintas do Qt (ex.: Qt 4, Qt 5, Qt 6) no mesmo workspace. |
| `QT-DEBUG-RELEASE-LIB-MISMATCH` | `plugin.qt` | High | High | Configuração de build vincula biblioteca Qt Debug (`*d.lib`) em Release ou Release em Debug. |

## 5. Regras de Evolução Multi-Padrão C++ (`languages/cpp/` — `C++17 / C++20 / C++23`)

Avaliadas dinamicamente conforme `[migration].source_standard` e `[migration].target_standard` (ex.: se o alvo for `c++17`, regras exclusivas de `c++20`/`c++23` são omitidas automaticamente).

| `rule_id` | Quebra em | Severidade Padrão | Confiança | Resumo |
|---|---|---|---|---|
| `CPP17-TRIGRAPHS` | `c++17` | Medium | Medium | Sequências trigraph (`??=`, `??/`, `??!`, etc.) removidas no C++17. |
| `CPP17-UNCAUGHT-EXCEPTION` | `c++20` | High | High | `std::uncaught_exception()` depreciada no C++17 e removida no C++20 (`std::uncaught_exceptions()`). |
| `CPP20-RESULT-OF` | `c++20` | High | High | `std::result_of` / `result_of_t` removidos no C++20 (`std::invoke_result` / `invoke_result_t`). |
| `CPP20-REMOVED-MEMORY-TRAITS` | `c++20` | High | High | `raw_storage_iterator`, `get_temporary_buffer`, `return_temporary_buffer`, `is_literal_type` removidos no C++20. |
| `CPP20-U8-STRING-LITERAL` | `c++20` | High | High | Literais `u8"..."` mudam de `const char[]` para `const char8_t[]` no C++20. |
| `CPP20-IMPLICIT-THIS-CAPTURE` | `c++20` | Medium | Medium | Captura implícita de `this` via `[=]` em lambdas depreciada no C++20 (`[=, this]`). |
| `CPP20-NEW-KEYWORDS` | `c++20` | High | Medium | Identificadores colidindo com palavras reservadas do C++20 (`concept`, `requires`, `co_await`, `char8_t`, `consteval`, `constinit`; omitida quando origem >= `c++20`). |
| `CPP23-CODECVT-WSTRING-CONVERT` | `c++23` | Medium | High | `<codecvt>`, `std::codecvt_utf8/16`, `std::wstring_convert` e `std::wbuffer_convert`. |
| `CPP23-ALIGNED-STORAGE` | `c++23` | Medium | High | `std::aligned_storage` / `std::aligned_union` depreciados no C++23 (`alignas(T) std::byte[...]`). |
| `CPP23-GARBAGE-COLLECTION-ABI` | `c++23` | High | High | ABI de Garbage Collection C++11 (`declare_reachable`, `get_pointer_safety`, etc.) removida no C++23. |

## 6. Regras do Módulo Ada (`languages/ada/` — `Ada -> Ada` e `Ada -> C++`)

| `rule_id` | Modo | Severidade Padrão | Confiança | Resumo |
|---|---|---|---|---|
| `ADA-RESERVED-WORD-COLLISION` | `upgrade` | High | Medium | Identificadores colidindo com palavras reservadas introduzidas entre `source_standard` e `target_standard` (Ada 95/2005/2012). |
| `ADA-OBSOLESCENT-FEATURES` | `upgrade` / `cross_language` | Medium | High | Recursos obsolescentes do Anexo J (`pragma Interface`, pacote `Ascii.`). |
| `ADA-UNCHECKED-LOWLEVEL` | `upgrade` / `cross_language` | High | High | `Unchecked_Conversion`, `Unchecked_Deallocation`, `'Unchecked_Access`, `Address_To_Access_Conversions`. |
| `ADA-LEGACY-PRAGMA-ASPECT` | `upgrade` | Low | High | Pragmas legados (`Priority`, `Volatile`, `Atomic`, `Pack`, `Inline`) candidatos à sintaxe de aspectos Ada 2012/2022. |
| `ADA-CPP-TASKING-RENDEZVOUS` | `cross_language` (`-> cpp`) | High | High | Concorrência nativa Ada (`task`, `accept`, `entry`, `select`, `protected`, `requeue`) sem equivalente 1:1 na STL C++ (Tier 3). |
| `ADA-CPP-REPRESENTATION-CLAUSE` | `cross_language` (`-> cpp`) | High | High | Cláusulas de layout de bits/endereço (`for ... use record`, `'Address`) com risco de endianness/UB em C++ (Tier 3). |
| `ADA-CPP-CONSTRAINED-FIXED-TYPES` | `cross_language` (`-> cpp`) | Medium | High | Tipos com faixa (`range`), modulares (`mod`) e ponto fixo (`delta`) cuja validação em runtime não existe implicitamente em C++ (Tier 2). |
| `ADA-CPP-VARIANT-RECORD` | `cross_language` (`-> cpp`) | Medium | Medium | Records discriminados (`case ... is when ...`) candidatos a `std::variant` + `std::visit` (Tier 2). |
| `ADA-CPP-GENERICS-SEPARATE` | `cross_language` (`-> cpp`) | Low | High | Unidades `generic` e subunidades `separate` para mapeamento em templates/concepts C++20 (Tier 1/2). |

## 7. Regras do Plugin de Conformidade MISRA C/C++ & ISO CERT (`plugins/misra_iso/`)

Plugin modular e opcional (desativável via `--disable-plugin misra_iso` ou configurável via `[plugins.misra_iso] profile = "all" | "misra_c_2012" | "misra_cpp_2023" | "iso_cert"`).

| `rule_id` | Referência Oficial | Severidade Padrão | Resumo |
|---|---|---|---|
| `MISRA-C-21.3-DYNAMIC-MEMORY` | MISRA C:2012 Rule 21.3 / C++:2023 21.6.1 | Medium | Alocação dinâmica C (`malloc`/`calloc`/`realloc`/`free`). |
| `MISRA-C-15.1-GOTO` | MISRA C:2012 Rule 15.1 / C++:2008 6-6-1 | Low | Fluxo não-estruturado via `goto`. |
| `MISRA-C-21.4-SETJMP` | MISRA C:2012 Rule 21.4 / CERT ERR52-CPP | High | Saltos não-locais `setjmp`/`longjmp` (UB com destrutores C++). |
| `MISRA-C-21.5-SIGNAL` | MISRA C:2012 Rule 21.5 / CERT SIG30-C | Medium | Manipulação de sinais via `<signal.h>` (`signal`/`raise`). |
| `MISRA-C-21.8-SYSTEM-ABORT-EXIT` | MISRA C:2012 Rule 21.8 / 21.21 / CERT ENV33-C | High | Chamadas `system()`, `abort()`, `exit()`, `_Exit()`, `getenv()`. |
| `MISRA-C-17.1-STDARG-VARARGS` | MISRA C:2012 Rule 17.1 | Medium | Argumentos variádicos não verificados (`va_list`/`va_start`/`va_arg`). |
| `MISRA-CPP-8.2-REINTERPRET-CONST-CAST` | MISRA C++:2023 Rule 8.2.3 / 8.2.5 | Medium | Uso de `reinterpret_cast` ou `const_cast`. |
| `MISRA-CPP-12.3-UNION-USAGE` | MISRA C:2012 Rule 19.2 / C++:2023 12.3.1 | Low | Declaração de `union` não etiquetada (candidata a `std::variant`). |
| `ISO-CERT-NON-REENTRANT-C` | ISO/IEC TS 17961 CERT CON33-C / MSC30-C | Medium | Funções C não-reentrantes (`strtok`, `localtime`, `gmtime`, `asctime`, `ctime`, `rand`). |
| `ISO-CERT-UNCHECKED-CONVERSION` | CERT ERR34-C / MISRA C:2012 Rule 21.7 | Medium | Conversões sem detecção de erro (`atoi`, `atol`, `atoll`, `atof`). |

Além disso, os módulos `language.c` e `language.cpp` foram enriquecidos com regras ISO adicionais (`C-SCANF-UNBOUNDED`, `C-UNSAFE-TEMP-FILE`, `C-ALLOCA-STACK-OVERFLOW`, `C23-NEW-KEYWORDS`, `CPP-USING-NAMESPACE-HEADER`, `CPP-THROW-IN-DESTRUCTOR`).

Todas as regras de todas as dimensões (Core, Módulos C/C++/Ada, Plugins Boost/Codejock/Qt/MISRA-ISO, Build e Plataforma) respeitam `[rules."<RULE_ID>"]` (`enabled` e `severity_override`) via `AuditConsolidator`.
