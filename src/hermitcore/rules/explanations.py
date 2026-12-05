"""Rich, offline technical explanations ('Por que isso é um problema?') with ISO/MISRA/CERT refs and Before/After examples."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RuleExplanation:
    """Detailed didactic rationale shown when the user clicks '+' inside a code highlight."""

    rule_id: str
    why_problem: str
    standard_ref: str = ""
    before_example: str = ""
    after_example: str = ""


_EXPLANATIONS: dict[str, RuleExplanation] = {
    # ------------------------------------------------------------------
    # C++ Standard Evolution (C++98 -> C++11 / 14 / 17 / 20 / 23)
    # ------------------------------------------------------------------
    "CPP-AUTO-PTR": RuleExplanation(
        rule_id="CPP-AUTO-PTR",
        why_problem=(
            "O `std::auto_ptr` tinha semântica de transferência silenciosa de posse durante cópias (`a = b` deixava `b` nulo), "
            "causando bugs graves em containers da STL (como `std::vector` e `std::sort`). Por isso foi depreciado no C++11 e "
            "completamente REMOVIDO no C++17: o código deixa de compilar em modos `/std:c++17`, `/std:c++20` e `/std:c++23`."
        ),
        standard_ref="ISO/IEC 14882:2017 (C++17 — removido de <memory>)",
        before_example="std::auto_ptr<Widget> p(new Widget());\nstd::auto_ptr<Widget> q = p; // zera p silenciosamente",
        after_example="auto p = std::make_unique<Widget>();\nauto q = std::move(p); // transferência explícita",
    ),
    "CPP-FUNC-ADAPTERS": RuleExplanation(
        rule_id="CPP-FUNC-ADAPTERS",
        why_problem=(
            "Os adaptadores funcionais do C++98 (`bind1st`, `bind2nd`, `ptr_fun`, `mem_fun`, `unary_function`, `binary_function`) "
            "dependiam de typedefs rígidos e não suportavam referências/move semantics. Foram removidos no C++17, causando erro de compilação."
        ),
        standard_ref="ISO/IEC 14882:2017 (C++17 — removidos de <functional>)",
        before_example="std::find_if(v.begin(), v.end(), std::bind2nd(std::greater<int>(), 10));",
        after_example="std::find_if(v.begin(), v.end(), [](int x) { return x > 10; });",
    ),
    "CPP-RANDOM-SHUFFLE": RuleExplanation(
        rule_id="CPP-RANDOM-SHUFFLE",
        why_problem=(
            "`std::random_shuffle` usava internamente `std::rand()` (gerador global de baixa qualidade e não thread-safe). "
            "Foi removido no C++17; compiladores em modo C++17/20/23 rejeitam a chamada."
        ),
        standard_ref="ISO/IEC 14882:2017 (C++17 — removido de <algorithm>)",
        before_example="std::random_shuffle(v.begin(), v.end());",
        after_example="std::mt19937 rng{std::random_device{}()};\nstd::shuffle(v.begin(), v.end(), rng);",
    ),
    "CPP-TR1": RuleExplanation(
        rule_id="CPP-TR1",
        why_problem=(
            "O namespace `std::tr1` foi um rascunho pré-C++11. Seus componentes foram padronizados diretamente em `std::` "
            "no C++11 e os headers `<tr1/...>` foram descontinuados/removidos das bibliotecas padrão modernas."
        ),
        standard_ref="ISO/IEC TR 19768 -> ISO/IEC 14882:2011 (C++11)",
        before_example="#include <tr1/memory>\nstd::tr1::shared_ptr<Foo> ptr;",
        after_example="#include <memory>\nstd::shared_ptr<Foo> ptr;",
    ),
    "CPP-STRSTREAM": RuleExplanation(
        rule_id="CPP-STRSTREAM",
        why_problem=(
            "`<strstream>` exige controle manual de `freeze()`/`unfreeze()` e vazava memória facilmente se o chamador esquecesse "
            "de liberar o buffer interno. Foi depreciado desde o C++98 e removido no C++26."
        ),
        standard_ref="ISO/IEC 14882:1998 §D.7 (depreciado) / C++26 (removido)",
        before_example="std::ostrstream oss;\noss << value << std::ends;\n// risco de vazamento sem freeze(false)",
        after_example="std::ostringstream oss;\noss << value;\nstd::string text = oss.str();",
    ),
    "CPP-HASH-MAP": RuleExplanation(
        rule_id="CPP-HASH-MAP",
        why_problem=(
            "`stdext::hash_map`/`hash_set` são extensões proprietárias do MSVC pré-C++11, incompatíveis com GCC/Clang e "
            "bloqueadas por erro de depreciação no MSVC moderno sem macros de supressão."
        ),
        standard_ref="ISO/IEC 14882:2011 (C++11 <unordered_map>)",
        before_example="#include <hash_map>\nstdext::hash_map<int, std::string> cache;",
        after_example="#include <unordered_map>\nstd::unordered_map<int, std::string> cache;",
    ),
    "CPP-REGISTER-KEYWORD": RuleExplanation(
        rule_id="CPP-REGISTER-KEYWORD",
        why_problem=(
            "A palavra-chave `register` já era ignorada pelos otimizadores modernos e foi oficialmente REMOVIDA no C++17 "
            "(permanecendo reservada). Em modo C++17/20/23, seu uso gera erro de compilação."
        ),
        standard_ref="ISO/IEC 14882:2017 (C++17 — P0001R1)",
        before_example="for (register int i = 0; i < n; ++i) { ... }",
        after_example="for (int i = 0; i < n; ++i) { ... }",
    ),
    "CPP-DYNAMIC-EXCEPT-SPEC": RuleExplanation(
        rule_id="CPP-DYNAMIC-EXCEPT-SPEC",
        why_problem=(
            "Especificações dinâmicas `throw(Tipo)` foram removidas no C++17 e `throw()` vazio foi removido no C++20. "
            "Elas exigiam verificação em tempo de execução e chamavam `std::unexpected()` em vez de permitir otimização estática."
        ),
        standard_ref="ISO/IEC 14882:2017 (C++17 P0003R5) & C++20",
        before_example="void parse() throw(std::runtime_error);\nvoid close() throw();",
        after_example="void parse();\nvoid close() noexcept;",
    ),
    "CPP17-BOOL-INCREMENT": RuleExplanation(
        rule_id="CPP17-BOOL-INCREMENT",
        why_problem=(
            "Incrementar uma variável booleana com `++b` ou `b++` apenas atribuía `true` de forma obscura. "
            "Foi depreciado em C++98 e REMOVIDO no C++17, resultando em erro de compilação."
        ),
        standard_ref="ISO/IEC 14882:2017 (C++17 — P0002R1)",
        before_example="bool flag = false;\nflag++;",
        after_example="bool flag = false;\nflag = true;",
    ),
    "CPP11-STRING-LITERAL-TO-CHAR-PTR": RuleExplanation(
        rule_id="CPP11-STRING-LITERAL-TO-CHAR-PTR",
        why_problem=(
            "Literais de string (`\"texto\"`) residem em memória somente leitura (`const char[N]`). A conversão implícita para `char*` "
            "não-const foi removida no C++11; escrever através desse ponteiro causa crash (Access Violation/UB) e falha sob `/permissive-`."
        ),
        standard_ref="ISO/IEC 14882:2011 (C++11 §2.14.5 / C++20 /permissive-)",
        before_example='char* msg = "hello";',
        after_example='const char* msg = "hello"; // ou std::string_view',
    ),
    "CPP14-DEPRECATED-C-HEADERS": RuleExplanation(
        rule_id="CPP14-DEPRECATED-C-HEADERS",
        why_problem=(
            "Os headers `<ccomplex>`, `<cstdalign>`, `<cstdbool>`, `<ctgmath>` e `<ciso646>` eram wrappers redundantes no C++ "
            "(pois `bool`, `alignas`, `<complex>` já são nativos). Foram depreciados no C++17 e REMOVIDOS no C++20."
        ),
        standard_ref="ISO/IEC 14882:2020 (C++20 — P0619R4)",
        before_example="#include <cstdbool>\n#include <ciso646>",
        after_example="// Remova o include: bool/true/false e operadores alternativos já são nativos em C++",
    ),
    "CPP17-TRIGRAPHS": RuleExplanation(
        rule_id="CPP17-TRIGRAPHS",
        why_problem=(
            "Sequências trigraph (`??=`, `??/`, `??!`, etc.) eram traduzidas antes mesmo da análise léxica em C++98–14. "
            "Foram removidas no C++17; strings contendo `??!` ou `??/` podem mudar de conteúdo silenciosamente."
        ),
        standard_ref="ISO/IEC 14882:2017 (C++17 — N4086)",
        before_example='const char* s = "Erro??!";',
        after_example='const char* s = "Erro\\?\\?!";',
    ),
    "CPP17-UNCAUGHT-EXCEPTION": RuleExplanation(
        rule_id="CPP17-UNCAUGHT-EXCEPTION",
        why_problem=(
            "`std::uncaught_exception()` retornava apenas `bool` e falhava quando um destrutor rodava durante outro stack unwinding. "
            "Foi depreciada em C++17 e REMOVIDA no C++20."
        ),
        standard_ref="ISO/IEC 14882:2020 (C++20 — P0005R4)",
        before_example="if (!std::uncaught_exception()) { commit(); }",
        after_example="if (std::uncaught_exceptions() == entry_count_) { commit(); }",
    ),
    "CPP17-STD-ITERATOR-BASE": RuleExplanation(
        rule_id="CPP17-STD-ITERATOR-BASE",
        why_problem=(
            "Herdar de `std::iterator<Category, T, ...>` foi depreciado no C++17 por gerar ambiguidade e problemas com EBO "
            "(Empty Base Optimization), emitindo alertas/erros em compiladores modernos."
        ),
        standard_ref="ISO/IEC 14882:2017 (C++17 — P0174R2)",
        before_example="struct MyIter : std::iterator<std::forward_iterator_tag, int> { ... };",
        after_example="struct MyIter {\n  using iterator_category = std::forward_iterator_tag;\n  using value_type = int;\n  using difference_type = std::ptrdiff_t;\n  using pointer = int*;\n  using reference = int&;\n};",
    ),
    "CPP20-RESULT-OF": RuleExplanation(
        rule_id="CPP20-RESULT-OF",
        why_problem=(
            "`std::result_of<F(Args...)>` tinha sintaxe confusa de tipo de função que falhava com arrays/funções retornadas. "
            "Foi depreciado no C++17 e REMOVIDO no C++20."
        ),
        standard_ref="ISO/IEC 14882:2020 (C++20 — P0619R4)",
        before_example="typename std::result_of<Fn(int, double)>::type r;",
        after_example="std::invoke_result_t<Fn, int, double> r;",
    ),
    "CPP20-REMOVED-MEMORY-TRAITS": RuleExplanation(
        rule_id="CPP20-REMOVED-MEMORY-TRAITS",
        why_problem=(
            "`std::raw_storage_iterator`, `std::get_temporary_buffer` e `std::is_literal_type` apresentavam falhas de design "
            "(sem garantia de segurança de exceção ou utilidade real em código genérico) e foram REMOVIDOS no C++20."
        ),
        standard_ref="ISO/IEC 14882:2020 (C++20 — P0619R4)",
        before_example="auto buf = std::get_temporary_buffer<int>(n);",
        after_example="std::vector<int> buf(n); // ou std::uninitialized_copy / std::construct_at",
    ),
    "CPP20-ALLOCATOR-REMOVED": RuleExplanation(
        rule_id="CPP20-ALLOCATOR-REMOVED",
        why_problem=(
            "Membros legados de `std::allocator<T>` (`construct`, `destroy`, `address`, `max_size`, `rebind`, `pointer`) "
            "foram depreciados no C++17 e REMOVIDOS no C++20 para unificar o uso via `std::allocator_traits`."
        ),
        standard_ref="ISO/IEC 14882:2020 (C++20 — P0619R4)",
        before_example="alloc.construct(ptr, val);\nalloc.destroy(ptr);",
        after_example="std::allocator_traits<Alloc>::construct(alloc, ptr, val);\nstd::allocator_traits<Alloc>::destroy(alloc, ptr);",
    ),
    "CPP20-U8-STRING-LITERAL": RuleExplanation(
        rule_id="CPP20-U8-STRING-LITERAL",
        why_problem=(
            "No C++20, o tipo de `u8\"texto\"` mudou de `const char[N]` para `const char8_t[N]`. "
            "Qualquer código que passe `u8\"...\"` para `const char*`, `std::string` ou APIs C falha ao compilar em C++20+."
        ),
        standard_ref="ISO/IEC 14882:2020 (C++20 — P0482R6)",
        before_example='std::string s = u8"Olá"; // erro de tipo em C++20',
        after_example='std::u8string s = u8"Olá"; // ou helper explícito UTF-8 para std::string',
    ),
    "CPP20-IMPLICIT-THIS-CAPTURE": RuleExplanation(
        rule_id="CPP20-IMPLICIT-THIS-CAPTURE",
        why_problem=(
            "Capturar `this` implicitamente com `[=]` enganava o desenvolvedor fazendo parecer que o objeto foi copiado por valor, "
            "quando na verdade apenas o ponteiro `this` era capturado (risco de dangling pointer). Depreciado no C++20."
        ),
        standard_ref="ISO/IEC 14882:2020 (C++20 — P0806R2)",
        before_example="auto fn = [=]() { return this->value_; };",
        after_example="auto fn = [=, this]() { return this->value_; }; // ou [=, *this] para cópia",
    ),
    "CPP20-NEW-KEYWORDS": RuleExplanation(
        rule_id="CPP20-NEW-KEYWORDS",
        why_problem=(
            "O C++20 introduziu novas palavras reservadas (`concept`, `requires`, `co_await`, `co_return`, `co_yield`, "
            "`consteval`, `constinit`, `char8_t`). Variáveis, funções ou tipos com esses nomes causam erro de sintaxe imediato."
        ),
        standard_ref="ISO/IEC 14882:2020 (C++20 §5.11)",
        before_example="int requires = 0;\nstruct concept { ... };",
        after_example="int required_count = 0;\nstruct domain_concept { ... };",
    ),
    "CPP20-VOLATILE-DEPRECATED": RuleExplanation(
        rule_id="CPP20-VOLATILE-DEPRECATED",
        why_problem=(
            "Operações compostas (`++`, `--`, `+=`, `|=`) em variáveis `volatile` sugerem erroneamente atomicidade, mas não são "
            "atômicas e geram leituras/escritas ambíguas. Foram depreciadas no C++20."
        ),
        standard_ref="ISO/IEC 14882:2020 (C++20 — P1152R4)",
        before_example="volatile int counter = 0;\ncounter++;",
        after_example="std::atomic<int> counter{0}; // para concorrência\n// ou para MMIO: reg = reg + 1;",
    ),
    "CPP20-IS-POD-REMOVED": RuleExplanation(
        rule_id="CPP20-IS-POD-REMOVED",
        why_problem=(
            "`std::is_pod` misturava dois conceitos distintos (trivialidade e layout padrão) e foi depreciado no C++20."
        ),
        standard_ref="ISO/IEC 14882:2020 (C++20 — P0767R1)",
        before_example="static_assert(std::is_pod<Packet>::value, \"\");",
        after_example="static_assert(std::is_trivial_v<Packet> && std::is_standard_layout_v<Packet>);",
    ),
    "CPP20-SHARED-PTR-ATOMIC": RuleExplanation(
        rule_id="CPP20-SHARED-PTR-ATOMIC",
        why_problem=(
            "As funções livres `std::atomic_load`/`atomic_store` para `std::shared_ptr` eram propensas a uso incorreto "
            "(misturar acessos atômicos e não-atômicos no mesmo objeto) e foram depreciadas no C++20."
        ),
        standard_ref="ISO/IEC 14882:2020 (C++20 — P0718R2)",
        before_example="auto cur = std::atomic_load(&shared_cfg);",
        after_example="std::atomic<std::shared_ptr<Config>> shared_cfg;\nauto cur = shared_cfg.load();",
    ),
    "CPP20-U8PATH-DEPRECATED": RuleExplanation(
        rule_id="CPP20-U8PATH-DEPRECATED",
        why_problem=(
            "`std::filesystem::u8path` foi substituído pelo construtor padrão de `std::filesystem::path` com `std::u8string_view` "
            "e foi depreciado no C++20."
        ),
        standard_ref="ISO/IEC 14882:2020 (C++20 — P0482R6)",
        before_example="auto p = std::filesystem::u8path(utf8_str);",
        after_example="auto p = std::filesystem::path(std::u8string_view(u8_str));",
    ),
    "CPP23-CODECVT-WSTRING-CONVERT": RuleExplanation(
        rule_id="CPP23-CODECVT-WSTRING-CONVERT",
        why_problem=(
            "`<codecvt>` e `std::wstring_convert` tinham tratamento de erro inseguro para sequências UTF inválidas (risco de segurança), "
            "foram depreciados no C++17 e removidos no C++26."
        ),
        standard_ref="ISO/IEC 14882:2017 (depreciado) / C++26 (removido)",
        before_example="std::wstring_convert<std::codecvt_utf8_utf16<wchar_t>> conv;",
        after_example="// Windows: MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, ...) ou biblioteca UTF dedicada",
    ),
    "CPP23-ALIGNED-STORAGE": RuleExplanation(
        rule_id="CPP23-ALIGNED-STORAGE",
        why_problem=(
            "`std::aligned_storage` tinha armadilhas sutis de tamanho/alinhamento padrão e violações de estrito aliasing (UB), "
            "sendo depreciado oficialmente no C++23."
        ),
        standard_ref="ISO/IEC 14882:2023 (C++23 — P1413R3)",
        before_example="std::aligned_storage_t<sizeof(T), alignof(T)> buf;",
        after_example="alignas(T) std::byte buf[sizeof(T)];",
    ),
    "CPP23-GARBAGE-COLLECTION-ABI": RuleExplanation(
        rule_id="CPP23-GARBAGE-COLLECTION-ABI",
        why_problem=(
            "A ABI de suporte a Garbage Collection do C++11 nunca foi adotada pelos compiladores (era no-op) e foi REMOVIDA no C++23."
        ),
        standard_ref="ISO/IEC 14882:2023 (C++23 — P2186R2)",
        before_example="std::declare_reachable(ptr);",
        after_example="// Remova a chamada: não tinha efeito em compiladores mainstream",
    ),
    "CPP-USING-NAMESPACE-HEADER": RuleExplanation(
        rule_id="CPP-USING-NAMESPACE-HEADER",
        why_problem=(
            "`using namespace` no escopo global de um header injeta centenas de símbolos em TODOS os arquivos `.cpp` que o incluírem. "
            "Ao atualizar para C++17/20/23, novos símbolos da STL (`std::byte`, `std::span`, `std::size`, `std::data`) colidem com tipos do projeto."
        ),
        standard_ref="ISO C++ Core Guidelines SF.7",
        before_example="// header.h\nusing namespace std;\nvoid log(string msg);",
        after_example="// header.h\nvoid log(std::string_view msg);",
    ),
    "CPP-THROW-IN-DESTRUCTOR": RuleExplanation(
        rule_id="CPP-THROW-IN-DESTRUCTOR",
        why_problem=(
            "Desde o C++11, todo destrutor é implicitamente `noexcept(true)`. Se uma exceção escapar de um destrutor, "
            "o runtime chama `std::terminate()` encerrando o processo abruptamente."
        ),
        standard_ref="ISO/IEC 14882:2011 §12.4 / C++ Core Guidelines E.16",
        before_example="~FileWriter() { if (!flush()) throw std::runtime_error(\"err\"); }",
        after_example="~FileWriter() noexcept { try { flush(); } catch (...) { log_error(); } }",
    ),
    "CPP-MEMSET-ON-OBJECT": RuleExplanation(
        rule_id="CPP-MEMSET-ON-OBJECT",
        why_problem=(
            "Executar `memset(this, 0, sizeof(*this))` ou `ZeroMemory(this, ...)` em uma classe C++ sobrescreve o ponteiro de vtable "
            "(em classes polimórficas) e corrompe membros não-triviais (`std::string`, `std::vector`), causando crash imediato ou UB."
        ),
        standard_ref="ISO/IEC 14882 (TriviallyCopyable) / CERT OOP57-CPP",
        before_example="MyClass::MyClass() { memset(this, 0, sizeof(*this)); }",
        after_example="MyClass::MyClass() : count_(0), active_(false) {} // ou inicializadores in-class (= 0)",
    ),
    "CPP-MSVC-EXTENSIONS": RuleExplanation(
        rule_id="CPP-MSVC-EXTENSIONS",
        why_problem=(
            "Extensões proprietárias do MSVC como `__if_exists` e `__super` não fazem parte do padrão ISO C++ e falham "
            "sob `/permissive-` (ativado automaticamente em `/std:c++20` e `/std:c++latest`) além de impedirem portabilidade para Clang/GCC."
        ),
        standard_ref="MSVC /permissive- & ISO C++ Conformance",
        before_example="__super::OnInitDialog();",
        after_example="using Base = CDialogEx;\nBase::OnInitDialog();",
    ),
    "CPP-MSVC-VERSION-LOCK": RuleExplanation(
        rule_id="CPP-MSVC-VERSION-LOCK",
        why_problem=(
            "Checagens hardcoded de `_MSC_VER` contra versões antigas (ex.: VS2005 = 1400, VS2013 = 1800) frequentemente caem "
            "em ramos `#error` ou ativam workarounds obsoletos ao compilar no VS2022 (`_MSC_VER >= 1930`)."
        ),
        standard_ref="MSVC Predefined Macros (_MSC_VER)",
        before_example="#if _MSC_VER == 1400\n  ...\n#else\n  #error Unsupported MSVC\n#endif",
        after_example="#if defined(_MSC_VER) && _MSC_VER >= 1900\n  // código moderno conforme ISO\n#endif",
    ),
    "CPP-POSIX-COMPAT": RuleExplanation(
        rule_id="CPP-POSIX-COMPAT",
        why_problem=(
            "Nomes POSIX sem underscore (`stricmp`, `strdup`, `itoa`) não pertencem ao padrão ISO C/C++ e geram avisos/erros "
            "C4996 no MSVC moderno além de divergências entre Windows e Linux."
        ),
        standard_ref="ISO/IEC 9899 / MSVC C4996",
        before_example="if (stricmp(a, b) == 0) { char* c = strdup(a); }",
        after_example="// Em C++: std::string / std::equal; ou wrapper portável (_stricmp / strcasecmp)",
    ),
    "CPP-REMOVED-C-GETS": RuleExplanation(
        rule_id="CPP-REMOVED-C-GETS",
        why_problem=(
            "`gets()` lê caracteres sem conhecer o tamanho do buffer de destino, tornando buffer overflow inevitável. "
            "Foi REMOVIDA no ISO C11 e no ISO C++14."
        ),
        standard_ref="ISO/IEC 9899:2011 (C11) & ISO/IEC 14882:2014 (C++14)",
        before_example="char buf[128];\ngets(buf);",
        after_example="std::string line;\nstd::getline(std::cin, line); // ou fgets(buf, sizeof(buf), stdin);",
    ),
    # ------------------------------------------------------------------
    # ISO C (C89/C90 -> C99 -> C11 -> C17 -> C23)
    # ------------------------------------------------------------------
    "C-REMOVED-GETS": RuleExplanation(
        rule_id="C-REMOVED-GETS",
        why_problem=(
            "`gets()` não aceita o tamanho do buffer e permite escrita arbitrária na stack (vulnerabilidade crítica de segurança). "
            "Foi completamente REMOVIDA no padrão ISO C11."
        ),
        standard_ref="ISO/IEC 9899:2011 (C11) / CERT MSC24-C",
        before_example="char line[256];\ngets(line);",
        after_example="char line[256];\nif (fgets(line, sizeof(line), stdin) != NULL) { ... }",
    ),
    "C-UNBOUNDED-STRING-IO": RuleExplanation(
        rule_id="C-UNBOUNDED-STRING-IO",
        why_problem=(
            "`strcpy`, `strcat`, `sprintf` e `vsprintf` não verificam a capacidade do buffer de destino. Se a entrada crescer, "
            "corrompem memória adjacente (buffer overflow) e geram avisos C4996 no MSVC."
        ),
        standard_ref="ISO/IEC 9899:1999 (snprintf) / CERT STR31-C",
        before_example='sprintf(buf, "%s:%d", host, port);',
        after_example='snprintf(buf, sizeof(buf), "%s:%d", host, port);',
    ),
    "C-SCANF-UNBOUNDED": RuleExplanation(
        rule_id="C-SCANF-UNBOUNDED",
        why_problem=(
            "Usar `%s` sem limite de largura em `scanf`/`sscanf`/`fscanf` tem exatamente o mesmo risco de `gets()`: qualquer entrada "
            "maior que o array sobrescreve a stack/heap."
        ),
        standard_ref="ISO/IEC TS 17961 / CERT STR31-C",
        before_example='char name[64];\nscanf("%s", name);',
        after_example='char name[64];\nscanf("%63s", name); // largura = sizeof(name) - 1',
    ),
    "C-UNSAFE-TEMP-FILE": RuleExplanation(
        rule_id="C-UNSAFE-TEMP-FILE",
        why_problem=(
            "`tmpnam()` e `mktemp()` apenas geram um nome previsível sem criar o arquivo atomicamente, abrindo brecha de "
            "condição de corrida (TOCTOU / symlink attack) entre gerar o nome e abrir o arquivo."
        ),
        standard_ref="CERT FIO21-C / ISO C11 Annex K",
        before_example="char* path = tmpnam(NULL);\nFILE* f = fopen(path, \"w\");",
        after_example="FILE* f = tmpfile(); // cria e abre atomicamente (ou mkstemp em POSIX)",
    ),
    "C-ALLOCA-STACK-OVERFLOW": RuleExplanation(
        rule_id="C-ALLOCA-STACK-OVERFLOW",
        why_problem=(
            "`alloca()` não pertence ao padrão ISO C, não retorna `NULL` em caso de falha e pode estourar a stack silenciosamente "
            "(crash imediato) se o tamanho vier de entrada dinâmica."
        ),
        standard_ref="Non-ISO extension / CERT MEM05-C",
        before_example="void* tmp = alloca(len);",
        after_example="void* tmp = malloc(len);\nif (!tmp) return ERR_OOM;\n/* ... */\nfree(tmp);",
    ),
    "C-NONSTANDARD-POSIX": RuleExplanation(
        rule_id="C-NONSTANDARD-POSIX",
        why_problem=(
            "Funções como `stricmp`, `strdup` e `itoa` não fazem parte do ISO C (antes do C23 para `strdup`) e geram "
            "incompatibilidades entre MSVC (`/W4`, C4996) e GCC/Clang com `-std=c17`."
        ),
        standard_ref="ISO/IEC 9899 Portability",
        before_example="itoa(val, buf, 10);",
        after_example='snprintf(buf, sizeof(buf), "%d", val);',
    ),
    "C-MSVC-VERSION-LOCK": RuleExplanation(
        rule_id="C-MSVC-VERSION-LOCK",
        why_problem=(
            "Comparações hardcoded de `_MSC_VER` contra compiladores legados (VS2005–VS2013) podem desabilitar recursos modernos "
            "do ISO C11/C17 ou acionar `#error` indevido no compilador atual."
        ),
        standard_ref="MSVC _MSC_VER Portability",
        before_example="#if _MSC_VER <= 1400",
        after_example="#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L",
    ),
    "C23-NEW-KEYWORDS": RuleExplanation(
        rule_id="C23-NEW-KEYWORDS",
        why_problem=(
            "O ISO C23 promoveu `bool`, `true`, `false`, `nullptr`, `constexpr`, `static_assert`, `thread_local`, `alignas`, "
            "`alignof` e `typeof` a palavras reservadas primárias. Identificadores com esses nomes quebram a compilação em `-std=c23`."
        ),
        standard_ref="ISO/IEC 9899:2024 (C23 §6.4.1)",
        before_example="int constexpr = 42;\nvoid* nullptr = NULL;",
        after_example="int const_val = 42;\nvoid* null_handle = NULL;",
    ),
    "C23-KR-FUNCTION-DEF": RuleExplanation(
        rule_id="C23-KR-FUNCTION-DEF",
        why_problem=(
            "Definições de função no estilo K&R (parâmetros declarados após os parênteses) impedem verificação de tipos pelo compilador "
            "e foram REMOVIDAS definitivamente no ISO C23 (erro de sintaxe em `-std=c23`)."
        ),
        standard_ref="ISO/IEC 9899:2024 (C23 — N2841)",
        before_example="int add(a, b)\n  int a;\n  int b;\n{ return a + b; }",
        after_example="int add(int a, int b) { return a + b; }",
    ),
    "C23-REALLOC-ZERO-UB": RuleExplanation(
        rule_id="C23-REALLOC-ZERO-UB",
        why_problem=(
            "Chamar `realloc(ptr, 0)` tinha comportamento divergente entre sistemas (alguns liberavam e retornavam NULL, outros "
            "retornavam ponteiro mínimo). No ISO C23 isso passou a ser oficialmente Comportamento Indefinido (UB)."
        ),
        standard_ref="ISO/IEC 9899:2024 (C23 §7.24.3.7 — N2464)",
        before_example="ptr = realloc(ptr, 0);",
        after_example="free(ptr);\nptr = NULL;",
    ),
    "C23-TRIGRAPHS": RuleExplanation(
        rule_id="C23-TRIGRAPHS",
        why_problem=(
            "Sequências trigraph (`??=`, `??/`, `??!`, etc.) foram REMOVIDAS no ISO C23. Código ou literais que dependiam delas "
            "podem falhar ao compilar ou alterar strings silenciosamente."
        ),
        standard_ref="ISO/IEC 9899:2024 (C23 — N2940)",
        before_example='const char* s = "Atenção??!";',
        after_example='const char* s = "Atenção\\?\\?!";',
    ),
    "C11-VLA-STACK-RISK": RuleExplanation(
        rule_id="C11-VLA-STACK-RISK",
        why_problem=(
            "Variable Length Arrays (VLAs) tornaram-se opcionais no C11 (MSVC não os suporta), não existem em C++ padrão e "
            "causam stack overflow sem aviso caso o tamanho em tempo de execução seja grande ou negativo."
        ),
        standard_ref="ISO/IEC 9899:2011 (§6.7.6.2 opcional) / MISRA C:2012 Rule 18.8 / CERT ARR32-C",
        before_example="void process(size_t n) { int tmp[n]; ... }",
        after_example="void process(size_t n) { int* tmp = calloc(n, sizeof(int)); ... free(tmp); }",
    ),
    "C-LEGACY-BSD-STRINGS": RuleExplanation(
        rule_id="C-LEGACY-BSD-STRINGS",
        why_problem=(
            "Funções BSD antigas (`bzero`, `bcopy`, `bcmp`, `index`, `rindex`) não pertencem ao ISO C e foram REMOVIDAS no POSIX.1-2008, "
            "quebrando compilação no Windows/MSVC e em toolchains estritos."
        ),
        standard_ref="POSIX.1-2008 (removed) / ISO/IEC 9899 (<string.h>)",
        before_example="bzero(buf, sizeof(buf));\nbcopy(src, dst, n);",
        after_example="memset(buf, 0, sizeof(buf));\nmemmove(dst, src, n);",
    ),
    "C-FORMAT-STRING-NONLITERAL": RuleExplanation(
        rule_id="C-FORMAT-STRING-NONLITERAL",
        why_problem=(
            "Passar uma variável não-literal diretamente como string de formato em `printf(msg)` permite ataques de Format String "
            "(leitura/escrita arbitrária na stack via `%s`/`%n`) e crash se o texto contiver `%`."
        ),
        standard_ref="CERT FIO30-C / CWE-134",
        before_example="printf(user_msg);\nfprintf(fp, err_text);",
        after_example='printf("%s", user_msg);\nfputs(err_text, fp);',
    ),
    # ------------------------------------------------------------------
    # x64 Portability & Win32 ABI
    # ------------------------------------------------------------------
    "CPP-INLINE-ASM": RuleExplanation(
        rule_id="CPP-INLINE-ASM",
        why_problem=(
            "O compilador MSVC x64 não suporta assembly inline (`__asm` / `_asm`) — a compilação para 64 bits falha imediatamente "
            "se o bloco não estiver protegido por `#ifdef _M_IX86` com alternativa portável."
        ),
        standard_ref="MSVC x64 Compiler Limitation (C4235)",
        before_example="__asm { mov eax, val }",
        after_example="#include <intrin.h>\n// Substituir por intrínsecos (_BitScanForward, _Interlocked*, etc.) ou C/C++ portável",
    ),
    "X64-PTR-TO-32BIT-CAST": RuleExplanation(
        rule_id="X64-PTR-TO-32BIT-CAST",
        why_problem=(
            "No modelo LLP64 do Windows x64, ponteiros e `HANDLE`s têm 64 bits, mas `int`, `long`, `DWORD` e `ULONG` continuam com "
            "32 bits. Converter ponteiro/handle para inteiro 32-bit trunca os 32 bits superiores, corrompendo endereços em runtime."
        ),
        standard_ref="Windows x64 LLP64 Data Model (MSVC C4311 / C4302)",
        before_example="DWORD addr = (DWORD)pObj;\nlong raw = reinterpret_cast<long>(ptr);",
        after_example="uintptr_t addr = reinterpret_cast<uintptr_t>(pObj);\nDWORD_PTR raw = reinterpret_cast<DWORD_PTR>(ptr);",
    ),
    "X64-INT-TO-PTR-CAST": RuleExplanation(
        rule_id="X64-INT-TO-PTR-CAST",
        why_problem=(
            "Reconstruir um ponteiro ou `HANDLE` de 64 bits a partir de um inteiro de 32 bits perde os bits altos do endereço "
            "ou aplica extensão de sinal indevida, gerando Access Violation difícil de reproduzir quando a memória ultrapassa 4 GB."
        ),
        standard_ref="Windows x64 LLP64 Data Model (MSVC C4312)",
        before_example="HWND h = reinterpret_cast<HWND>(dwHandle);",
        after_example="HWND h = reinterpret_cast<HWND>(dwPtrHandle); // armazenado como DWORD_PTR / uintptr_t",
    ),
    "X64-WINDOW-LONG": RuleExplanation(
        rule_id="X64-WINDOW-LONG",
        why_problem=(
            "`GetWindowLong`/`SetWindowLong` retornam/recebem `LONG` (32 bits) mesmo em x64, truncando ponteiros `WNDPROC` e "
            "`GWL_USERDATA`. Além disso, constantes `GWL_USERDATA`/`GWL_WNDPROC` nem existem nos headers x64."
        ),
        standard_ref="Win32 x64 API (GetWindowLongPtr / GWLP_*)",
        before_example="SetWindowLong(hWnd, GWL_USERDATA, (LONG)this);",
        after_example="SetWindowLongPtr(hWnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(this));",
    ),
    "X64-PRINTF-SIZE-FORMAT": RuleExplanation(
        rule_id="X64-PRINTF-SIZE-FORMAT",
        why_problem=(
            "Em 64 bits, `sizeof(...)` e `.size()` retornam `size_t` (64 bits), enquanto `%d`/`%u`/`%lu` esperam 32 bits no Windows. "
            "A divergência de tamanho gera saída corrompida ou Comportamento Indefinido (UB) em funções variádicas."
        ),
        standard_ref="ISO C99/C++11 §7.21.6.1 (%zu) / CERT FIO47-C",
        before_example='printf("bytes=%d\\n", sizeof(Header));',
        after_example='printf("bytes=%zu\\n", sizeof(Header));',
    ),
    "X64-PRAGMA-PACK": RuleExplanation(
        rule_id="X64-PRAGMA-PACK",
        why_problem=(
            "Structs empacotadas com `#pragma pack(1/2/4)` usadas em arquivos binários, rede ou memória compartilhada mudam "
            "silenciosamente de tamanho entre x86 e x64 se contiverem ponteiros, `size_t`, `time_t` ou `HANDLE`."
        ),
        standard_ref="ABI / Struct Layout Portability (static_assert sizeof)",
        before_example="#pragma pack(push, 1)\nstruct Msg { void* ctx; time_t ts; };\n#pragma pack(pop)",
        after_example="#pragma pack(push, 1)\nstruct Msg { uint64_t ctx_id; int64_t ts; };\n#pragma pack(pop)\nstatic_assert(sizeof(Msg) == 16);",
    ),
    # ------------------------------------------------------------------
    # MISRA C:2012 / MISRA C++:2023 / ISO CERT
    # ------------------------------------------------------------------
    "MISRA-C-21.3-DYNAMIC-MEMORY": RuleExplanation(
        rule_id="MISRA-C-21.3-DYNAMIC-MEMORY",
        why_problem=(
            "`malloc`/`calloc`/`realloc`/`free` não chamam construtores/destrutores em C++, estão sujeitos a vazamentos, "
            "double-free e fragmentação não-determinística do heap."
        ),
        standard_ref="MISRA C:2012 Rule 21.3 | MISRA C++:2023 Rule 21.6.1",
        before_example="Buffer* b = (Buffer*)malloc(sizeof(Buffer));\n// ... se retornar cedo, vaza memória",
        after_example="// Em C++: auto b = std::make_unique<Buffer>(); ou std::vector<uint8_t> buf(n);",
    ),
    "MISRA-C-15.1-GOTO": RuleExplanation(
        rule_id="MISRA-C-15.1-GOTO",
        why_problem=(
            "Saltos com `goto` dificultam análise de fluxo de controle, podem pular inicializações e aumentam risco de "
            "erros de manutenção (em C++, RAII substitui padrões de cleanup com segurança de exceções)."
        ),
        standard_ref="MISRA C:2012 Rule 15.1 | MISRA C++:2008 Rule 6-6-1",
        before_example="if (!ok) goto cleanup;",
        after_example="// Em C++: usar RAII / scope guard para liberar recursos automaticamente no return.",
    ),
    "MISRA-C-21.4-SETJMP": RuleExplanation(
        rule_id="MISRA-C-21.4-SETJMP",
        why_problem=(
            "`setjmp`/`longjmp` faz salto não-local pulando toda a pilha sem executar destrutores C++ (Comportamento Indefinido), "
            "deixando mutexes travados e arquivos/memória vazados."
        ),
        standard_ref="MISRA C:2012 Rule 21.4 | MISRA C++:2023 Rule 21.10.1 | CERT ERR52-CPP",
        before_example="if (setjmp(env) == 0) { run(); }",
        after_example="// Retornar códigos de erro estruturados (enum/std::expected) ou usar exceções C++ com RAII.",
    ),
    "MISRA-C-21.5-SIGNAL": RuleExplanation(
        rule_id="MISRA-C-21.5-SIGNAL",
        why_problem=(
            "Handlers de `<signal.h>` executam de forma assíncrona interrompendo qualquer instrução; chamar funções não "
            "async-signal-safe (como `malloc`, `printf`, `std::string`) dentro do handler causa deadlock ou corrupção de memória."
        ),
        standard_ref="MISRA C:2012 Rule 21.5 | CERT SIG30-C",
        before_example="signal(SIGINT, my_handler_calling_printf);",
        after_example="volatile sig_atomic_t g_stop = 0;\nvoid on_sig(int) { g_stop = 1; } // ou API de eventos do SO",
    ),
    "MISRA-C-21.8-SYSTEM-ABORT-EXIT": RuleExplanation(
        rule_id="MISRA-C-21.8-SYSTEM-ABORT-EXIT",
        why_problem=(
            "`system()` invoca um shell do sistema operacional (risco crítico de Command Injection e dependência de PATH). "
            "`exit()`/`abort()` dentro de bibliotecas abortam o processo sem executar destrutores locais."
        ),
        standard_ref="MISRA C:2012 Rule 21.8 & 21.21 | CERT ENV33-C",
        before_example='system(cmd_buf);\nexit(1);',
        after_example="// Usar CreateProcessW / execve sem shell e propagar erros ao chamador em vez de exit().",
    ),
    "MISRA-C-17.1-STDARG-VARARGS": RuleExplanation(
        rule_id="MISRA-C-17.1-STDARG-VARARGS",
        why_problem=(
            "Funções variádicas C (`va_list`/`va_arg`) desativam a checagem de tipos e quantidade de argumentos em compilação; "
            "qualquer divergência entre formato e argumento causa leitura fora da stack (UB)."
        ),
        standard_ref="MISRA C:2012 Rule 17.1 | MISRA C++:2023 Rule 21.10.1",
        before_example="void log_msg(const char* fmt, ...);",
        after_example="template<typename... Args>\nvoid log_msg(std::format_string<Args...> fmt, Args&&... args);",
    ),
    "MISRA-CPP-8.2-REINTERPRET-CONST-CAST": RuleExplanation(
        rule_id="MISRA-CPP-8.2-REINTERPRET-CONST-CAST",
        why_problem=(
            "`reinterpret_cast` entre tipos não relacionados viola strict aliasing (UB — o otimizador pode gerar código quebrado). "
            "`const_cast` seguido de escrita em objeto originalmente `const` também é Comportamento Indefinido."
        ),
        standard_ref="MISRA C++:2023 Rule 8.2.3 & 8.2.5 | C++ Core Guidelines Pro.type.1/.3",
        before_example="uint32_t bits = *reinterpret_cast<uint32_t*>(&f);",
        after_example="auto bits = std::bit_cast<uint32_t>(f); // C++20 (ou std::memcpy em C++17)",
    ),
    "MISRA-CPP-12.3-UNION-USAGE": RuleExplanation(
        rule_id="MISRA-CPP-12.3-UNION-USAGE",
        why_problem=(
            "Em uma `union` sem discriminador checado, ler um membro diferente do último escrito causa Comportamento Indefinido "
            "ou confusão de tipos silenciosa."
        ),
        standard_ref="MISRA C:2012 Rule 19.2 | MISRA C++:2023 Rule 12.3.1",
        before_example="union Value { int i; double d; };",
        after_example="using Value = std::variant<int, double>; // C++17 type-safe",
    ),
    "ISO-CERT-NON-REENTRANT-C": RuleExplanation(
        rule_id="ISO-CERT-NON-REENTRANT-C",
        why_problem=(
            "`strtok`, `localtime`, `gmtime`, `asctime`, `ctime` e `rand` usam buffers/estado estáticos globais compartilhados. "
            "Em aplicações multithread, duas threads sobrescrevem o resultado uma da outra silenciosamente (data race)."
        ),
        standard_ref="ISO/IEC TS 17961 | CERT CON33-C & MSC30-C",
        before_example="struct tm* t = localtime(&now);\nchar* tok = strtok(buf, \",\");",
        after_example="struct tm t{}; localtime_s(&t, &now); // ou localtime_r(&now, &t)\n// Para random em C++: <random>",
    ),
    "ISO-CERT-UNCHECKED-CONVERSION": RuleExplanation(
        rule_id="ISO-CERT-UNCHECKED-CONVERSION",
        why_problem=(
            "`atoi`, `atol` e `atof` não distinguem a string `\"0\"` de uma entrada inválida (`\"abc\"`) e invocam "
            "Comportamento Indefinido (UB) se o número exceder os limites do tipo."
        ),
        standard_ref="CERT ERR34-C | MISRA C:2012 Rule 21.7",
        before_example="int port = atoi(input);",
        after_example="// C++17: std::from_chars(begin, end, port)\n// C: strtol(input, &end, 10) verificando errno e end",
    ),
}


def get_rule_explanation(
    rule_id: str,
    *,
    fallback_impact: str = "",
    fallback_recommendation: str = "",
) -> RuleExplanation:
    """Return rich explanation metadata for `rule_id`, with safe fallback for custom/other rules."""
    rid = (rule_id or "").strip()
    hit = _EXPLANATIONS.get(rid)
    if hit is not None:
        return hit
    why = fallback_impact.strip() or (
        "Esta construção foi sinalizada por potencial incompatibilidade de compilação, portabilidade ou segurança "
        "no padrão alvo selecionado."
    )
    return RuleExplanation(
        rule_id=rid,
        why_problem=why,
        standard_ref="",
        before_example="",
        after_example=fallback_recommendation.strip(),
    )
