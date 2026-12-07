"""Concise offline code examples for Reference Intelligence catalog entries (ISO, C++ Core Guidelines, CERT, CWE)."""

from __future__ import annotations

REFERENCE_EXAMPLES: dict[str, str] = {
    "ISO-CPP11": (
        "// Evitar:\nint* p = NULL;\n\n"
        "// Preferir (C++11):\nint* p = nullptr;\nauto ptr = std::make_shared<int>(42);"
    ),
    "ISO-CPP14": (
        "// Evitar:\nstd::unique_ptr<Widget> w(new Widget());\n\n"
        "// Preferir (C++14):\nauto w = std::make_unique<Widget>();"
    ),
    "ISO-CPP17": (
        "// Removido em C++17:\nstd::auto_ptr<int> p(new int(1));\nregister int i = 0;\n\n"
        "// Substituir por:\nauto p = std::make_unique<int>(1);\nint i = 0;"
    ),
    "ISO-CPP20": (
        "// Removido/depreciado em C++20:\ntypename std::result_of<Fn(int)>::type r;\n\n"
        "// Substituir por:\nstd::invoke_result_t<Fn, int> r;"
    ),
    "ISO-CPP23": (
        "// Depreciado em C++23:\nstd::aligned_storage_t<sizeof(T), alignof(T)> buf;\n\n"
        "// Substituir por:\nalignas(T) std::byte buf[sizeof(T)];"
    ),
    "ISO-CPP-ODR": (
        "// Evitar em header (.h):\nint helper(int x) { return x + 1; }\n\n"
        "// Preferir em header:\ninline int helper(int x) { return x + 1; }"
    ),
    "ISO-CPP-LINKAGE": (
        "// Evitar em fronteira extern \"C\":\nextern \"C\" void f(std::string s);\n\n"
        "// Preferir:\nextern \"C\" void f(const char* s, size_t len);"
    ),
    "ISO-C11": (
        "// Removido em ISO C11:\nchar buf[64];\ngets(buf);\n\n"
        "// Substituir por:\nfgets(buf, sizeof(buf), stdin);"
    ),
    "ISO-C17": (
        "// Evitar APIs removidas/inseguras:\nchar buf[64];\ngets(buf);\n\n"
        "// Preferir (ISO C17):\nif (fgets(buf, sizeof(buf), stdin) != NULL) { /* ... */ }"
    ),
    "ISO-C23": (
        "// Obsoleto/removido em ISO C23:\nint f(a, b) int a; int b; { return a + b; }\n\n"
        "// Preferir (protótipo ISO C23):\nint f(int a, int b) { return a + b; }"
    ),
    "CPP-CG:C.1": (
        "// Evitar classe monolítica:\nclass GodManager { /* rede, UI, SQL, log... */ };\n\n"
        "// Preferir componentes coesos:\nclass NetClient { ... };\nclass AuditLogger { ... };"
    ),
    "CPP-CG:C.21": (
        "// Regra dos Cinco (se define destrutor, defina/delete cópia e movimento):\n"
        "class Handle {\n"
        "public:\n"
        "    ~Handle();\n"
        "    Handle(const Handle&) = delete;\n"
        "    Handle& operator=(const Handle&) = delete;\n"
        "    Handle(Handle&&) noexcept;\n"
        "    Handle& operator=(Handle&&) noexcept;\n"
        "};"
    ),
    "CPP-CG:C.35": (
        "// Evitar em base polimórfica:\nclass Base { public: virtual void run(); ~Base(); };\n\n"
        "// Preferir:\nclass Base { public: virtual ~Base() = default; virtual void run(); };"
    ),
    "CPP-CG:C.46": (
        "// Evitar conversão implícita acidental:\nclass Buffer { public: Buffer(size_t n); };\n\n"
        "// Preferir:\nclass Buffer { public: explicit Buffer(size_t n); };"
    ),
    "CPP-CG:C.128": (
        "// Evitar omissão de override:\nclass Derived : public Base { void draw(); };\n\n"
        "// Preferir:\nclass Derived : public Base { void draw() override; };"
    ),
    "CPP-CG:F.3": (
        "// Evitar pirâmide profunda / função longa:\nif (a) { if (b) { if (c) { work(); } } }\n\n"
        "// Preferir guard clauses e sub-funções coesas:\nif (!a || !b || !c) return;\nwork();"
    ),
    "CPP-CG:SF.2": (
        "// Em header (.hpp), não definir funções não-inline:\n// Ruim:  int sum(int a, int b) { return a + b; }\n"
        "// Bom:   inline int sum(int a, int b) { return a + b; }"
    ),
    "CPP-CG:SF.7": (
        "// Nunca usar no escopo global de um header (.hpp):\n// Ruim:  using namespace std;\n"
        "// Bom:   std::string name; // qualificar explicitamente"
    ),
    "CPP-CG:SF.8": (
        "// Garantir include guard e autossuficiência no topo do header:\n"
        "#pragma once\n#include <cstdint>\nstruct Packet { uint32_t id; };"
    ),
    "CPP-CG:ES.49": (
        "// Evitar cast estilo C e NULL:\nint* p = NULL;\nauto x = (double)count;\n\n"
        "// Preferir nullptr e casts nomeados:\nint* p = nullptr;\nauto x = static_cast<double>(count);"
    ),
    "CPP-CG:R.1": (
        "// Evitar new/delete manuais:\nWidget* w = new Widget();\n/* ... */\ndelete w;\n\n"
        "// Preferir RAII (C++ Core Guidelines R.1 / R.11):\nauto w = std::make_unique<Widget>();"
    ),
    "CPP-CG:CP.20": (
        "// Evitar lock()/unlock() manuais:\nmtx.lock(); work(); mtx.unlock();\n\n"
        "// Preferir RAII lock:\nstd::scoped_lock lock(mtx);\nwork();"
    ),
    "CPP-CG:I.2": (
        "// Evitar ponteiro bruto transferindo ownership:\nWidget* create_widget();\n\n"
        "// Preferir ownership explícito:\nstd::unique_ptr<Widget> create_widget();"
    ),
    "CPP-CG:SL.str.1": (
        "// Evitar const char* sem tamanho quando precisa de ownership/view:\n"
        "void log_msg(std::string_view msg);\nstd::string owned = std::string(msg);"
    ),
    "CPP-CG:F.16": (
        "// Preferir const& para tipos grandes e valor para tipos baratos:\n"
        "void render(const Document& doc, int zoom);"
    ),
    "CPP-CG:T.1": (
        "// Restringir templates com concepts em C++20:\n"
        "template <std::integral T>\nT clamp_zero(T v) { return v < 0 ? 0 : v; }"
    ),
    "CERT-C:STR31-C": (
        "// Vulnerável:\nchar dst[32];\nstrcpy(dst, src);\n\n"
        "// Seguro (com limite explícito):\nchar dst[32];\nsnprintf(dst, sizeof(dst), \"%s\", src);"
    ),
    "CERT-CPP:STR50-CPP": (
        "// Vulnerável:\nchar buf[64];\nsprintf(buf, \"%s\", input.c_str());\n\n"
        "// Seguro em C++:\nstd::string buf = input;"
    ),
    "CERT-C:FIO30-C": (
        "// Vulnerável (format string dinâmica):\nprintf(user_msg);\n\n"
        "// Seguro (formato literal constante):\nprintf(\"%s\", user_msg);"
    ),
    "CERT-C:ENV33-C": (
        "// Vulnerável (shell injection):\nsystem(cmd_buf);\n\n"
        "// Seguro: usar CreateProcessW / posix_spawn sem shell e validar allowlist."
    ),
    "CERT-C:MEM30-C": (
        "// Vulnerável (Use-After-Free):\nfree(buf);\nuse(buf);\n\n"
        "// Seguro:\nuse(buf);\nfree(buf);\nbuf = NULL;"
    ),
    "CERT-CPP:MEM50-CPP": (
        "// Vulnerável:\ndelete obj;\nobj->ping();\n\n"
        "// Seguro: usar std::unique_ptr<Obj> e não acessar após reset()/move."
    ),
    "CERT-C:MEM35-C": (
        "// Vulnerável (tamanho errado ou overflow):\nT* a = malloc(n * sizeof(T));\n\n"
        "// Seguro:\nif (n > SIZE_MAX / sizeof(T)) return NULL;\nT* a = calloc(n, sizeof(T));"
    ),
    "CERT-C:INT30-C": (
        "// Verificar overflow antes de multiplicar:\n"
        "if (count > SIZE_MAX / sizeof(Item)) { return ERR_OVERFLOW; }\n"
        "size_t bytes = count * sizeof(Item);"
    ),
    "CERT-C:INT36-C": (
        "// Quebra em x64 (trunca 64-bit para 32-bit):\nint addr = (int)ptr;\n\n"
        "// Portável 32/64-bit:\nuintptr_t addr = (uintptr_t)ptr;"
    ),
    "CERT-C:MSC30-C": (
        "// Previsível e não thread-safe:\nint r = rand();\n\n"
        "// C++ moderno: std::mt19937 (ou BCryptGenRandom para segredos)."
    ),
    "CERT-C:FIO21-C": (
        "// Vulnerável a TOCTOU:\nchar* name = tmpnam(NULL); FILE* f = fopen(name, \"w\");\n\n"
        "// Seguro:\nFILE* f = tmpfile();"
    ),
    "CERT-CPP:OOP52-CPP": (
        "// UB ao deletar via ponteiro base sem destrutor virtual:\n"
        "struct Base { virtual ~Base() = default; };"
    ),
    "CERT-CPP:ERR55-CPP": (
        "// Nunca lançar exceção de um destrutor (chama std::terminate):\n"
        "~Resource() noexcept { try { flush(); } catch (...) { log_err(); } }"
    ),
    "CERT-CPP:OOP57-CPP": (
        "// Corrompe vtable/membros não-triviais:\n// Ruim: memset(this, 0, sizeof(*this));\n"
        "// Bom:  inicializar membros via lista de inicialização."
    ),
    "CERT-C:PRE00-C": (
        "// Evitar macro com efeitos colaterais:\n// Ruim: #define SQR(x) ((x)*(x))\n"
        "// Bom:  static inline int sqr(int x) { return x * x; }"
    ),
    "CERT-C:EXP34-C": (
        "// Sempre validar ponteiro antes de desreferenciar:\n"
        "if (ptr == NULL) { return ERR_NULL; }\nuse(*ptr);"
    ),
    "CERT-CPP:EXP53-CPP": (
        "// Inicializar variáveis na declaração:\nint total = 0; // nunca ler variável não inicializada"
    ),
    "CERT-CPP:CON50-CPP": (
        "// Garantir que threads terminem e desbloqueiem o mutex antes de destruí-lo:\n"
        "{ std::scoped_lock lk(mtx); shared_data = 1; }"
    ),
    "CERT-CPP:DCL50-CPP": (
        "// Evitar varargs estilo C (`...`) em C++:\n"
        "template <typename... Args> void log_fmt(Args&&... args);"
    ),
    "CERT-CPP:FIO50-CPP": (
        "// Alternar leitura/escrita em fstream exige seek antes de mudar direção:\n"
        "fs.seekp(0, std::ios::cur);"
    ),
    "CWE-78": (
        "// Vulnerável:\nsnprintf(cmd, sizeof(cmd), \"ping %s\", host); system(cmd);\n\n"
        "// Seguro: validar `host` e chamar CreateProcessW/posix_spawn sem shell."
    ),
    "CWE-119": (
        "// Validar índice/comprimento antes de gravar no buffer:\n"
        "if (len < sizeof(buf)) { memcpy(buf, src, len); }"
    ),
    "CWE-120": (
        "// Vulnerável:\nstrcpy(buf, input);\n\n"
        "// Seguro:\nsnprintf(buf, sizeof(buf), \"%s\", input);"
    ),
    "CWE-121": (
        "// Evitar alloca()/VLA com tamanho não limitado na stack:\n"
        "std::vector<uint8_t> buf(len); // alocação controlada no heap"
    ),
    "CWE-134": (
        "// Vulnerável:\nfprintf(stderr, msg);\n\n"
        "// Seguro:\nfprintf(stderr, \"%s\", msg);"
    ),
    "CWE-190": (
        "// Checar overflow antes de alocar:\n"
        "if (n > SIZE_MAX / sizeof(T)) return NULL;\nT* p = calloc(n, sizeof(T));"
    ),
    "CWE-242": (
        "// Função inerentemente perigosa:\n// Ruim: gets(buf);\n// Bom:  fgets(buf, sizeof(buf), stdin);"
    ),
    "CWE-327": (
        "// Evitar MD5/SHA-1/RC4/DES:\n// Usar SHA-256 (BCryptHash / EVP_sha256) e AES-GCM."
    ),
    "CWE-338": (
        "// Evitar rand() para tokens/segredos:\n// Usar BCryptGenRandom() (Windows) ou getrandom()."
    ),
    "CWE-377": (
        "// Evitar tmpnam()/mktemp():\nFILE* f = tmpfile(); // criação atômica"
    ),
    "CWE-401": (
        "// Evitar vazamento em realloc/exceção:\n"
        "void* tmp = realloc(p, sz);\nif (!tmp) { free(p); return NULL; }\np = tmp;"
    ),
    "CWE-415": (
        "// Evitar Double-Free anulando ponteiro (ou usando RAII):\nfree(p);\np = NULL;"
    ),
    "CWE-416": (
        "// Evitar Use-After-Free:\nfree(p); p = NULL;\n// Em C++: usar std::unique_ptr<T>"
    ),
    "CWE-676": (
        "// Substituir funções C potencialmente perigosas por versões com limite explícito:\n"
        "snprintf(dst, sizeof(dst), \"%s\", src);"
    ),
    "CWE-681": (
        "// Evitar truncamento de ponteiro/tamanho em x64:\n"
        "intptr_t val = reinterpret_cast<intptr_t>(ptr);"
    ),
    "CWE-704": (
        "// Evitar cast inseguro entre ponteiro e inteiro de 32 bits:\n"
        "uintptr_t raw = reinterpret_cast<uintptr_t>(ptr);"
    ),
    "CWE-758": (
        "// Evitar Comportamento Indefinido (ex.: delete void*, memset em objeto não-trivial):\n"
        "delete typed_ptr; // sempre deletar pelo tipo concreto ou base virtual"
    ),
    "CWE-1121": (
        "// Reduzir complexidade ciclomática extraindo funções auxiliares:\n"
        "if (!is_valid(req)) return ERR;\nreturn handle_request(req);"
    ),
    "CWE-20": (
        "// Validar intervalo e formato da entrada antes de processar:\n"
        "if (count == 0 || count > MAX_ITEMS) return ERR_RANGE;"
    ),
    "CWE-125": (
        "// Garantir limite antes de ler do array:\n"
        "if (idx < arr_len) { val = arr[idx]; }"
    ),
    "CWE-362": (
        "// Evitar funções não reentrantes (`localtime`/`strtok`) entre threads:\n"
        "struct tm out{}; localtime_s(&out, &now);"
    ),
    "CWE-400": (
        "// Impor teto explícito ao alocar buffers controlados por entrada:\n"
        "if (req_len > MAX_BUF_BYTES) return ERR_TOO_LARGE;"
    ),
    "CWE-476": (
        "// Checar retorno de alocação/busca antes de desreferenciar:\n"
        "if (!node) return;"
    ),
    "CWE-665": (
        "// Inicializar todos os campos/buffers explicitamente:\nstruct Header hdr = {0};"
    ),
    "CWE-787": (
        "// Garantir espaço restante antes de gravar no buffer:\n"
        "if (pos < sizeof(buf)) { buf[pos] = byte; }"
    ),
    "CWE-835": (
        "// Garantir progresso e condição de parada alcançável em loops:\n"
        "for (size_t i = 0; i < limit; ++i) { ... }"
    ),
}


def get_reference_example(ref_id: str) -> str:
    """Return a concise offline code example for a catalog `ref_id`, or empty string if none."""
    return REFERENCE_EXAMPLES.get((ref_id or "").strip(), "")
