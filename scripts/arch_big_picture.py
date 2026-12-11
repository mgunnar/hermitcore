from __future__ import annotations

import ast
from collections import defaultdict
from pathlib import Path

ROOT = Path.cwd()
SRC = ROOT / "src" / "hermitcore"
TESTS = ROOT / "tests"


def count_branches(node: ast.AST) -> int:
    branch_types = (
        ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try,
        ast.With, ast.AsyncWith, ast.ExceptHandler, ast.IfExp,
        ast.Match, ast.comprehension,
    )
    return 1 + sum(1 for n in ast.walk(node) if isinstance(n, branch_types))


def find_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    """Tarjan's SCC para detectar ciclos reais de importação."""
    index = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    cycles: list[list[str]] = []

    def strongconnect(v: str) -> None:
        nonlocal index
        indices[v] = lowlink[v] = index
        index += 1
        stack.append(v)
        on_stack.add(v)

        for w in graph.get(v, ()):
            if w not in indices:
                strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])

        if lowlink[v] == indices[v]:
            scc = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                scc.append(w)
                if w == v:
                    break
            if len(scc) > 1:
                cycles.append(sorted(scc))

    for node in list(graph.keys()):
        if node not in indices:
            strongconnect(node)
    return cycles


def main() -> None:
    pkg_loc: dict[str, int] = defaultdict(int)
    pkg_files: dict[str, int] = defaultdict(int)
    file_stats: list[tuple[int, str]] = []
    func_stats: list[tuple[int, int, str]] = []  # (branches, loc, qualname)
    imports_out: dict[str, set[str]] = defaultdict(set)
    imports_in: dict[str, set[str]] = defaultdict(set)
    contracts = defaultdict(int)

    for py_file in sorted(SRC.rglob("*.py")):
        rel = py_file.relative_to(SRC)
        pkg = rel.parts[0] if len(rel.parts) > 1 else "(root)"
        mod_name = "hermitcore." + ".".join(rel.with_suffix("").parts)
        if mod_name.endswith(".__init__"):
            mod_name = mod_name[:-9]

        text = py_file.read_text(encoding="utf-8", errors="replace")
        loc = len(text.splitlines())
        pkg_loc[pkg] += loc
        pkg_files[pkg] += 1
        file_stats.append((loc, str(rel).replace("\\", "/")))

        try:
            tree = ast.parse(text, filename=str(py_file))
        except SyntaxError:
            continue

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("hermitcore"):
                        imports_out[mod_name].add(alias.name)
                        imports_in[alias.name].add(mod_name)
            elif isinstance(node, ast.ImportFrom):
                if node.module and node.module.startswith("hermitcore"):
                    imports_out[mod_name].add(node.module)
                    imports_in[node.module].add(mod_name)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn_loc = (node.end_lineno or node.lineno) - node.lineno + 1
                cc = count_branches(node)
                func_stats.append((cc, fn_loc, f"{rel}:{node.name}"))
            elif isinstance(node, ast.ClassDef):
                for dec in node.decorator_list:
                    if isinstance(dec, ast.Name) and dec.id == "dataclass":
                        contracts["@dataclass"] += 1
                    elif isinstance(dec, ast.Call) and getattr(dec.func, "id", "") == "dataclass":
                        contracts["@dataclass"] += 1
                for base in node.bases:
                    base_name = getattr(base, "id", getattr(base, "attr", ""))
                    if base_name in ("TypedDict", "Protocol", "NamedTuple", "ABC", "Enum"):
                        contracts[base_name] += 1

    # Testes
    test_counts: dict[str, list[int]] = defaultdict(lambda: [0, 0])  # [files, def test_]
    if TESTS.exists():
        for tf in TESTS.rglob("test_*.py"):
            rel = tf.relative_to(TESTS)
            group = rel.parts[0] if len(rel.parts) > 1 else "(root)"
            test_counts[group][0] += 1
            try:
                t_tree = ast.parse(tf.read_text(encoding="utf-8", errors="replace"))
                n_tests = sum(
                    1 for n in ast.walk(t_tree)
                    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_")
                )
                test_counts[group][1] += n_tests
            except SyntaxError:
                pass

    cycles = find_cycles(imports_out)

    print("# HermitCore — Big Picture Snapshot\n")
    print("## 1. Pacotes (arquivos / LOC)")
    for pkg, loc in sorted(pkg_loc.items(), key=lambda x: -x[1]):
        print(f"- `{pkg}`: {pkg_files[pkg]} arquivos | {loc} LOC")

    print("\n## 2. Contratos de Dados e Abstrações")
    for k, v in sorted(contracts.items(), key=lambda x: -x[1]):
        print(f"- `{k}`: {v}")

    print("\n## 3. Top 12 Arquivos por LOC")
    for loc, path in sorted(file_stats, reverse=True)[:12]:
        print(f"- {loc:4d} LOC | `{path}`")

    print("\n## 4. Top 15 Funções por Complexidade (CC aprox. / LOC)")
    for cc, fn_loc, name in sorted(func_stats, reverse=True)[:15]:
        print(f"- CC~{cc:3d} | {fn_loc:4d} LOC | `{name}`")

    print("\n## 5. Acoplamento — Top 10 Fan-In (mais importados)")
    for mod, callers in sorted(imports_in.items(), key=lambda x: -len(x[1]))[:10]:
        print(f"- {len(callers):2d} callers | `{mod}`")

    print("\n## 6. Acoplamento — Top 10 Fan-Out (importam mais módulos internos)")
    for mod, deps in sorted(imports_out.items(), key=lambda x: -len(x[1]))[:10]:
        print(f"- {len(deps):2d} deps | `{mod}`")

    print(f"\n## 7. Ciclos de Importação Detectados ({len(cycles)})")
    for c in cycles[:10]:
        print(f"- {' <-> '.join(c)}")

    print("\n## 8. Distribuição de Testes")
    for grp, (nf, nt) in sorted(test_counts.items()):
        print(f"- `{grp}`: {nf} arquivos | {nt} funções `test_*`")


if __name__ == "__main__":
    main()