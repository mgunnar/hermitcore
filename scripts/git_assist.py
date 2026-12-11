#!/usr/bin/env python3
"""
git_assist.py - analisa o que mudou desde o último commit, classifica a mudança
(feature, bugfix, hotfix, refactor/estrutural, docs, ...), sugere nome de branch
e mensagem de commit e oferece um menu para commitar e/ou subir tudo pro remoto.

Uso:
    python git_assist.py                # usa o repositório do diretório atual
    python git_assist.py /caminho/repo  # ou aponte para um projeto
    python git_assist.py --lang en      # mensagens em inglês

Requer: Python 3.8+ e git no PATH. Nenhuma dependência externa.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import unicodedata
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Dict, List, Optional, Tuple

USE_COLOR = sys.stdout.isatty()


def c(txt: str, code: str) -> str:
    return f"\033[{code}m{txt}\033[0m" if USE_COLOR else txt


# --------------------------------------------------------------------------- #
# Git helpers
# --------------------------------------------------------------------------- #
class GitError(Exception):
    pass


def git(*args: str, input: Optional[str] = None, check: bool = True) -> str:
    r = subprocess.run(
        ["git", "-c", "core.quotepath=off", *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace", input=input,
    )
    if check and r.returncode != 0:
        raise GitError(r.stderr.strip() or f"git {' '.join(args)} falhou")
    return r.stdout


def find_root(start: str) -> str:
    try:
        r = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=start, capture_output=True, text=True, check=True,
        )
    except FileNotFoundError:
        sys.exit("Erro: git não encontrado no PATH.")
    except subprocess.CalledProcessError:
        sys.exit(f"Erro: '{os.path.abspath(start)}' não está dentro de um repositório git.")
    return r.stdout.strip()


def base_ref() -> str:
    """HEAD, ou a árvore vazia se o repo ainda não tem commits."""
    r = subprocess.run(["git", "rev-parse", "--verify", "--quiet", "HEAD"], capture_output=True)
    if r.returncode == 0:
        return "HEAD"
    return git("hash-object", "-t", "tree", "--stdin", input="").strip()


def current_branch() -> Optional[str]:
    b = git("branch", "--show-current", check=False).strip()
    return b or None


def branch_exists(name: str) -> bool:
    r = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", f"refs/heads/{name}"], capture_output=True
    )
    return r.returncode == 0


def remotes() -> List[str]:
    return [x for x in git("remote", check=False).split() if x]


# --------------------------------------------------------------------------- #
# Coleta das mudanças
# --------------------------------------------------------------------------- #
@dataclass
class Change:
    path: str
    status: str  # A, M, D, R
    old: Optional[str] = None
    add: int = 0
    dele: int = 0
    binary: bool = False
    untracked: bool = False
    category: str = "source"


CONFLICT_CODES = {"DD", "AU", "UD", "UA", "DU", "AA", "UU"}


def status_letter(xy: str) -> str:
    if xy == "??":
        return "A"
    for ch in "RDA":
        if ch in xy:
            return ch
    return "M"


def parse_status() -> List[Change]:
    out = git("status", "--porcelain=v1", "-z", "-uall")
    parts = out.split("\0")
    changes: List[Change] = []
    i = 0
    while i < len(parts):
        e = parts[i]
        i += 1
        if not e:
            continue
        xy, path = e[:2], e[3:]
        if xy in CONFLICT_CODES:
            sys.exit(f"Há conflito de merge não resolvido em '{path}'. Resolva antes de usar o script.")
        old = None
        if "R" in xy or "C" in xy:
            old = parts[i]
            i += 1
        changes.append(Change(path=path, status=status_letter(xy), old=old, untracked=(xy == "??")))
    return changes


def read_text(path: str, limit: int = 200_000) -> Optional[str]:
    try:
        with open(path, "rb") as f:
            data = f.read(limit)
    except OSError:
        return None
    if b"\0" in data:
        return None
    return data.decode("utf-8", "replace")


DEF_RE = re.compile(r"^\s*(?:async\s+)?(?:def|class|function|func|fn)\s+(\w+)")
CTX_NAME_RE = re.compile(r"(?:def|class|function|func|fn|void|int|static)\s+(\w+)")
CTX_CALL_RE = re.compile(r"(\w+)\s*\(")
SKIP_NAMES = {"if", "for", "while", "switch", "return", "catch", "with", "elif", "else"}


def symbol_from_ctx(ctx: str) -> Optional[str]:
    m = CTX_NAME_RE.search(ctx) or CTX_CALL_RE.search(ctx)
    if not m:
        return None
    name = m.group(1)
    if name in SKIP_NAMES or (name.startswith("__") and name.endswith("__")):
        return None
    return name


def collect(root: str) -> Tuple[List[Change], Dict[str, List[str]], Dict[str, Counter], str]:
    changes = parse_status()
    base = base_ref()
    by_path = {ch.path: ch for ch in changes}

    # estatísticas por arquivo (tracked)
    out = git("diff", base, "--numstat", "-M", "-z")
    parts = out.split("\0")
    i = 0
    while i < len(parts):
        p = parts[i]
        i += 1
        if not p:
            continue
        a, d, path = p.split("\t", 2)
        if path == "":  # rename: old\0new
            path = parts[i + 1]
            i += 2
        ch = by_path.get(path)
        if not ch:
            continue
        if a == "-":
            ch.binary = True
        else:
            ch.add, ch.dele = int(a), int(d)

    added: Dict[str, List[str]] = defaultdict(list)
    symbols: Dict[str, Counter] = defaultdict(Counter)

    # conteúdo do diff (linhas adicionadas + contexto de função)
    diff = git("diff", base, "-U0", "-M", "--no-color", "--no-ext-diff")
    cur: Optional[str] = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            p = line[4:]
            cur = None if p == "/dev/null" else (p[2:] if p.startswith("b/") else p)
        elif line.startswith("@@") and cur:
            segs = line.split("@@")
            ctx = segs[2].strip() if len(segs) >= 3 else ""
            sym = symbol_from_ctx(ctx) if ctx else None
            if sym:
                symbols[cur][sym] += 1
        elif line.startswith("+") and cur:
            added[cur].append(line[1:])

    # untracked: lê o arquivo inteiro
    for ch in changes:
        if ch.untracked:
            txt = read_text(os.path.join(root, ch.path))
            if txt is None:
                ch.binary = True
                continue
            lines = txt.splitlines()
            ch.add = len(lines)
            added[ch.path].extend(lines)

    return changes, added, symbols, base


# --------------------------------------------------------------------------- #
# Classificação
# --------------------------------------------------------------------------- #
BUILD_NAMES = {
    "dockerfile", "docker-compose.yml", "docker-compose.yaml", "makefile", "pyproject.toml",
    "setup.py", "setup.cfg", "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "poetry.lock", "pipfile", "pipfile.lock", "go.mod", "go.sum", "cargo.toml", "cargo.lock",
    "pom.xml", "build.gradle", "gemfile", "composer.json", "tox.ini", "manifest.in",
}
DOC_STEMS = {"readme", "license", "changelog", "contributing", "authors", "notice"}


def categorize(path: str) -> str:
    p = PurePosixPath(path)
    name = p.name.lower()
    parts = [x.lower() for x in p.parts]
    ext = p.suffix.lower()
    if parts[0] == ".github" or ".circleci" in parts or name in {".gitlab-ci.yml", "jenkinsfile", ".travis.yml"}:
        return "ci"
    if name in BUILD_NAMES or (name.startswith("requirements") and ext == ".txt") or name.endswith(".lock"):
        return "build"
    if any(x in {"test", "tests", "__tests__", "spec", "specs"} for x in parts[:-1]) or re.match(
        r"(test_.*|.*_test\.\w+|.*\.(test|spec)\.\w+)$", name
    ):
        return "test"
    if ext in {".md", ".rst", ".adoc"} or parts[0] in {"docs", "doc"} or p.stem.lower() in DOC_STEMS:
        return "docs"
    if (
        ext in {".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf", ".env"}
        or name in {".gitignore", ".editorconfig", ".dockerignore"}
        or name.startswith(".env")
    ):
        return "config"
    return "source"


FIX_RE = re.compile(
    r"\b(fix(?:es|ed)?|bug\w*|erro\w*|error|exception|crash\w*|typo|workaround|fallback|retry|"
    r"timeout|corrig\w*|falha\w*|off-by-one|race)\b", re.I)
GUARD_RE = re.compile(r"(\bis (?:not )?None\b|[!=]==?\s*null\b|\?\.|\bif not\b)")
URGENT_RE = re.compile(
    r"\b(urgent\w*|critical|cr[ií]tic\w*|security|seguran[cç]a|vulnerab\w*|cve-\d+|outage|prod(?:uction)?)\b", re.I)
PERF_RE = re.compile(
    r"\b(cache[d]?|lru_cache|memo\w*|optimi[sz]\w*|otimiz\w*|performance|desempenho|lazy|batch|vectori[sz]\w*)\b", re.I)
PROTECTED = {"main", "master", "production", "prod", "release"}

TYPES = ["feat", "fix", "hotfix", "refactor", "docs", "test", "chore", "style", "perf", "build", "ci"]

TEXT = {
    "pt": {
        "labels": {
            "feat": "nova funcionalidade", "fix": "bugfix", "hotfix": "hotfix (correção urgente)",
            "refactor": "mudança estrutural / refactor", "docs": "documentação", "test": "testes",
            "chore": "manutenção", "style": "formatação", "perf": "performance",
            "build": "dependências / build", "ci": "CI/CD",
        },
        "verbs": {
            "feat": "adiciona", "fix": "corrige", "hotfix": "corrige (urgente)", "refactor": "reestrutura",
            "docs": "atualiza documentação de", "test": "atualiza testes de", "chore": "atualiza",
            "style": "ajusta formatação de", "perf": "melhora desempenho de",
            "build": "atualiza build/dependências de", "ci": "atualiza CI de",
        },
        "and": "e", "more": "mais", "files": "Arquivos alterados",
    },
    "en": {
        "labels": {
            "feat": "new feature", "fix": "bugfix", "hotfix": "hotfix (urgent fix)",
            "refactor": "structural change / refactor", "docs": "documentation", "test": "tests",
            "chore": "maintenance", "style": "formatting", "perf": "performance",
            "build": "dependencies / build", "ci": "CI/CD",
        },
        "verbs": {
            "feat": "add", "fix": "fix", "hotfix": "urgent fix for", "refactor": "restructure",
            "docs": "update docs for", "test": "update tests for", "chore": "update",
            "style": "format", "perf": "improve performance of",
            "build": "update build/deps for", "ci": "update CI for",
        },
        "and": "and", "more": "more", "files": "Changed files",
    },
}

BRANCH_PREFIX = {
    "feat": "feature", "fix": "bugfix", "hotfix": "hotfix", "refactor": "refactor", "docs": "docs",
    "test": "test", "chore": "chore", "style": "style", "perf": "perf", "build": "build", "ci": "ci",
}


@dataclass
class Analysis:
    root: str
    branch: Optional[str]
    changes: List[Change]
    symbols: Dict[str, Counter]
    detected: str
    reasons: List[str]
    confidence: str
    scope: Optional[str]
    adds: int = 0
    dels: int = 0


def whitespace_only(base: str, changes: List[Change]) -> bool:
    if any(ch.untracked or ch.status in "ADR" for ch in changes):
        return False
    out = git("diff", base, "-w", "--numstat", check=False)
    rows = [l.split("\t") for l in out.splitlines() if l.strip()]
    return all(r[0] == "0" and r[1] == "0" for r in rows if len(r) >= 2)


def scope_of(paths: List[str]) -> Optional[str]:
    generic = {"src", "app", "lib", "packages", "source", "pkg", "internal", "cmd"}
    cnt: Counter = Counter()
    for p in paths:
        parts = PurePosixPath(p).parts
        i = 0
        while i < len(parts) - 1 and parts[i].lower() in generic:
            i += 1
        cnt[parts[i] if len(parts) - 1 > i else PurePosixPath(parts[-1]).stem] += 1
    return cnt.most_common(1)[0][0] if cnt else None


def analyze(root: str) -> Optional[Analysis]:
    changes, added, symbols, base = collect(root)
    if not changes:
        return None
    for ch in changes:
        ch.category = categorize(ch.path)
    branch = current_branch()
    cats = {ch.category for ch in changes}
    src = [ch for ch in changes if ch.category == "source"]
    reasons: List[str] = []
    adds = sum(ch.add for ch in changes)
    dels = sum(ch.dele for ch in changes)

    def result(t: str, conf: str) -> Analysis:
        pool = [ch.path for ch in (src or changes)]
        return Analysis(root, branch, changes, symbols, t, reasons, conf, scope_of(pool), adds, dels)

    # 1) mudanças sem código de produção
    if len(cats) == 1:
        only = next(iter(cats))
        mapping = {"docs": "docs", "test": "test", "ci": "ci", "build": "build", "config": "chore"}
        if only in mapping:
            reasons.append(f"todos os arquivos são da categoria '{only}'")
            return result(mapping[only], "alta")
    if "source" not in cats and "test" not in cats:
        reasons.append("só config/docs/build alterados, sem código-fonte")
        return result("build" if "build" in cats else "chore", "média")
    if "source" not in cats:
        reasons.append("só testes (e arquivos auxiliares) alterados")
        return result("test", "média")

    # 2) só formatação?
    if whitespace_only(base, changes):
        reasons.append("diff vazio ao ignorar espaços em branco")
        return result("style", "alta")

    # 3) pontuação para código-fonte
    renames = sum(1 for ch in src if ch.status == "R")
    deleted = sum(1 for ch in src if ch.status == "D")
    new_files = sum(1 for ch in src if ch.status == "A")
    s_adds = sum(ch.add for ch in src)
    s_dels = sum(ch.dele for ch in src)
    src_lines = [ln for ch in src for ln in added.get(ch.path, [])]

    fix_kw = sum(1 for ln in src_lines if FIX_RE.search(ln))
    guards = sum(1 for ln in src_lines if GUARD_RE.search(ln))
    perf_kw = sum(1 for ln in src_lines if PERF_RE.search(ln))
    new_defs = sum(1 for ln in src_lines if DEF_RE.match(ln))
    urgent = sum(1 for ln in src_lines if URGENT_RE.search(ln))

    score = {"fix": 0.0, "feat": 0.0, "refactor": 0.0, "perf": 0.0}
    why: Dict[str, List[str]] = defaultdict(list)

    if fix_kw:
        score["fix"] += 2 * fix_kw
        why["fix"].append(f"{fix_kw} linha(s) com termos de correção (fix, error, retry...)")
    if guards:
        score["fix"] += guards
        why["fix"].append(f"{guards} checagem(ns) defensiva(s) adicionada(s) (None/null)")
    small_mod = not (new_files or deleted or renames) and s_adds + s_dels <= 60
    if small_mod:
        score["fix"] += 1.5
        why["fix"].append("alteração pequena em arquivos já existentes")

    if new_files:
        score["feat"] += 3 * new_files
        why["feat"].append(f"{new_files} arquivo(s) de código novo(s)")
    if new_defs:
        score["feat"] += min(new_defs, 8) * 0.5
        why["feat"].append(f"{new_defs} função(ões)/classe(s) nova(s)")
    if s_adds >= 30 and s_adds > 2 * s_dels:
        score["feat"] += 2
        why["feat"].append(f"muito mais linhas adicionadas (+{s_adds}) que removidas (-{s_dels})")

    if renames:
        score["refactor"] += 4
        why["refactor"].append(f"{renames} arquivo(s) renomeado(s)/movido(s)")
    if deleted:
        score["refactor"] += 2 * deleted
        why["refactor"].append(f"{deleted} arquivo(s) de código removido(s)")
    if s_adds >= 20 and s_dels > 0 and 0.6 <= s_dels / s_adds <= 1.6:
        score["refactor"] += 3
        why["refactor"].append(f"adições (+{s_adds}) e remoções (-{s_dels}) equilibradas: reescrita")
    if len(src) >= 8:
        score["refactor"] += 2
        why["refactor"].append(f"{len(src)} arquivos de código tocados")

    if perf_kw:
        score["perf"] += 2 * perf_kw
        why["perf"].append(f"{perf_kw} linha(s) com termos de performance (cache, batch...)")

    ranked = sorted(score.items(), key=lambda kv: kv[1], reverse=True)
    (best, best_s), (_, second_s) = ranked[0], ranked[1]
    if best_s < 2:
        reasons.append("não achei sinais claros; assumi manutenção (confira o tipo)")
        return result("chore", "baixa")

    reasons.extend(why[best])
    conf = "alta" if best_s >= 5 and best_s >= 1.5 * max(second_s, 0.1) else ("média" if best_s >= 2.5 else "baixa")

    if best == "fix":
        if urgent:
            reasons.append(f"{urgent} linha(s) com termos de urgência/segurança → hotfix")
            best = "hotfix"
        elif branch and (branch.lower() in PROTECTED or branch.lower().startswith("release")):
            reasons.append(f"correção direto na branch '{branch}' → tratado como hotfix")
            best = "hotfix"
    return result(best, conf)


# --------------------------------------------------------------------------- #
# Sugestão (mensagem + branch)
# --------------------------------------------------------------------------- #
@dataclass
class Suggestion:
    type: str
    subject: str
    body: str
    branch: str
    targets: List[str] = field(default_factory=list)


def slugify(text: str, max_len: int = 48) -> str:
    text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode()
    text = re.sub(r"[^a-zA-Z0-9]+", "-", text).strip("-").lower()
    if len(text) > max_len:
        text = text[:max_len].rsplit("-", 1)[0] or text[:max_len]
    return text


def pick_targets(a: Analysis, typ: str) -> List[str]:
    ordered = sorted(a.changes, key=lambda ch: ch.add + ch.dele, reverse=True)
    code_first = [ch for ch in ordered if ch.category == "source"] or ordered
    stems: List[str] = []
    for ch in code_first:
        s = PurePosixPath(ch.path).stem
        if s not in stems:
            stems.append(s)
    if typ in {"docs", "test", "build", "ci", "chore", "style"}:
        pool = [ch for ch in ordered if ch.category == {"docs": "docs", "test": "test", "build": "build",
                                                         "ci": "ci"}.get(typ, ch.category)] or ordered
        stems = []
        for ch in pool:
            s = PurePosixPath(ch.path).stem or ch.path
            if s not in stems:
                stems.append(s)
        return stems
    if typ != "refactor":
        cnt: Counter = Counter()
        for ch in code_first:
            cnt.update(a.symbols.get(ch.path, {}))
        syms = [s for s, _ in cnt.most_common(2)]
        if syms:
            return syms
    return stems


def make_suggestion(a: Analysis, typ: str, lang: str) -> Suggestion:
    t = TEXT[lang]
    targets = pick_targets(a, typ) or ["projeto" if lang == "pt" else "project"]
    shown = targets[:2]
    target_txt = f" {t['and']} ".join(shown)
    extra = len(targets) - len(shown)
    if extra > 0:
        target_txt += f" {t['and']} {extra} {t['more']}"
    scope = a.scope
    head = f"{typ}({scope})" if scope else typ
    subject = f"{head}: {t['verbs'][typ]} {target_txt}"
    if len(subject) > 72:
        subject = subject[:71].rstrip() + "…"

    lines = [f"{t['files']} ({len(a.changes)}, +{a.adds}/-{a.dels}):"]
    for ch in a.changes[:20]:
        arrow = f"{ch.old} -> {ch.path}" if ch.old else ch.path
        stat = "bin" if ch.binary else f"+{ch.add}/-{ch.dele}"
        lines.append(f"- {ch.status} {arrow} ({stat})")
    if len(a.changes) > 20:
        lines.append(f"- ... {t['and']} {len(a.changes) - 20} {t['more']}")
    body = "\n".join(lines)

    slug_parts = [x for x in ([scope] if scope else []) + shown]
    seen: List[str] = []
    for part in slug_parts:
        if slugify(part) not in [slugify(x) for x in seen]:
            seen.append(part)
    slug = slugify("-".join(seen)) or "changes"
    return Suggestion(typ, subject, body, f"{BRANCH_PREFIX[typ]}/{slug}", targets)


# --------------------------------------------------------------------------- #
# UI
# --------------------------------------------------------------------------- #
SENSITIVE_RE = re.compile(r"(^|/)(\.env(\..*)?|id_rsa|id_ed25519|.*\.pem|.*\.key|.*credentials.*|.*secret.*)$", re.I)


def show(a: Analysis, s: Suggestion, lang: str) -> None:
    t = TEXT[lang]
    print()
    print(c("=" * 70, "90"))
    print(f"{c('Repositório:', '1')} {a.root}")
    print(f"{c('Branch atual:', '1')} {a.branch or '(detached HEAD)'}")
    print(f"{c('Mudanças:', '1')} {len(a.changes)} arquivo(s)  {c(f'+{a.adds}', '32')} {c(f'-{a.dels}', '31')}")
    colors = {"A": "32", "M": "33", "D": "31", "R": "36"}
    for ch in a.changes[:15]:
        arrow = f"{ch.old} -> {ch.path}" if ch.old else ch.path
        mark = "?" if ch.untracked else ch.status
        print(f"   {c(mark, colors[ch.status])} {arrow}")
    if len(a.changes) > 15:
        print(f"   ... +{len(a.changes) - 15}")
    print()
    print(f"{c('Análise:', '1')} {c(s.type, '1;35')} - {t['labels'][s.type]}"
          f"   (detectado: {a.detected}, confiança: {a.confidence})")
    for r in a.reasons:
        print(f"   • {r}")
    print()
    print(f"{c('Branch sugerida:', '1')} {c(s.branch, '36')}")
    print(f"{c('Commit:', '1')}          {c(s.subject, '36')}")
    print()
    print(c("  [1] Commit em branch NOVA sugerida", "0"))
    print(c("  [2] Commit em branch NOVA + push  (SUBIR TUDO pro remoto)", "1;32"))
    print("  [3] Commit na branch atual")
    print("  [4] Commit na branch atual + push (SUBIR TUDO pro remoto)")
    print("  [t] trocar tipo   [m] editar mensagem   [b] editar branch")
    print("  [d] ver diff      [r] reanalisar        [q] sair")


def ask(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        sys.exit(0)


def choose_type(a: Analysis, lang: str) -> Optional[str]:
    print()
    for i, ty in enumerate(TYPES, 1):
        print(f"  {i:>2}. {ty:<9} {TEXT[lang]['labels'][ty]}")
    v = ask("Número do tipo (Enter cancela): ")
    if v.isdigit() and 1 <= int(v) <= len(TYPES):
        return TYPES[int(v) - 1]
    return None


def unique_branch(name: str) -> str:
    if not branch_exists(name):
        return name
    n = 2
    while branch_exists(f"{name}-{n}"):
        n += 1
    return f"{name}-{n}"


def execute(a: Analysis, s: Suggestion, new_branch: bool, push: bool) -> bool:
    branch = a.branch
    cmds: List[List[str]] = []
    if new_branch:
        branch = unique_branch(s.branch)
        cmds.append(["git", "switch", "-c", branch])
    elif not branch:
        print(c("Você está em detached HEAD; use as opções com branch nova.", "31"))
        return False

    risky = [ch.path for ch in a.changes if SENSITIVE_RE.search(ch.path)]
    if risky:
        print(c("\nATENÇÃO: possíveis arquivos sensíveis serão incluídos:", "1;31"))
        for p in risky:
            print(f"   - {p}")

    cmds.append(["git", "add", "-A"])
    commit = ["git", "commit", "-m", s.subject]
    if s.body:
        commit += ["-m", s.body]
    cmds.append(commit)

    remote = None
    if push:
        rs = remotes()
        if not rs:
            print(c("Este repositório não tem remoto configurado (git remote add origin <url>).", "31"))
            return False
        remote = "origin" if "origin" in rs else rs[0]
        cmds.append(["git", "push", "-u", remote, branch])

    print(c("\nVou executar:", "1"))
    for cmd in cmds:
        shown = " ".join(f'"{x}"' if (" " in x or "\n" in x) else x for x in cmd[:4])
        print(f"   $ {shown}{' ...' if len(cmd) > 4 else ''}")
    if ask("Confirmar? [s/N] ").lower() not in {"s", "sim", "y", "yes"}:
        print("Cancelado.")
        return False

    for cmd in cmds:
        if subprocess.run(cmd).returncode != 0:
            print(c(f"\nFalhou em: {' '.join(cmd[:3])}. Nada além disso foi executado.", "31"))
            return False
    print(c("\nPronto!", "1;32"))
    return True


def main() -> None:
    ap = argparse.ArgumentParser(description="Analisa mudanças do git e ajuda a commitar/subir.")
    ap.add_argument("path", nargs="?", default=".", help="diretório dentro do repositório")
    ap.add_argument("--lang", choices=["pt", "en"], default="pt")
    args = ap.parse_args()

    root = find_root(args.path)
    os.chdir(root)

    def fresh() -> Tuple[Optional[Analysis], Optional[Suggestion]]:
        a = analyze(root)
        return (a, make_suggestion(a, a.detected, args.lang)) if a else (None, None)

    try:
        a, s = fresh()
    except GitError as e:
        sys.exit(f"Erro do git: {e}")
    if not a or not s:
        print("Nada mudou desde o último commit. 👌")
        return

    while True:
        show(a, s, args.lang)
        opt = ask("\n> ").lower()
        if opt == "q":
            return
        elif opt in {"1", "2", "3", "4"}:
            if execute(a, s, new_branch=opt in {"1", "2"}, push=opt in {"2", "4"}):
                return
        elif opt == "t":
            ty = choose_type(a, args.lang)
            if ty:
                s = make_suggestion(a, ty, args.lang)
        elif opt == "m":
            new = ask(f"Nova mensagem [{s.subject}]: ")
            if new:
                s.subject = new
            if s.body and ask("Manter a lista de arquivos no corpo do commit? [S/n] ").lower() in {"n", "nao", "não"}:
                s.body = ""
        elif opt == "b":
            new = ask(f"Nova branch [{s.branch}]: ")
            if new:
                s.branch = new.replace(" ", "-")
        elif opt == "d":
            subprocess.run(["git", "diff", base_ref(), "--stat"])
            subprocess.run(["git", "diff", base_ref()])
            untracked = [ch.path for ch in a.changes if ch.untracked]
            if untracked:
                print("\nArquivos novos (não rastreados):")
                for p in untracked:
                    print(f"  ? {p}")
        elif opt == "r":
            a, s = fresh()
            if not a or not s:
                print("Nada mudou desde o último commit.")
                return
        else:
            print("Opção inválida.")


if __name__ == "__main__":
    main()