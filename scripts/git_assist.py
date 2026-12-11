#!/usr/bin/env python3
"""
git_assist.py - analisa o que mudou desde o último commit, classifica a mudança
(feature, bugfix, hotfix, refactor/estrutural, docs, ...), sugere nome de branch
e mensagem de commit e oferece um menu para commitar e/ou subir tudo pro remoto.

Uso:
    python git_assist.py                # usa o repositório do diretório atual
    python git_assist.py /caminho/repo  # ou aponte para um projeto
    python git_assist.py --lang en      # mensagens de commit em inglês
    python git_assist.py --main master --develop dev   # nomes de branch gitflow customizados

Navegação: setas (ou j/k) + Enter, ou a tecla de atalho entre colchetes. Esc/q sai.
Gitflow: feature/bugfix/refactor/... saem de develop; hotfix sai de main.

Requer: Python 3.8+ e git no PATH. Nenhuma dependência externa.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import unicodedata
import webbrowser
from urllib.parse import quote
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Dict, List, Optional, Tuple

USE_COLOR = sys.stdout.isatty()
INTERACTIVE = sys.stdin.isatty() and sys.stdout.isatty()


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
    base: Optional[str] = None  # branch de onde a branch nova deve sair (gitflow)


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
# Gitflow + GitHub
# --------------------------------------------------------------------------- #
@dataclass
class Env:
    root: str
    main: Optional[str]
    develop: Optional[str]
    remote: Optional[str]
    gh: Optional[Tuple[str, str]]  # (owner, repo)
    local: set = field(default_factory=set)
    remote_branches: set = field(default_factory=set)

    @property
    def protected(self) -> set:
        return {b for b in (self.main, self.develop) if b}


def ref_exists(ref: str) -> bool:
    return subprocess.run(["git", "rev-parse", "--verify", "--quiet", ref], capture_output=True).returncode == 0


def has_commits() -> bool:
    return ref_exists("HEAD")


def default_remote() -> Optional[str]:
    rs = remotes()
    if not rs:
        return None
    return "origin" if "origin" in rs else rs[0]


def list_branches() -> Tuple[set, set]:
    out = git("for-each-ref", "--format=%(refname)", "refs/heads", "refs/remotes", check=False)
    local, remote = set(), set()
    for ref in out.split():
        if ref.startswith("refs/heads/"):
            local.add(ref[len("refs/heads/"):])
        elif ref.startswith("refs/remotes/"):
            rest = ref[len("refs/remotes/"):]
            if "/" in rest and not rest.endswith("/HEAD"):
                remote.add(rest.split("/", 1)[1])
    return local, remote


def github_info(remote: Optional[str]) -> Optional[Tuple[str, str]]:
    if not remote:
        return None
    url = git("remote", "get-url", remote, check=False).strip()
    m = re.search(r"github\.com[:/]([^/]+)/(.+?)(?:\.git)?/?$", url)
    return (m.group(1), m.group(2)) if m else None


def build_env(root: str, main: Optional[str], develop: Optional[str]) -> Env:
    local, remote_b = list_branches()
    allb = local | remote_b
    main = main or next((b for b in ("main", "master") if b in allb), None)
    develop = develop or next((b for b in ("develop", "dev", "development") if b in allb), None)
    rem = default_remote()
    return Env(root, main, develop, rem, github_info(rem), local, remote_b)


def resolve_ref(env: Env, name: str) -> Tuple[Optional[str], bool]:
    """Melhor referência para uma branch: usa origin/<x> se a local estiver atrasada."""
    loc = name in env.local
    rem_ref = f"{env.remote}/{name}" if env.remote and name in env.remote_branches else None
    if loc and rem_ref:
        a = git("rev-parse", name, check=False).strip()
        b = git("rev-parse", rem_ref, check=False).strip()
        behind = a != b and subprocess.run(
            ["git", "merge-base", "--is-ancestor", name, rem_ref], capture_output=True).returncode == 0
        return (rem_ref, True) if behind else (name, False)
    return (name, False) if loc else (rem_ref, False)


def flow_base(env: Env, typ: str) -> Optional[str]:
    """Gitflow: hotfix sai de main; o resto sai de develop (ou main se não houver develop)."""
    if typ == "hotfix":
        return env.main or env.develop
    return env.develop or env.main


def detect_parent(env: Env, current: Optional[str]) -> Optional[Tuple[str, int]]:
    """Branch ancestral mais próxima (develop/main/release/*) e quantos commits à frente dela."""
    if not current or current in env.protected or not has_commits():
        return None
    best = None
    for name in sorted(env.local | env.remote_branches):
        if name == current or not (name in env.protected or name.startswith("release/")):
            continue
        ref, _ = resolve_ref(env, name)
        if not ref:
            continue
        mb = git("merge-base", ref, "HEAD", check=False).strip()
        if not mb:
            continue
        try:
            ahead = int(git("rev-list", "--count", f"{mb}..HEAD").strip())
        except GitError:
            continue
        prio = 0 if name == env.develop else (1 if name.startswith("release/") else 2)
        if best is None or (ahead, prio) < best[0]:
            best = ((ahead, prio), name, ahead)
    return (best[1], best[2]) if best else None


def valid_branch(name: str) -> bool:
    return subprocess.run(["git", "check-ref-format", "--branch", name], capture_output=True).returncode == 0


# --------------------------------------------------------------------------- #
# Teclado e menus (setas / j,k / Enter / atalhos)
# --------------------------------------------------------------------------- #
def read_key() -> str:
    if os.name == "nt":
        import msvcrt
        ch = msvcrt.getwch()
        if ch in ("\x00", "\xe0"):
            return {"H": "up", "P": "down", "K": "left", "M": "right"}.get(msvcrt.getwch(), "")
        if ch == "\r":
            return "enter"
        if ch == "\x03":
            raise KeyboardInterrupt
        return "esc" if ch == "\x1b" else ch
    import select
    import termios
    import tty
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        ch = os.read(fd, 1).decode("utf-8", "ignore")
        if ch == "\x1b":
            if select.select([fd], [], [], 0.05)[0]:
                seq = os.read(fd, 2).decode("utf-8", "ignore")
                return {"[A": "up", "[B": "down", "[C": "right", "[D": "left",
                        "OA": "up", "OB": "down"}.get(seq, "")
            return "esc"
        if ch in ("\r", "\n"):
            return "enter"
        if ch == "\x03":
            raise KeyboardInterrupt
        if ch == "\x04":
            raise EOFError
        return ch
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def ask(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        sys.exit(0)


MenuItem = Tuple[Optional[str], str]


def select_menu(items: List[MenuItem], default: int = 0, hotkeys: bool = True) -> Optional[int]:
    """Devolve o índice escolhido, ou None se o usuário apertou Esc."""
    if not INTERACTIVE:
        for i, (k, label) in enumerate(items):
            print(f"  [{k if (hotkeys and k) else i + 1}] {label}")
        v = ask("> ").lower()
        for i, (k, _) in enumerate(items):
            if (hotkeys and k and k == v) or (not (hotkeys and k) and v == str(i + 1)):
                return i
        return None

    n = len(items)
    cols = shutil.get_terminal_size((80, 24)).columns
    idx = default if 0 <= default < n else 0
    out = sys.stdout

    def draw(first: bool) -> None:
        if not first:
            out.write(f"\033[{n}A")
        for i, (k, label) in enumerate(items):
            text = (f"[{k}] " if (hotkeys and k) else "") + label
            text = text[: max(10, cols - 6)]
            if i == idx:
                out.write(f"\033[2K\r\033[1;7m ❯ {text} \033[0m\n")
            else:
                out.write(f"\033[2K\r   {text}\n")
        out.flush()

    out.write(c("  ↑/↓ ou j/k navega · Enter confirma · tecla [x] = atalho · Esc cancela\n", "90"))
    out.write("\033[?25l")
    try:
        draw(True)
        while True:
            key = read_key()
            if key in ("up", "k"):
                idx = (idx - 1) % n
            elif key in ("down", "j"):
                idx = (idx + 1) % n
            elif key == "enter":
                return idx
            elif key == "esc":
                return None
            elif hotkeys and len(key) == 1:
                hit = [i for i, (k, _) in enumerate(items) if k == key.lower()]
                if hit:
                    idx = hit[0]
                    draw(False)
                    return idx
            draw(False)
    finally:
        out.write("\033[?25h")
        out.flush()


# --------------------------------------------------------------------------- #
# Tela principal
# --------------------------------------------------------------------------- #
SENSITIVE_RE = re.compile(r"(^|/)(\.env(\..*)?|id_rsa|id_ed25519|.*\.pem|.*\.key|.*credentials.*|.*secret.*)$", re.I)


def show(a: Analysis, s: Suggestion, env: Env, parent: Optional[Tuple[str, int]], lang: str) -> None:
    t = TEXT[lang]
    print(c("=" * 70, "90"))
    print(f"{c('Repositório:', '1')} {a.root}")
    if env.gh:
        print(f"{c('GitHub:', '1')}      {env.gh[0]}/{env.gh[1]} (remoto '{env.remote}')")
    elif env.remote:
        print(f"{c('Remoto:', '1')}      {env.remote} (não é GitHub)")
    else:
        print(f"{c('Remoto:', '1')}      {c('nenhum configurado', '33')}")

    cur = a.branch
    line = f"{c('Branch atual:', '1')} {c(cur or '(detached HEAD)', '36')}"
    if cur and cur == env.main:
        line += c("  [produção]", "33")
    elif cur and cur == env.develop:
        line += c("  [integração]", "33")
    elif parent:
        line += f"  ← saiu de {c(parent[0], '35')} ({parent[1]} commit(s) à frente)"
    print(line)

    print(f"{c('Gitflow:', '1')}      main={env.main or '?'}  develop={env.develop or '?'}  "
          f"→ para '{s.type}': base {c(s.base or '?', '35')}")
    warns: List[str] = []
    if not env.develop:
        warns.append("branch develop não encontrada (gitflow iniciado? use --develop NOME)")
    if cur and cur in env.protected and s.type != "hotfix":
        warns.append(f"você está em '{cur}': no gitflow, trabalho novo vai em branch própria (opção 1/2)")
    if parent and s.base and parent[0] != s.base and not parent[0].startswith("release/"):
        warns.append(f"esta branch saiu de '{parent[0]}', mas no gitflow '{s.type}' deveria sair de '{s.base}'")
    for w in warns:
        print(c(f"  ⚠ {w}", "33"))

    print(f"{c('Mudanças:', '1')}    {len(a.changes)} arquivo(s)  {c(f'+{a.adds}', '32')} {c(f'-{a.dels}', '31')}")
    colors = {"A": "32", "M": "33", "D": "31", "R": "36"}
    for ch in a.changes[:12]:
        arrow = f"{ch.old} -> {ch.path}" if ch.old else ch.path
        print(f"   {c('?' if ch.untracked else ch.status, colors[ch.status])} {arrow}")
    if len(a.changes) > 12:
        print(f"   ... +{len(a.changes) - 12}")
    print()
    print(f"{c('Análise:', '1')} {c(s.type, '1;35')} - {t['labels'][s.type]}"
          f"   (detectado: {a.detected}, confiança: {a.confidence})")
    for r in a.reasons:
        print(f"   • {r}")
    print()
    print(f"{c('Branch sugerida:', '1')} {c(s.branch, '36')}")
    print(f"{c('Commit:', '1')}          {c(s.subject, '36')}")
    print()


def build_suggestion(a: Analysis, env: Env, typ: str, lang: str) -> Suggestion:
    s = make_suggestion(a, typ, lang)
    s.base = flow_base(env, typ)
    return s


def pick_from(items: List[MenuItem], default: int = 0) -> Optional[int]:
    print()
    return select_menu(items, default, hotkeys=False)


def choose_type(lang: str, current: str) -> Optional[str]:
    items = [(None, f"{ty:<9} {TEXT[lang]['labels'][ty]}") for ty in TYPES]
    i = pick_from(items, TYPES.index(current))
    return TYPES[i] if i is not None else None


def choose_base(env: Env, current: Optional[str]) -> Tuple[bool, Optional[str]]:
    names = sorted(env.local | env.remote_branches,
                   key=lambda b: (b != env.develop, b != env.main, not b.startswith("release/"), b))
    names = names[:15]
    items: List[MenuItem] = [(None, "(HEAD atual - não trocar de branch)")] + [(None, n) for n in names]
    i = pick_from(items, 0)
    if i is None:
        return False, current
    return True, (None if i == 0 else names[i - 1])


# --------------------------------------------------------------------------- #
# Ações
# --------------------------------------------------------------------------- #
def run_plan(cmds: List[List[str]]) -> bool:
    print(c("\nVou executar:", "1"))
    for cmd in cmds:
        shown = " ".join(f'"{x}"' if (" " in x or "\n" in x) else x for x in cmd[:6])
        print(f"   $ {shown}{' ...' if len(cmd) > 6 else ''}")
    if ask("Confirmar? [s/N] ").lower() not in {"s", "sim", "y", "yes"}:
        print("Cancelado.")
        return False
    for cmd in cmds:
        if subprocess.run(cmd).returncode != 0:
            print(c(f"\nFalhou em: {' '.join(cmd[:3])}. Os comandos seguintes NÃO foram executados.", "31"))
            return False
    return True


def offer_pr(env: Env, branch: str, s: Suggestion) -> None:
    base = s.base
    if not env.gh:
        return
    if not base or base == branch:
        print("Sem branch base gitflow para abrir PR.")
        return
    if ask(f"\nAbrir Pull Request {branch} → {base} no GitHub? [s/N] ").lower() not in {"s", "sim", "y", "yes"}:
        return
    if shutil.which("gh"):
        r = subprocess.run(["gh", "pr", "create", "--base", base, "--head", branch,
                            "--title", s.subject, "--body", s.body])
        if r.returncode == 0:
            if s.type == "hotfix" and env.develop:
                print(c(f"Lembrete gitflow: depois do merge em {base}, faça merge também em {env.develop}.", "33"))
            return
        print("gh falhou; abrindo pelo navegador.")
    owner, repo = env.gh
    url = (f"https://github.com/{owner}/{repo}/compare/{quote(base, safe='/')}...{quote(branch, safe='/')}"
           f"?expand=1&title={quote(s.subject)}")
    print(f"PR: {url}")
    webbrowser.open(url)
    if s.type == "hotfix" and env.develop:
        print(c(f"Lembrete gitflow: depois do merge em {base}, faça merge também em {env.develop}.", "33"))


def choose_start(a: Analysis, ref: str) -> Optional[str]:
    """Decide como criar a branch nova quando há mudanças locais.
    Devolve 'switch' (seguro), 'head', 'stash' ou None (cancelar)."""
    if not has_commits():
        return "switch"
    moved = set(git("diff", "--name-only", "HEAD", ref, check=False).split("\n"))
    mine = {ch.path for ch in a.changes} | {ch.old for ch in a.changes if ch.old}
    clash = sorted(p for p in (mine & moved) if p)
    if not clash:
        return "switch"
    print(c(f"\n⚠ {len(clash)} arquivo(s) alterado(s) por você também diferem entre "
            f"'{a.branch or 'HEAD'}' e '{ref}'; o git não troca de branch assim:", "1;33"))
    for p in clash[:8]:
        print(f"   - {p}")
    if len(clash) > 8:
        print(f"   ... +{len(clash) - 8}")
    items: List[MenuItem] = [
        (None, f"Criar a partir do HEAD atual ({a.branch or 'detached'}) - leva os commits dele junto"),
        (None, f"Guardar no stash, criar a partir de {ref} e reaplicar (pode dar conflito)"),
        (None, "Cancelar"),
    ]
    i = pick_from(items, 0)
    return {0: "head", 1: "stash"}.get(i) if i is not None else None


def execute(a: Analysis, s: Suggestion, env: Env, new_branch: bool, push: bool) -> bool:
    branch = a.branch
    cmds: List[List[str]] = []
    if new_branch:
        branch = s.branch
        n = 2
        while branch in env.local:
            branch = f"{s.branch}-{n}"
            n += 1
        cmd = ["git", "switch", "-c", branch]
        use_stash = False
        if s.base:
            ref, used_remote = resolve_ref(env, s.base)
            if ref and ref != a.branch:
                mode = choose_start(a, ref)
                if mode is None:
                    print("Cancelado.")
                    return False
                if mode != "head":
                    cmd += ["--no-track", ref]
                    use_stash = mode == "stash"
                    if used_remote:
                        print(c(f"Usando {ref} (mais recente que o '{s.base}' local).", "90"))
            elif not ref:
                print(c(f"Base '{s.base}' não existe; a branch sairá do HEAD atual.", "33"))
        if use_stash:
            cmds.append(["git", "stash", "push", "-u", "-m", "git_assist: antes de trocar de base"])
        cmds.append(cmd)
        if use_stash:
            cmds.append(["git", "stash", "pop"])
    elif not branch:
        print(c("Você está em detached HEAD; use as opções de branch nova.", "31"))
        return False
    elif branch in env.protected:
        print(c(f"⚠ Você vai commitar DIRETO em '{branch}' (fora do fluxo gitflow).", "1;33"))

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

    if push:
        if not env.remote:
            print(c("Este repositório não tem remoto (git remote add origin <url>).", "31"))
            return False
        cmds.append(["git", "push", "-u", env.remote, branch])

    if not run_plan(cmds):
        if any(x[:2] == ["git", "stash"] for x in cmds):
            print(c("Se o 'stash pop' falhou, suas mudanças continuam guardadas: veja 'git stash list', "
                    "resolva com 'git status' e recupere com 'git stash pop'.", "33"))
        return False
    print(c("\nPronto!", "1;32"))
    if push and branch:
        offer_pr(env, branch, s)
    return True


def rename_current(a: Analysis, s: Suggestion, env: Env) -> bool:
    cur = a.branch
    if not cur:
        print(c("Detached HEAD: não há branch para renomear.", "31"))
        return False
    if cur in env.protected:
        print(c(f"'{cur}' é branch principal do gitflow; não vou renomear.", "31"))
        return False
    new = ask(f"Novo nome para '{cur}' [{s.branch}]: ") or s.branch
    new = new.replace(" ", "-")
    if new == cur:
        print("Mesmo nome; nada a fazer.")
        return False
    if not valid_branch(new):
        print(c(f"'{new}' não é um nome de branch válido.", "31"))
        return False
    if new in env.local:
        print(c(f"Já existe uma branch '{new}'.", "31"))
        return False
    cmds = [["git", "branch", "-m", cur, new]]
    up = git("rev-parse", "--abbrev-ref", "--symbolic-full-name", f"{cur}@{{upstream}}", check=False).strip()
    if up and "/" in up:
        remote, rbranch = up.split("/", 1)
        print(c(f"\n'{cur}' está publicada em {up}.", "33"))
        print(c("Renomear no remoto apaga a branch antiga lá e fecha PRs abertos dela.", "33"))
        if ask("Renomear também no remoto? [s/N] ").lower() in {"s", "sim", "y", "yes"}:
            cmds.append(["git", "push", remote, "-u", new])
            cmds.append(["git", "push", remote, "--delete", rbranch])
    return run_plan(cmds)


def show_diff(a: Analysis) -> bool:
    base = base_ref()
    subprocess.run(["git", "diff", base, "--stat"])
    subprocess.run(["git", "diff", base])
    untracked = [ch.path for ch in a.changes if ch.untracked]
    if untracked:
        print("\nArquivos novos (não rastreados):")
        for p in untracked:
            print(f"  ? {p}")
        return True
    return False


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def main() -> None:
    ap = argparse.ArgumentParser(description="Analisa mudanças do git (gitflow/GitHub) e ajuda a commitar/subir.")
    ap.add_argument("path", nargs="?", default=".", help="diretório dentro do repositório")
    ap.add_argument("--lang", choices=["pt", "en"], default="pt", help="idioma da mensagem de commit")
    ap.add_argument("--main", dest="main_branch", help="nome da branch de produção (padrão: main/master)")
    ap.add_argument("--develop", dest="develop_branch", help="nome da branch de integração (padrão: develop)")
    args = ap.parse_args()

    if os.name == "nt":
        os.system("")  # habilita sequências ANSI no terminal do Windows

    root = find_root(args.path)
    os.chdir(root)

    def fresh():
        env = build_env(root, args.main_branch, args.develop_branch)
        a = analyze(root)
        if not a:
            return env, None, None, None
        s = build_suggestion(a, env, a.detected, args.lang)
        return env, a, s, detect_parent(env, a.branch)

    try:
        env, a, s, parent = fresh()
    except GitError as e:
        sys.exit(f"Erro do git: {e}")
    if not a or not s:
        print("Nada mudou desde o último commit. 👌")
        return

    cursor: Optional[int] = None
    pause = False
    while True:
        if pause:
            ask("\nEnter para continuar...")
            pause = False
        if INTERACTIVE:
            sys.stdout.write("\033[2J\033[H")
        show(a, s, env, parent, args.lang)

        on_topic = bool(a.branch) and a.branch not in env.protected
        base_lbl = s.base or "HEAD atual"
        items: List[MenuItem] = [
            ("1", f"Commit em branch NOVA (a partir de {base_lbl})"),
            ("2", "Commit em branch NOVA + push   ← SUBIR TUDO pro remoto"),
            ("3", f"Commit na branch atual ({a.branch or 'detached'})"),
            ("4", "Commit na branch atual + push  ← SUBIR TUDO pro remoto"),
            ("t", "Trocar tipo (feat/fix/hotfix/refactor...)"),
            ("m", "Editar mensagem de commit"),
            ("b", "Editar nome da branch SUGERIDA"),
            ("s", f"Trocar branch base da nova branch (hoje: {base_lbl})"),
            ("n", "Renomear a branch ATUAL"),
            ("d", "Ver diff"),
            ("f", "git fetch (atualizar remoto)"),
            ("r", "Reanalisar"),
            ("q", "Sair"),
        ]
        if cursor is None:
            cursor = 2 if on_topic else 0
        idx = select_menu(items, cursor)
        key = "q" if idx is None else items[idx][0]
        if idx is not None:
            cursor = idx

        if key == "q":
            return
        elif key in {"1", "2", "3", "4"}:
            if execute(a, s, env, new_branch=key in {"1", "2"}, push=key in {"2", "4"}):
                return
            pause = True
        elif key == "t":
            ty = choose_type(args.lang, s.type)
            if ty:
                s = build_suggestion(a, env, ty, args.lang)
        elif key == "m":
            new = ask(f"Nova mensagem [{s.subject}]: ")
            if new:
                s.subject = new
            if s.body and ask("Manter a lista de arquivos no corpo? [S/n] ").lower() in {"n", "nao", "não"}:
                s.body = ""
        elif key == "b":
            new = ask(f"Nova branch [{s.branch}]: ").replace(" ", "-")
            if new and valid_branch(new):
                s.branch = new
            elif new:
                print(c("Nome inválido para branch.", "31"))
                pause = True
        elif key == "s":
            changed, base = choose_base(env, s.base)
            if changed:
                s.base = base
        elif key == "n":
            if rename_current(a, s, env):
                env, a, s, parent = fresh()
                if not a or not s:
                    return
            pause = True
        elif key == "d":
            pause = show_diff(a)
        elif key == "f":
            if env.remote:
                subprocess.run(["git", "fetch", "--prune", env.remote])
            else:
                print("Sem remoto configurado.")
            env, a, s, parent = fresh()
            if not a or not s:
                return
            pause = True
        elif key == "r":
            env, a, s, parent = fresh()
            if not a or not s:
                print("Nada mudou desde o último commit.")
                return


if __name__ == "__main__":
    main()