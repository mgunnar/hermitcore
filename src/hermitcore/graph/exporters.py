"""Graphviz DOT and Mermaid exporters for the global dependency multigraph."""

from __future__ import annotations

from pathlib import Path

from hermitcore.models.audit import AuditResult
from hermitcore.util.safe_paths import atomic_write_text

_DOT_SHAPES = {
    "solution": "folder",
    "project": "box",
    "binary_dll": "component",
    "binary_lib": "cylinder",
    "binary_exe": "octagon",
    "binary_ocx": "component",
    "third_party": "hexagon",
    "unresolved": "diamond",
}


def _escape_dot(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def _sanitize_mmd_id(raw_id: str) -> str:
    cleaned = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in raw_id)
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"n_{cleaned}"
    return cleaned


def render_dot(result: AuditResult) -> str:
    lines = [
        "digraph LegacyCppDependencyGraph {",
        '  rankdir="LR";',
        '  node [fontname="Segoe UI", fontsize=10];',
        '  edge [fontname="Segoe UI", fontsize=9];',
    ]
    for node in result.graph_nodes:
        shape = _DOT_SHAPES.get(node.node_type, "ellipse")
        arch_suffix = (
            f" [{node.architecture}]"
            if node.architecture not in ("", "unknown", "n/a")
            else ""
        )
        label = _escape_dot(f"{node.label}{arch_suffix}")
        lines.append(f'  "{_escape_dot(node.id)}" [label="{label}", shape={shape}];')

    # Exclude file-level #include clutter unless cross-project/unresolved, keeping graph navigable
    seen_pairs: set[tuple[str, str, str]] = set()
    for edge in result.dependency_edges:
        target = edge.target_id or f"unresolved::{edge.unresolved_target}"
        if edge.edge_type == "include" and edge.target_id and edge.target_id == edge.source_id:
            continue
        key = (edge.source_id, target, edge.edge_type)
        if key in seen_pairs:
            continue
        seen_pairs.add(key)
        if not edge.target_id:
            lines.append(
                f'  "{_escape_dot(target)}" [label="{_escape_dot(edge.unresolved_target or "unresolved")}", shape=diamond, style=dashed];'
            )
        style = "dashed" if edge.resolution_status != "resolved" or edge.confidence == "low" else "solid"
        lines.append(
            f'  "{_escape_dot(edge.source_id)}" -> "{_escape_dot(target)}" '
            f'[label="{_escape_dot(edge.edge_type)}", style={style}];'
        )

    lines.append("}")
    return "\n".join(lines) + "\n"


def render_mermaid(result: AuditResult, max_edges: int = 250) -> str:
    lines = ["flowchart LR"]
    if not result.graph_nodes and not result.dependency_edges:
        lines.append('  empty["No solutions or projects discovered"]')
        return "\n".join(lines) + "\n"

    for node in result.graph_nodes[:200]:
        nid = _sanitize_mmd_id(node.id)
        safe_label = node.label.replace('"', "'").replace("\n", " ")
        arch = f" ({node.architecture})" if node.architecture not in ("", "unknown", "n/a") else ""
        lines.append(f'  {nid}["{safe_label}{arch}"]')

    emitted = 0
    seen: set[tuple[str, str, str]] = set()
    for edge in result.dependency_edges:
        if emitted >= max_edges:
            break
        target_raw = edge.target_id or f"unresolved_{edge.unresolved_target}"
        if edge.edge_type == "include" and edge.target_id == edge.source_id:
            continue
        key = (edge.source_id, target_raw, edge.edge_type)
        if key in seen:
            continue
        seen.add(key)
        src_id = _sanitize_mmd_id(edge.source_id)
        tgt_id = _sanitize_mmd_id(target_raw)
        if not edge.target_id:
            unres_lbl = (edge.unresolved_target or "unresolved").replace('"', "'")
            lines.append(f'  {tgt_id}["? {unres_lbl}"]')
        arrow = "-.->" if edge.resolution_status != "resolved" else "-->"
        lines.append(f'  {src_id} {arrow}|"{edge.edge_type}"| {tgt_id}')
        emitted += 1

    return "\n".join(lines) + "\n"


def write_graph_exports(
    run_dir: Path,
    audited_roots: list[Path],
    result: AuditResult,
) -> None:
    atomic_write_text(run_dir, "graph/dependency_graph.dot", render_dot(result), audited_roots)
    atomic_write_text(run_dir, "graph/dependency_graph.mmd", render_mermaid(result), audited_roots)
