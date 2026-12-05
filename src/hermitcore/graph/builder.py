"""Global dependency multigraph construction, cycle detection, and consumer impact calculation."""

from __future__ import annotations

import logging
from collections import deque
from pathlib import Path

from hermitcore.config import AuditConfig
from hermitcore.models.audit import AuditResult, UnresolvedReference
from hermitcore.models.dependency import DependencyEdge, GraphNode, ImpactSummary
from hermitcore.models.project import Project
from hermitcore.platform.windows.constants import STANDARD_WINDOWS_SDK_LIBS
from hermitcore.rules import LoadedCatalog
from hermitcore.util.safe_paths import canonical_key, stable_id_from_path


def _declared_project_arch(proj: Project) -> str:
    plats = {p.lower() for p in proj.platforms}
    has_x86 = bool(plats & {"win32", "x86"})
    has_x64 = bool(plats & {"x64", "amd64"})
    if has_x86 and has_x64:
        return "both"
    if has_x86:
        return "x86"
    if has_x64:
        return "x64"
    return "unknown"


def ensure_binary_graph_node(
    nodes_by_id: dict[str, GraphNode],
    bin_path: Path,
    arch: str = "unknown",
) -> str:
    ext = bin_path.suffix.lower()
    ntype = (
        "binary_dll"
        if ext == ".dll"
        else "binary_exe"
        if ext == ".exe"
        else "binary_ocx"
        if ext == ".ocx"
        else "binary_lib"
    )
    nid = stable_id_from_path("bin", bin_path)
    if nid not in nodes_by_id:
        nodes_by_id[nid] = GraphNode(
            id=nid,
            label=bin_path.name,
            node_type=ntype,
            path=str(bin_path),
            architecture=arch,
        )
    elif arch not in ("", "unknown") and nodes_by_id[nid].architecture == "unknown":
        nodes_by_id[nid].architecture = arch
    return nid


def run_graph_stage(
    root: Path,
    authorized_roots: list[Path],
    config: AuditConfig,
    catalog: LoadedCatalog,
    result: AuditResult,
    logger: logging.Logger,
    os_system_libs: frozenset[str] = STANDARD_WINDOWS_SDK_LIBS,
) -> None:
    """Construct initial global multigraph from solutions, projects, build deps, and linker settings."""
    del root, authorized_roots, config, catalog
    nodes_by_id: dict[str, GraphNode] = {}
    edges: list[DependencyEdge] = []

    proj_by_id: dict[str, Project] = {p.id: p for p in result.projects}
    guid_to_projs: dict[str, list[Project]] = {}
    target_stem_to_projs: dict[str, list[Project]] = {}

    for proj in result.projects:
        nodes_by_id[proj.id] = GraphNode(
            id=proj.id,
            label=proj.name,
            node_type="project",
            path=proj.path,
            architecture=_declared_project_arch(proj),
            metadata={"format": proj.project_format, "type": proj.project_type},
        )
        if proj.project_guid:
            guid_to_projs.setdefault(proj.project_guid.upper(), []).append(proj)
        if proj.project_type in ("StaticLibrary", "DynamicLibrary") or any(
            c.configuration_type in ("StaticLibrary", "DynamicLibrary")
            for c in proj.configurations.values()
        ):
            target_stem_to_projs.setdefault(proj.name.lower(), []).append(proj)
            for cd in proj.configurations.values():
                if cd.target_name:
                    lstem = cd.target_name.lower()
                    if proj not in target_stem_to_projs.setdefault(lstem, []):
                        target_stem_to_projs[lstem].append(proj)

    def _add_edge(
        source_id: str,
        edge_type: str,
        evidence_path: str,
        resolution_status: str,
        confidence: str,
        target_id: str | None = None,
        unresolved_target: str | None = None,
        line_start: int | None = None,
        line_end: int | None = None,
        context: str = "",
        notes: str = "",
    ) -> None:
        eid = f"E-{len(edges) + 1:05d}"
        edges.append(
            DependencyEdge(
                edge_id=eid,
                source_id=source_id,
                target_id=target_id,
                unresolved_target=unresolved_target,
                edge_type=edge_type,
                evidence_path=evidence_path,
                line_start=line_start,
                line_end=line_end,
                resolution_status=resolution_status,
                confidence=confidence,
                context=context,
                notes=notes,
            )
        )

    # 1. Solution containment and solution-level ProjectDependencies
    for sol in result.solutions:
        nodes_by_id[sol.id] = GraphNode(
            id=sol.id,
            label=sol.name,
            node_type="solution",
            path=sol.path,
            architecture="n/a",
            metadata={"format_version": sol.format_version},
        )
        sln_guid_map: dict[str, str] = {}
        for pref in sol.projects:
            if pref.entry_kind == "solution_folder":
                continue
            if pref.project_id:
                sln_guid_map[pref.project_guid.upper()] = pref.project_id
                res_stat = "external" if pref.resolution_status == "external_authorized" else "resolved"
                _add_edge(
                    source_id=sol.id,
                    target_id=pref.project_id,
                    edge_type="solution_contains",
                    evidence_path=sol.path,
                    line_start=pref.line_start,
                    line_end=pref.line_end,
                    resolution_status=res_stat,
                    confidence="high",
                    context=sol.name,
                )
            else:
                res_stat = "external" if pref.resolution_status == "external_unauthorized" else "unresolved"
                _add_edge(
                    source_id=sol.id,
                    unresolved_target=pref.raw_path,
                    edge_type="solution_contains",
                    evidence_path=sol.path,
                    line_start=pref.line_start,
                    line_end=pref.line_end,
                    resolution_status=res_stat,
                    confidence="high",
                    context=sol.name,
                )

        # Second pass on solution projects for ProjectSection(ProjectDependencies)
        for pref in sol.projects:
            if not pref.project_id or not pref.solution_dependencies:
                continue
            for dep_guid in pref.solution_dependencies:
                dg = dep_guid.upper()
                if dg in sln_guid_map:
                    _add_edge(
                        source_id=pref.project_id,
                        target_id=sln_guid_map[dg],
                        edge_type="build_dependency",
                        evidence_path=sol.path,
                        line_start=pref.line_start,
                        line_end=pref.line_end,
                        resolution_status="resolved",
                        confidence="high",
                        context=sol.name,
                    )
                else:
                    global_cands = guid_to_projs.get(dg, [])
                    if len(global_cands) == 1:
                        _add_edge(
                            source_id=pref.project_id,
                            target_id=global_cands[0].id,
                            edge_type="build_dependency",
                            evidence_path=sol.path,
                            line_start=pref.line_start,
                            line_end=pref.line_end,
                            resolution_status="resolved",
                            confidence="medium",
                            context=sol.name,
                            notes="Resolved via global GUID outside current .sln",
                        )
                    elif len(global_cands) > 1:
                        _add_edge(
                            source_id=pref.project_id,
                            unresolved_target=dg,
                            edge_type="build_dependency",
                            evidence_path=sol.path,
                            line_start=pref.line_start,
                            line_end=pref.line_end,
                            resolution_status="ambiguous",
                            confidence="low",
                            context=sol.name,
                            notes="Multiple distinct projects share this GUID",
                        )
                    else:
                        _add_edge(
                            source_id=pref.project_id,
                            unresolved_target=dg,
                            edge_type="build_dependency",
                            evidence_path=sol.path,
                            line_start=pref.line_start,
                            line_end=pref.line_end,
                            resolution_status="unresolved",
                            confidence="medium",
                            context=sol.name,
                        )
                        result.unresolved_references.append(
                            UnresolvedReference(
                                source_id=pref.project_id,
                                source_path=sol.path,
                                reference_type="solution_build_dependency",
                                raw_reference=dg,
                                context=f"{sol.name} -> {pref.name}",
                                line_number=pref.line_start,
                                possible_causes="GUID referenced in ProjectDependencies not present in solution or workspace.",
                            )
                        )

    # 2. Project-level ProjectReferences and Linker AdditionalDependencies
    for proj in result.projects:
        for pr in proj.project_references:
            if pr.target_project_id and pr.target_project_id in proj_by_id:
                _add_edge(
                    source_id=proj.id,
                    target_id=pr.target_project_id,
                    edge_type="project_reference",
                    evidence_path=proj.path,
                    line_start=pr.line_number,
                    line_end=pr.line_number,
                    resolution_status="resolved",
                    confidence="high",
                )
            elif pr.resolution_status == "ambiguous":
                _add_edge(
                    source_id=proj.id,
                    unresolved_target=pr.raw_path or pr.referenced_guid,
                    edge_type="project_reference",
                    evidence_path=proj.path,
                    line_start=pr.line_number,
                    line_end=pr.line_number,
                    resolution_status="ambiguous",
                    confidence="low",
                )
            else:
                _add_edge(
                    source_id=proj.id,
                    unresolved_target=pr.raw_path or pr.referenced_guid or "unknown_ref",
                    edge_type="project_reference",
                    evidence_path=proj.path,
                    line_start=pr.line_number,
                    line_end=pr.line_number,
                    resolution_status=(
                        "external" if pr.resolution_status == "external_unauthorized" else "unresolved"
                    ),
                    confidence="medium",
                )
                result.unresolved_references.append(
                    UnresolvedReference(
                        source_id=proj.id,
                        source_path=proj.path,
                        reference_type="project_reference",
                        raw_reference=pr.raw_path or pr.referenced_guid,
                        context=proj.name,
                        line_number=pr.line_number,
                        possible_causes=f"Project reference status: {pr.resolution_status}",
                    )
                )

        # Link dependencies per configuration
        for cfg_name, cd in proj.configurations.items():
            cfg_line = int(cd.raw_properties.get("_line", "1")) if "_line" in cd.raw_properties else None
            for dep_rv in cd.link_dependencies:
                raw_dep = dep_rv.raw.strip()
                if not raw_dep or raw_dep.startswith("cmake_package:"):
                    continue
                dep_filename = Path(raw_dep.replace("\\", "/")).name.lower()
                if dep_filename in os_system_libs:
                    sink = result.windows_api_summary.setdefault("WinSDK_Link_Libs", [])
                    if dep_filename not in sink:
                        sink.append(dep_filename)
                    continue

                if dep_rv.status in ("resolved", "external_authorized") and dep_rv.resolved:
                    bpath = Path(dep_rv.resolved)
                    bnid = ensure_binary_graph_node(nodes_by_id, bpath)
                    _add_edge(
                        source_id=proj.id,
                        target_id=bnid,
                        edge_type="link_library",
                        evidence_path=proj.path,
                        line_start=cfg_line,
                        line_end=cfg_line,
                        resolution_status="external" if dep_rv.status == "external_authorized" else "resolved",
                        confidence="high",
                        context=cfg_name,
                    )
                    # Also infer relation to workspace library project if stem matches uniquely
                    stem = bpath.stem.lower()
                    cands = [p for p in target_stem_to_projs.get(stem, []) if p.id != proj.id]
                    if len(cands) == 1:
                        _add_edge(
                            source_id=proj.id,
                            target_id=cands[0].id,
                            edge_type="inferred",
                            evidence_path=proj.path,
                            line_start=cfg_line,
                            line_end=cfg_line,
                            resolution_status="resolved",
                            confidence="medium",
                            context=cfg_name,
                            notes=f"Inferred from linked library '{bpath.name}' matching project '{cands[0].name}'",
                        )
                else:
                    # Check if stem matches a workspace static/dynamic library project built at compile time
                    stem = Path(dep_filename).stem.lower()
                    # Strip common debug 'd' suffix only as secondary inferred check if exact stem not found
                    exact_cands = [p for p in target_stem_to_projs.get(stem, []) if p.id != proj.id]
                    if len(exact_cands) == 1:
                        _add_edge(
                            source_id=proj.id,
                            target_id=exact_cands[0].id,
                            edge_type="link_library",
                            evidence_path=proj.path,
                            line_start=cfg_line,
                            line_end=cfg_line,
                            resolution_status="resolved",
                            confidence="medium",
                            context=cfg_name,
                            notes=f"Matched workspace library project '{exact_cands[0].name}' by output name '{raw_dep}'",
                        )
                    elif len(exact_cands) > 1:
                        _add_edge(
                            source_id=proj.id,
                            unresolved_target=raw_dep,
                            edge_type="link_library",
                            evidence_path=proj.path,
                            line_start=cfg_line,
                            line_end=cfg_line,
                            resolution_status="ambiguous",
                            confidence="low",
                            context=cfg_name,
                            notes="Multiple workspace projects match library target stem",
                        )
                    else:
                        res_status = (
                            "external"
                            if dep_rv.status == "external_unauthorized"
                            else "unresolved"
                        )
                        _add_edge(
                            source_id=proj.id,
                            unresolved_target=raw_dep,
                            edge_type="link_library",
                            evidence_path=proj.path,
                            line_start=cfg_line,
                            line_end=cfg_line,
                            resolution_status=res_status,
                            confidence="medium",
                            context=cfg_name,
                            notes=dep_rv.notes,
                        )
                        result.unresolved_references.append(
                            UnresolvedReference(
                                source_id=proj.id,
                                source_path=proj.path,
                                reference_type="link_library",
                                raw_reference=raw_dep,
                                context=f"{proj.name} [{cfg_name}]",
                                line_number=cfg_line,
                                possible_causes=dep_rv.notes or f"Status: {dep_rv.status}",
                            )
                        )

    result.graph_nodes = list(nodes_by_id.values())
    result.dependency_edges = edges
    recompute_graph_metrics_and_impact(result)
    logger.info(
        "Graph stage completed: %d nodes, %d edges, %d project cycles",
        len(result.graph_nodes),
        len(result.dependency_edges),
        len(result.graph_cycles),
    )


def recompute_graph_metrics_and_impact(result: AuditResult) -> None:
    """Compute dependency cycles and consumer impact breakdown (direct, transitive, co-located, presumed)."""
    node_labels: dict[str, str] = {n.id: n.label for n in result.graph_nodes}
    proj_ids: set[str] = {p.id for p in result.projects}
    proj_by_id: dict[str, Project] = {p.id: p for p in result.projects}

    # Reverse adjacency for confirmed/strong dependencies: target -> set of direct consumers
    strong_edge_types = {
        "project_reference",
        "build_dependency",
        "link_library",
        "include",
        "imports_dll",
        "runtime_load",
    }
    rev_strong: dict[str, set[str]] = {n.id: set() for n in result.graph_nodes}
    rev_inferred: dict[str, set[str]] = {n.id: set() for n in result.graph_nodes}
    fwd_proj_adj: dict[str, set[str]] = {pid: set() for pid in proj_ids}

    for edge in result.dependency_edges:
        if not edge.target_id:
            continue
        if edge.source_id == edge.target_id:
            continue
        if edge.edge_type in strong_edge_types:
            rev_strong.setdefault(edge.target_id, set()).add(edge.source_id)
            if edge.source_id in proj_ids and edge.target_id in proj_ids:
                fwd_proj_adj[edge.source_id].add(edge.target_id)
        elif edge.edge_type == "inferred":
            rev_inferred.setdefault(edge.target_id, set()).add(edge.source_id)

    # Co-located projects per solution
    sol_members: dict[str, set[str]] = {}
    for sol in result.solutions:
        members = {pref.project_id for pref in sol.projects if pref.project_id}
        sol_members[sol.id] = members

    impact_map: dict[str, ImpactSummary] = {}
    for node in result.graph_nodes:
        if node.node_type == "solution":
            continue
        nid = node.id
        direct = sorted(rev_strong.get(nid, set()))

        # BFS for transitive consumers
        visited: set[str] = set(direct)
        queue: deque[str] = deque(direct)
        while queue:
            curr = queue.popleft()
            for nxt in rev_strong.get(curr, set()):
                if nxt != nid and nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)
        transitive_only = sorted(visited - set(direct))

        # Co-located in same solution without direct or transitive dependency
        colocated: set[str] = set()
        if nid in proj_by_id:
            for u in proj_by_id[nid].solutions_using_it:
                for peer_id in sol_members.get(u.solution_id, set()):
                    if peer_id != nid and peer_id not in visited:
                        colocated.add(peer_id)

        presumed = sorted(rev_inferred.get(nid, set()) - visited)

        # Affected solutions across self + all consumers
        affected_sols: set[str] = set()
        for pid in ({nid} | visited) & proj_ids:
            for u in proj_by_id[pid].solutions_using_it:
                affected_sols.add(u.solution_name)

        impact_map[nid] = ImpactSummary(
            node_id=nid,
            direct_consumers=[node_labels.get(x, x) for x in direct],
            transitive_consumers=[node_labels.get(x, x) for x in transitive_only],
            colocated_in_solutions=[node_labels.get(x, x) for x in sorted(colocated)],
            presumed_consumers=[node_labels.get(x, x) for x in presumed],
            solutions_affected=sorted(affected_sols),
        )

    result.impact_by_node = impact_map
    result.graph_cycles = find_directed_cycles(fwd_proj_adj, node_labels)


def find_directed_cycles(
    adj: dict[str, set[str]],
    labels: dict[str, str] | None = None,
    max_cycles: int = 50,
) -> list[list[str]]:
    """Detect directed cycles deterministically using Tarjan SCC + bounded cycle extraction."""
    index = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    cycles: list[list[str]] = []

    def strongconnect(v: str) -> None:
        nonlocal index
        indices[v] = index
        lowlink[v] = index
        index += 1
        stack.append(v)
        on_stack.add(v)

        for w in sorted(adj.get(v, set())):
            if w not in indices:
                strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])

        if lowlink[v] == indices[v]:
            scc: list[str] = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                scc.append(w)
                if w == v:
                    break
            if len(scc) > 1 and len(cycles) < max_cycles:
                scc_set = set(scc)
                start = min(scc)
                path = _extract_one_cycle(start, scc_set, adj)
                if path:
                    cycles.append([labels.get(n, n) if labels else n for n in path])

    for node in sorted(adj.keys()):
        if node not in indices:
            strongconnect(node)

    return cycles


def _extract_one_cycle(start: str, allowed: set[str], adj: dict[str, set[str]]) -> list[str]:
    visited: set[str] = set()
    parent: dict[str, str] = {}
    queue: deque[str] = deque([start])
    visited.add(start)
    while queue:
        u = queue.popleft()
        for v in sorted(adj.get(u, set())):
            if v not in allowed:
                continue
            if v == start:
                # Reconstruct start -> ... -> u -> start
                chain = [u]
                curr = u
                while curr != start and curr in parent:
                    curr = parent[curr]
                    chain.append(curr)
                chain.reverse()
                chain.append(start)
                return chain
            if v not in visited:
                visited.add(v)
                parent[v] = u
                queue.append(v)
    return [start, start]
