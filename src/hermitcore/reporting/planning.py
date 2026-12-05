"""Phased migration roadmap and unresolved-questions synthesizer driven by observed audit data + hour estimates."""

from __future__ import annotations

from hermitcore.analyzers.effort import format_hours_breakdown, format_hours_range, sum_findings_hours
from hermitcore.config import AuditConfig
from hermitcore.models.audit import AuditResult, RoadmapTask, UnresolvedQuestion


def _scaled_hours(
    base_min: float,
    base_max: float,
    finding_min: float = 0.0,
    finding_max: float = 0.0,
    *,
    factor: float = 0.75,
    cap_max: float = 240.0,
) -> tuple[float, float]:
    """Combine modest phase overhead with finding-derived hours without inflating small projects."""
    raw_lo = min(cap_max, base_min + finding_min * factor)
    raw_hi = min(cap_max, max(raw_lo * 1.35, base_max + finding_max * factor))
    if raw_hi < 4.0:
        lo = round(max(0.5, raw_lo * 2.0) / 2.0, 1)
        hi = round(max(lo + 0.5, raw_hi * 2.0) / 2.0, 1)
        return (lo, hi)
    lo = float(max(1, round(raw_lo)))
    hi = float(max(int(lo) + 1, round(raw_hi)))
    return (lo, hi)


def _breakdown_text(lo: float, hi: float) -> str:
    return format_hours_breakdown(lo, hi)


def synthesize_roadmap_and_questions(config: AuditConfig, result: AuditResult) -> None:
    """Populate `result.roadmap_tasks` (each with explicit min/max hours) and `result.unresolved_questions`."""
    del config
    if result.roadmap_tasks and result.unresolved_questions:
        return

    proj_names = [p.name for p in result.projects]
    sol_names = [s.name for s in result.solutions]
    shared_projects = [p.name for p in result.projects if len(p.solutions_using_it) > 1]
    vcproj_projects = [p.name for p in result.projects if p.project_format == "vcproj"]
    x86_blocked = [
        r.project_name
        for r in result.arch_compatibility_matrix
        if r.static_result in ("blocked_by_x86_dependency", "likely_blocked")
    ]

    build_findings = [f for f in result.findings if f.category in ("build_configuration", "inventory_identity")]
    third_party_findings = [f for f in result.findings if f.category in ("third_party_boost", "third_party_codejock")]
    qt_findings = [f for f in result.findings if f.category == "third_party_qt"]
    cpp_findings = [f for f in result.findings if f.category in ("cpp_compatibility", "c_compatibility", "c_modernization")]
    misra_findings = [f for f in result.findings if f.category == "compliance_misra_iso"]
    ada_findings = [f for f in result.findings if f.category in ("ada_upgrade", "ada_to_cpp")]
    x64_findings = [f for f in result.findings if f.category in ("x64_portability", "binary_x64")]

    # Compute calibrated, data-driven hour ranges per task (proportional to actual findings & scope)
    proj_cnt = max(1, len(proj_names))
    t0_lo, t0_hi = _scaled_hours(1.0, 2.0, proj_cnt * 0.15, proj_cnt * 0.35, factor=1.0, cap_max=16.0)
    t1_lo, t1_hi = _scaled_hours(
        1.0,
        2.0,
        len(result.unresolved_references) * 0.20 + len(shared_projects) * 0.75,
        len(result.unresolved_references) * 0.45 + len(shared_projects) * 1.5,
        factor=1.0,
        cap_max=32.0,
    )
    b_lo, b_hi = sum_findings_hours(build_findings)
    t2_lo, t2_hi = _scaled_hours(
        max(1.0, len(vcproj_projects) * 0.75),
        max(2.5, len(vcproj_projects) * 2.0),
        b_lo,
        b_hi,
        factor=0.65,
        cap_max=120.0,
    )
    tp_lo, tp_hi = sum_findings_hours(third_party_findings)
    has_tp = bool(result.boost_components or result.codejock_usage.detected or third_party_findings)
    t3_lo, t3_hi = _scaled_hours(
        3.0 if has_tp else 0.5,
        6.0 if has_tp else 1.5,
        tp_lo,
        tp_hi,
        factor=0.80,
        cap_max=180.0,
    )
    c_lo, c_hi = sum_findings_hours(cpp_findings)
    t4_lo, t4_hi = _scaled_hours(1.0 if cpp_findings else 0.5, 2.5 if cpp_findings else 1.5, c_lo, c_hi, factor=0.85, cap_max=180.0)
    x_lo, x_hi = sum_findings_hours(x64_findings)
    has_x64_work = bool(x64_findings or x86_blocked)
    t5_lo, t5_hi = _scaled_hours(
        2.0 if has_x64_work else 0.5,
        5.0 if has_x64_work else 1.5,
        x_lo,
        x_hi,
        factor=0.80,
        cap_max=180.0,
    )
    t6_lo, t6_hi = _scaled_hours(
        2.0,
        4.0,
        proj_cnt * 0.50,
        proj_cnt * 1.25,
        factor=1.0,
        cap_max=80.0,
    )

    tasks: list[RoadmapTask] = [
        RoadmapTask(
            task_id="TASK-00-01",
            phase=0,
            phase_name="Fase 0 — Preservação e baseline",
            title="Congelar baseline atual e criar branch/cópia isolada de migração",
            objective="Garantir reprodutibilidade do estado atual antes de qualquer conversão de projeto ou alteração de código.",
            origin_evidence=[
                f"Ecossistema auditado com {len(sol_names)} solução(ões) e {len(proj_names)} projeto(s) único(s)."
            ],
            affected_projects=proj_names[:20],
            affected_solutions=sol_names[:20],
            affected_files=[],
            prerequisites=["Acesso somente leitura confirmado sobre a linha de base atual."],
            proposed_actions=[
                "Criar branch ou cópia dedicada de trabalho para experimentos no toolchain alvo.",
                "Catalogar instaladores/pacotes locais (SDKs, bibliotecas de terceiros e binários proprietários).",
                "Preservar binários de referência e resultados de testes/smoke tests conhecidos.",
            ],
            risk_and_impact="Baixo risco operacional; previne perda de referência comportamental.",
            completion_criteria=[
                "Repositório/branch de migração separado da árvore de produção.",
                "Checklist de instaladores e artefatos binários de baseline arquivado.",
            ],
            effort_estimate=format_hours_range(t0_lo, t0_hi, "Alta"),
            estimated_hours_min=t0_lo,
            estimated_hours_max=t0_hi,
            hours_breakdown=_breakdown_text(t0_lo, t0_hi),
            task_dependencies=[],
            deferrable=False,
            track="General",
        ),
        RoadmapTask(
            task_id="TASK-01-01",
            phase=1,
            phase_name="Fase 1 — Inventário e saneamento de referências",
            title="Revisar inventário deduplicado, referências não resolvidas e projetos compartilhados",
            objective="Confirmar identidade canônica dos projetos, eliminar conflitos de GUID/caminhos absolutos e localizar dependências ausentes.",
            origin_evidence=[
                f"Referências não resolvidas registradas: {len(result.unresolved_references)}.",
                f"Projetos compartilhados entre múltiplas soluções: {len(shared_projects)}.",
            ],
            affected_projects=shared_projects or proj_names[:15],
            affected_solutions=sol_names[:20],
            affected_files=[u.source_path for u in result.unresolved_references[:15]],
            prerequisites=["TASK-00-01"],
            proposed_actions=[
                "Conferir `inventory/projects.csv` e `inventory/unresolved_references.csv` com a equipe responsável.",
                "Corrigir GUIDs duplicados em projetos distintos na cópia de migração.",
                "Mapear variáveis de ambiente, SDKs externos e diretórios absolutos para property sheets padronizadas.",
            ],
            risk_and_impact="Evita que a atualização de um projeto compartilhado quebre soluções consumidoras não mapeadas.",
            completion_criteria=[
                "Todas as referências críticas de include/link localizadas ou justificadas.",
                "Mapa de projetos compartilhados validado pelos mantenedores.",
            ],
            effort_estimate=format_hours_range(t1_lo, t1_hi, "Média"),
            estimated_hours_min=t1_lo,
            estimated_hours_max=t1_hi,
            hours_breakdown=_breakdown_text(t1_lo, t1_hi),
            task_dependencies=["TASK-00-01"],
            deferrable=False,
            track="Track A",
        ),
        RoadmapTask(
            task_id="TASK-02-01",
            phase=2,
            phase_name="Fase 2 — Estabilizar toolchain e projetos no build alvo",
            title="Converter e uniformizar projetos de build em cópia de trabalho controlada",
            objective="Estabelecer compilação limpa no toolchain alvo (ex.: VS2022/v143, CMake ou GNAT) padronizando CRT, diretórios e configurações.",
            origin_evidence=[
                f"Projetos formato legado .vcproj detectados: {len(vcproj_projects)} | Findings de build: {len(build_findings)}.",
            ],
            affected_projects=vcproj_projects or proj_names[:20],
            affected_solutions=sol_names[:20],
            affected_files=[],
            prerequisites=["TASK-01-01"],
            proposed_actions=[
                "Converter projetos legados em cópia controlada seguindo ordem topológica das folhas para os executáveis.",
                "Preservar arquitetura inicial (Trilha A) para isolar mudanças de compilador das mudanças de 64 bits.",
                "Uniformizar `RuntimeLibrary` (/MD vs /MT), `IntermediateDirectory` exclusivo por projeto/configuração e PCH.",
            ],
            risk_and_impact="Alto impacto estrutural; desacopla migração de IDE/compilador da migração de arquitetura x64.",
            completion_criteria=[
                "Projetos abrem e compilam sem erros de configuração no toolchain alvo.",
                "Configurações Debug/Release consistentes em runtime, charset e diretórios intermediários.",
            ],
            effort_estimate=format_hours_range(t2_lo, t2_hi, "Média"),
            estimated_hours_min=t2_lo,
            estimated_hours_max=t2_hi,
            hours_breakdown=_breakdown_text(t2_lo, t2_hi),
            task_dependencies=["TASK-01-01"],
            deferrable=False,
            track="Track A",
        ),
        RoadmapTask(
            task_id="TASK-03-01",
            phase=3,
            phase_name="Fase 3 — Dependências de terceiros",
            title="Executar plano por componente para dependências externas e bibliotecas binárias",
            objective="Resolver acoplamento binário a toolsets legados (`vc80`) em bibliotecas compiladas e validar compatibilidade com o toolset alvo.",
            origin_evidence=[
                f"Componentes Boost identificados: {len(result.boost_components)} (status versão: {result.boost_version_status}).",
                f"Codejock detectado: {'sim' if result.codejock_usage.detected else 'não'} (compatibilidade: {result.codejock_usage.compatibility_status}).",
            ],
            affected_projects=sorted(
                {
                    *(p for c in result.boost_components for p in c.direct_projects),
                    *result.codejock_usage.direct_projects,
                }
            ),
            affected_solutions=sol_names[:20],
            affected_files=[],
            prerequisites=["TASK-02-01"],
            proposed_actions=[
                "Para cada componente Boost detectado (`07_boost_analysis.md`), decidir entre atualizar versão do Boost (recompilando libs para v143 Win32/x64) ou migração pontual validada.",
                "Verificar junto à organização pacote/licença de Codejock compatível com VS2022 e MFC x86/x64 (`08_codejock_analysis.md`).",
                "Remover referências hardcoded a libs `*vc80*.lib` e manifests Side-by-Side `Microsoft.VC80.*`.",
            ],
            risk_and_impact="Bloqueador direto de linkedição caso bibliotecas compiladas só existam para toolsets legados.",
            completion_criteria=[
                "Bibliotecas de terceiros compilam/linkam com o toolset alvo nos projetos consumidores.",
                "Nenhuma dependência remanescente de runtimes legados em módulos migrados.",
            ],
            effort_estimate=format_hours_range(t3_lo, t3_hi, "Baixa"),
            estimated_hours_min=t3_lo,
            estimated_hours_max=t3_hi,
            hours_breakdown=_breakdown_text(t3_lo, t3_hi),
            task_dependencies=["TASK-02-01"],
            deferrable=False,
            track="Track A / Track B",
        ),
    ]

    # Dynamic Task: Qt Framework removal / upgrade (only when Qt findings exist)
    if qt_findings:
        qt_lo, qt_hi = sum_findings_hours(qt_findings)
        t_qt_lo, t_qt_hi = _scaled_hours(6.0, 12.0, qt_lo, qt_hi, factor=0.75, cap_max=320.0)
        tasks.append(
            RoadmapTask(
                task_id="TASK-03-02",
                phase=3,
                phase_name="Fase 3 — Desacoplamento / Evolução do Qt",
                title="Executar plano gradual de remoção/migração do Qt por Tiers e Ondas (std:: -> MOC -> UI)",
                objective="Eliminar vazamento de headers Qt (`QT-HEADER-LEAKAGE`), migrar projetos Tier 1 para C++ Standard Library e isolar MOC/UI.",
                origin_evidence=[f"Findings do plugin Qt detectados: {len(qt_findings)}."],
                affected_projects=sorted({p for f in qt_findings for p in f.affected_projects}),
                affected_solutions=sorted({s for f in qt_findings for s in f.affected_solutions}),
                affected_files=sorted({ev.path for f in qt_findings for ev in f.evidence})[:25],
                prerequisites=["TASK-02-01"],
                proposed_actions=[
                    "Wave 1–2: substituir `QString`/`QVector`/`QMap`/`QFile`/`QMutex` por `std::` e limpar `#include <Q*>` de headers públicos.",
                    "Wave 3: desacoplar classes `Q_OBJECT`/sinais e slots via callbacks (`std::function`) ou interfaces puras.",
                    "Wave 4: separar regras de negócio da camada `QtWidgets`/`.ui`/QML antes de substituir subsistemas sem equivalente na STL.",
                ],
                risk_and_impact="Alto impacto arquitetural; seguir a ordem de ondas evita quebrar projetos consumidores em cascata.",
                completion_criteria=[
                    "Projetos Tier 1 compilam sem linkar `QtCore`.",
                    "Headers públicos compartilhados livres de tipos Qt.",
                ],
                effort_estimate=format_hours_range(t_qt_lo, t_qt_hi, "Média"),
                estimated_hours_min=t_qt_lo,
                estimated_hours_max=t_qt_hi,
                hours_breakdown=_breakdown_text(t_qt_lo, t_qt_hi),
                task_dependencies=["TASK-02-01"],
                deferrable=True,
                track="Track B",
            )
        )

    tasks.append(
        RoadmapTask(
            task_id="TASK-04-01",
            phase=4,
            phase_name="Fase 4 — Compatibilidade de código e modernização C/C++",
            title="Adaptar construções legadas removidas e avançar padrões ISO gradualmente",
            objective="Eliminar APIs removidas no C11/C17/C++17/20/23 e extensões incompatíveis antes de avançar as flags de padrão do compilador.",
            origin_evidence=[f"Findings de compatibilidade C/C++ detectados: {len(cpp_findings)}."],
            affected_projects=sorted({p for f in cpp_findings for p in f.affected_projects}),
            affected_solutions=sorted({s for f in cpp_findings for s in f.affected_solutions}),
            affected_files=sorted({ev.path for f in cpp_findings for ev in f.evidence})[:25],
            prerequisites=["TASK-02-01", "TASK-03-01"],
            proposed_actions=[
                "Substituir construções removidas (`std::auto_ptr`, adaptadores funcionais, `random_shuffle`, `throw(...)`, `register`, `gets`, `stdext::hash_map`, `std::result_of`, `<codecvt>`).",
                "Avançar o padrão em degraus verificáveis (`C++14 -> C++17 -> C++20 -> C++23`) validando regressão em cada salto.",
                "Revisar literais `u8\"...\"` (`char8_t`), capturas `[=, this]` e colisões de palavras reservadas do C++20.",
            ],
            risk_and_impact="Médio/Alto; mudanças de propriedade de memória (`auto_ptr` -> `unique_ptr`) e `char8_t` exigem revisão semântica.",
            completion_criteria=[
                "Código compila sem flags de supressão de recursos removidos no padrão alvo.",
                "Testes de regressão funcional aprovados após cada avanço de padrão.",
            ],
            effort_estimate=format_hours_range(t4_lo, t4_hi, "Média"),
            estimated_hours_min=t4_lo,
            estimated_hours_max=t4_hi,
            hours_breakdown=_breakdown_text(t4_lo, t4_hi),
            task_dependencies=["TASK-03-01"],
            deferrable=True,
            track="Track B",
        )
    )

    # Dynamic Task: MISRA / ISO CERT Compliance remediation
    if misra_findings:
        m_lo, m_hi = sum_findings_hours(misra_findings)
        t_m_lo, t_m_hi = _scaled_hours(1.0, 2.5, m_lo, m_hi, factor=0.80, cap_max=180.0)
        tasks.append(
            RoadmapTask(
                task_id="TASK-04-02",
                phase=4,
                phase_name="Fase 4 — Conformidade MISRA C/C++ e ISO CERT",
                title="Remediar desvios críticos de segurança MISRA C:2012, MISRA C++:2023 e ISO/IEC CERT",
                objective="Eliminar construções de alto risco (setjmp/longjmp, signal, system/abort, funções C não-reentrantes, conversões sem checagem e casts perigosos).",
                origin_evidence=[f"Findings de conformidade MISRA/ISO CERT detectados: {len(misra_findings)}."],
                affected_projects=sorted({p for f in misra_findings for p in f.affected_projects}),
                affected_solutions=sorted({s for f in misra_findings for s in f.affected_solutions}),
                affected_files=sorted({ev.path for f in misra_findings for ev in f.evidence})[:25],
                prerequisites=["TASK-04-01"],
                proposed_actions=[
                    "Priorizar violações Mandatory/Required: remover `setjmp`/`longjmp`, `system()`, `atoi()` sem validação e funções não-reentrantes (`strtok`, `localtime`).",
                    "Substituir `malloc`/`free` em C++ por RAII (`std::vector`, `std::unique_ptr`) e `union` por `std::variant` quando aplicável.",
                    "Documentar desvios formalmente justificados (MISRA deviation records) para camadas de baixo nível/driver.",
                ],
                risk_and_impact="Reduz diretamente vulnerabilidades de corrupção de memória, UB e falhas de concorrência.",
                completion_criteria=[
                    "Zero violações Mandatory abertas sem registro formal de desvio.",
                    "Revisão de segurança concluída para todos os módulos críticos.",
                ],
                effort_estimate=format_hours_range(t_m_lo, t_m_hi, "Média"),
                estimated_hours_min=t_m_lo,
                estimated_hours_max=t_m_hi,
                hours_breakdown=_breakdown_text(t_m_lo, t_m_hi),
                task_dependencies=["TASK-04-01"],
                deferrable=True,
                track="Track B",
            )
        )

    # Dynamic Task: Ada upgrade / Ada -> C++ migration
    if ada_findings:
        a_lo, a_hi = sum_findings_hours(ada_findings)
        t_a_lo, t_a_hi = _scaled_hours(6.0, 12.0, a_lo, a_hi, factor=0.7, cap_max=320.0)
        tasks.append(
            RoadmapTask(
                task_id="TASK-04-03",
                phase=4,
                phase_name="Fase 4 — Evolução / Portabilidade Ada",
                title="Executar plano gradual de evolução Ada (padrão GNAT ou migração Ada -> C++)",
                objective="Resolver palavras reservadas/recursos obsolescentes ou conduzir portabilidade Ada -> C++ por Tiers (lógica pura -> strong types -> tasking/hardware layout).",
                origin_evidence=[f"Findings do módulo Ada detectados: {len(ada_findings)}."],
                affected_projects=sorted({p for f in ada_findings for p in f.affected_projects}),
                affected_solutions=[],
                affected_files=sorted({ev.path for f in ada_findings for ev in f.evidence})[:25],
                prerequisites=["TASK-01-01"],
                proposed_actions=[
                    "Executar ondas na ordem recomendada pelo relatório do módulo Ada (folhas Tier 1 antes de unidades com `task`/`protected`/representation clauses).",
                    "Manter interoperabilidade `pragma Export(C, ...)` / `extern \"C\"` durante coexistência incremental.",
                ],
                risk_and_impact="Preserva garantias de verificação de faixa, ponto fixo e concorrência determinística.",
                completion_criteria=[
                    "Unidades alvo compilam no padrão GNAT ou executam com paridade validada em C++.",
                ],
                effort_estimate=format_hours_range(t_a_lo, t_a_hi, "Média"),
                estimated_hours_min=t_a_lo,
                estimated_hours_max=t_a_hi,
                hours_breakdown=_breakdown_text(t_a_lo, t_a_hi),
                task_dependencies=["TASK-01-01"],
                deferrable=False,
                track="Track B",
            )
        )

    tasks.extend(
        [
            RoadmapTask(
                task_id="TASK-05-01",
                phase=5,
                phase_name="Fase 5 — Preparação x64 e isolamento da dependência 32-bit",
                title="Corrigir riscos LLP64, habilitar x64 nos módulos portáveis e isolar biblioteca 32-bit sem fonte",
                objective="Migrar subsistemas independentes para x64 (Trilha B) e avaliar/prototipar worker out-of-process x86 via IPC (Trilha C) para dependências somente 32-bit.",
                origin_evidence=[
                    f"Findings de portabilidade x64: {len(x64_findings)}.",
                    f"Projetos com bloqueio/suspeita arquitetural x86: {len(set(x86_blocked))}.",
                ],
                affected_projects=sorted(set(x86_blocked) | {p for f in x64_findings for p in f.affected_projects}),
                affected_solutions=sol_names[:20],
                affected_files=sorted({ev.path for f in x64_findings for ev in f.evidence})[:25],
                prerequisites=["TASK-02-01", "TASK-03-01"],
                proposed_actions=[
                    "Corrigir truncamentos de ponteiro/`HANDLE`, `GetWindowLong`/`SetWindowLong`, `__asm` inline e `_USE_32BIT_TIME_T` (`09_binary_and_x64_analysis.md`).",
                    "Criar configurações `x64` nos projetos da Trilha B (sem dependência da biblioteca 32-bit).",
                    "Executar o roteiro de investigação de IPC/processo auxiliar x86 (`09_binary_and_x64_analysis.md`) antes de comprometer a arquitetura do bridge.",
                ],
                risk_and_impact="Crítico para x64: DLL/LIB x86 jamais pode ser carregada/linkada no mesmo processo x64 (WOW64 não mistura módulos no mesmo processo).",
                completion_criteria=[
                    "Módulos da Trilha B compilam e executam nativamente em x64.",
                    "Decisão arquitetural documentada e validada para a biblioteca 32-bit (Trilha A transitória vs Trilha C worker IPC x86 vs Trilha D substituição).",
                ],
                effort_estimate=format_hours_range(t5_lo, t5_hi, "Baixa"),
                estimated_hours_min=t5_lo,
                estimated_hours_max=t5_hi,
                hours_breakdown=_breakdown_text(t5_lo, t5_hi),
                task_dependencies=["TASK-02-01", "TASK-03-01"],
                deferrable=True,
                track="Track B / Track C",
            ),
            RoadmapTask(
                task_id="TASK-06-01",
                phase=6,
                phase_name="Fase 6 — Integração e regressão",
                title="Validar integração multi-solução, persistência binária, IPC e regressão funcional",
                objective="Comprovar equivalência funcional e estabilidade em ambiente de homologação antes da adoção definitiva.",
                origin_evidence=["Síntese global de dependências, binários e configurações do ecossistema."],
                affected_projects=proj_names[:20],
                affected_solutions=sol_names[:20],
                affected_files=[],
                prerequisites=["TASK-04-01", "TASK-05-01"],
                proposed_actions=[
                    "Executar suíte de regressão comparando saídas, arquivos persistidos, layouts `#pragma pack` e protocolos com a baseline da Fase 0.",
                    "Validar interoperabilidade IPC, latência, reconexão e ciclo de vida caso o worker x86 (Trilha C) seja adotado.",
                    "Registrar eventuais exceções técnicas remanescentes e plano de descomissionamento (Trilha D).",
                ],
                risk_and_impact="Garante que diferenças sutis de ABI, `sizeof`, `time_t` ou CRT não corrompam dados em produção.",
                completion_criteria=[
                    "Builds reproduzíveis em todas as soluções ativas.",
                    "Critérios de aceitação funcionais e de compatibilidade de dados homologados pela equipe.",
                ],
                effort_estimate=format_hours_range(t6_lo, t6_hi, "Baixa"),
                estimated_hours_min=t6_lo,
                estimated_hours_max=t6_hi,
                hours_breakdown=_breakdown_text(t6_lo, t6_hi),
                task_dependencies=["TASK-04-01", "TASK-05-01"],
                deferrable=False,
                track="General",
            ),
        ]
    )
    result.roadmap_tasks = tasks

    questions: list[UnresolvedQuestion] = [
        UnresolvedQuestion(
            question_id="UQ-01",
            category="x86_legacy_library",
            question="Qual é o artefato exato (DLL/LIB/headers) da biblioteca 32-bit sem código-fonte e qual é o contrato completo da sua API?",
            why_it_matters="Determina quais projetos pertencem à Trilha C (isolamento via worker x86 + IPC) e se há callbacks, ponteiros, afinidade de thread GUI/HWND ou requisitos de licença.",
            related_items=[b.path for b in result.binaries if b.is_candidate_legacy_x86][:10],
            how_to_verify_offline="Preencher `[legacy_32bit_library]` no arquivo de configuração e inspecionar os headers locais e documentação do fornecedor.",
        ),
        UnresolvedQuestion(
            question_id="UQ-02",
            category="codejock",
            question="A organização possui licença/instalador local de versão do Codejock Xtreme ToolkitPro compatível com Visual Studio 2022 (toolset v143) e x64?",
            why_it_matters="A versão informada é contemporânea ao VS2005; sem os headers/libs para v143 (ou código-fonte licenciado do ToolkitPro para recompilar), projetos GUI MFC podem ficar bloqueados.",
            related_items=result.codejock_usage.direct_projects[:10],
            how_to_verify_offline="Verificar acervo interno de pacotes licenciados e comparar `XTPVersion.h` e bibliotecas `ToolkitPro*` disponíveis.",
        ),
        UnresolvedQuestion(
            question_id="UQ-03",
            category="build_scope",
            question="Quais das soluções e configurações declaradas são efetivamente utilizadas em produção atualmente?",
            why_it_matters="Evita investir esforço migrando soluções históricas, protótipos desativados ou configurações órfãs.",
            related_items=[s.name for s in result.solutions[:15]],
            how_to_verify_offline="Cruzar `inventory/solutions.csv` com scripts oficiais de build/release e artefatos implantados.",
        ),
        UnresolvedQuestion(
            question_id="UQ-04",
            category="external_dependencies",
            question="Onde estão localizados os SDKs, diretórios de include e bibliotecas referenciados fora da raiz ou por macros não resolvidas?",
            why_it_matters=f"Foram registradas {len(result.unresolved_references)} referência(s) não resolvida(s) estaticamente.",
            related_items=[u.raw_reference for u in result.unresolved_references[:10]],
            how_to_verify_offline="Reexecutar `hermitcore scan` passando `--include-root <DIR>` e `[path_aliases]` para diretórios externos autorizados.",
        ),
        UnresolvedQuestion(
            question_id="UQ-05",
            category="validation_and_data",
            question="Existem testes automatizados, massas de dados binárias persistidas (arquivos `.dat`/serialização/`time_t`) e builds de referência para validação de regressão?",
            why_it_matters="Mudanças de compilador e largura de tipos (`time_t`, `size_t`, ponteiros em `#pragma pack`) podem quebrar leitura de arquivos legados.",
            related_items=[],
            how_to_verify_offline="Inventariar formatos de arquivo/protocolos persistidos e preparar amostras reais anonimizadas para a Fase 6.",
        ),
        UnresolvedQuestion(
            question_id="UQ-06",
            category="platform_target",
            question="Qual a versão mínima do sistema alvo e a subversão exata do compilador/toolchain que serão instalados no ambiente de build?",
            why_it_matters="Define macros de SDK alvo e quais funcionalidades específicas do padrão (C17/C++20/C++23/Ada 2022) estarão efetivamente implementadas no compilador local.",
            related_items=[],
            how_to_verify_offline="Consultar notas de versão locais da instalação do compilador alvo e testar em cópia isolada.",
        ),
    ]
    result.unresolved_questions = questions
