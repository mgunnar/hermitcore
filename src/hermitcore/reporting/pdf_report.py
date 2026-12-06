"""Professional offline PDF report generator built on fpdf2 consuming technology-agnostic presentation models.

This module intentionally contains ZERO hardcoded logic for specific languages,
frameworks, or plugins: it renders whatever consolidated chapters, KPIs, tables,
finding cards, and vector charts are provided by `reporting.presentation`.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hermitcore.reporting.pdf_charts import render_vector_chart
from hermitcore.reporting.presentation import (
    VALID_REPORT_VIEWS,
    AuditReportDocument,
    KpiCard,
    PresentationBlock,
    ReportChapter,
    build_presentation_from_audit_dir,
    build_presentation_from_result,
)
from hermitcore.util.safe_paths import atomic_write_bytes

_ASCII_FALLBACK_TRANS = str.maketrans(
    {
        "→": "->",
        "←": "<-",
        "—": "--",
        "–": "-",
        "×": "x",
        "│": "|",
        "▼": "v",
        "•": "*",
        "“": '"',
        "”": '"',
        "‘": "'",
        "’": "'",
    }
)

_SEV_BADGE_STYLE: dict[str, tuple[tuple[int, int, int], tuple[int, int, int]]] = {
    "Critical": ((185, 28, 28), (255, 255, 255)),
    "High": ((217, 119, 6), (255, 255, 255)),
    "Medium": ((37, 99, 235), (255, 255, 255)),
    "Low": ((15, 118, 110), (255, 255, 255)),
    "Informational": ((100, 116, 139), (255, 255, 255)),
}

_KPI_ACCENT_RGB: dict[str, tuple[int, int, int]] = {
    "neutral": (30, 58, 138),
    "ok": (15, 118, 110),
    "critical": (185, 28, 28),
    "high": (217, 119, 6),
    "medium": (37, 99, 235),
    "low": (71, 85, 105),
}


class PdfDependencyError(RuntimeError):
    """Raised when optional `fpdf2` wheelhouse dependency is not installed."""


@dataclass
class MarkdownBlock:
    """Structured Markdown block kept for standalone Markdown-to-PDF rendering."""

    kind: str  # h1 | h2 | h3 | paragraph | quote | bullet | code | table
    text: str = ""
    rows: list[list[str]] = field(default_factory=list)


def is_pdf_backend_available() -> bool:
    """Return True when dedicated `fpdf2` package is importable offline."""
    try:
        import fpdf  # noqa: F401
    except ImportError:
        return False
    return True


def _silence_font_subsetting_noise() -> None:
    import logging

    for name in ("fontTools", "fontTools.subset", "fpdf"):
        logging.getLogger(name).setLevel(logging.ERROR)


def _import_fpdf() -> Any:
    _silence_font_subsetting_noise()
    try:
        from fpdf import FPDF
    except ImportError as exc:
        raise PdfDependencyError(
            "PDF export requires the optional 'fpdf2' library (offline wheelhouse included). "
            "Install offline with: python -m pip install --no-index --find-links wheelhouse/pdf fpdf2==2.8.2"
        ) from exc
    return FPDF


def _clean_inline_markdown(text: str) -> str:
    cleaned = re.sub(r"\*\*([^*]+)\*\*", r"\1", text)
    cleaned = re.sub(r"`([^`]+)`", r"\1", cleaned)
    cleaned = re.sub(r"(?<!\w)_([^_]+)_(?!\w)", r"\1", cleaned)
    return cleaned.strip()


def _sanitize_for_font(text: str, unicode_enabled: bool) -> str:
    if unicode_enabled:
        return text
    translated = text.translate(_ASCII_FALLBACK_TRANS)
    return translated.encode("latin-1", errors="replace").decode("latin-1")


def _soft_break_long_tokens(text: str, max_token_len: int = 44) -> str:
    """Break long unbroken paths/identifiers cleanly on separators or chunk boundaries."""
    parts: list[str] = []
    for tok in text.split(" "):
        if len(tok) <= max_token_len:
            parts.append(tok)
            continue
        # First prefer breaking after path separators
        with_breaks = re.sub(r"([\\/,:])", r"\1 ", tok)
        sub_parts: list[str] = []
        for sub in with_breaks.split(" "):
            if len(sub) <= max_token_len:
                sub_parts.append(sub)
            else:
                sub_parts.extend(sub[i : i + max_token_len] for i in range(0, len(sub), max_token_len))
        parts.append(" ".join(p for p in sub_parts if p))
    return " ".join(parts)


def parse_markdown_blocks(md_text: str) -> list[MarkdownBlock]:
    """Parse Markdown text into layout blocks for standalone Markdown-to-PDF conversion."""
    blocks: list[MarkdownBlock] = []
    lines = md_text.replace("\r\n", "\n").split("\n")
    i = 0
    n = len(lines)

    while i < n:
        stripped = lines[i].strip()
        if not stripped:
            i += 1
            continue
        if stripped.startswith("```"):
            code_lines: list[str] = []
            i += 1
            while i < n and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            i += 1
            blocks.append(MarkdownBlock(kind="code", text="\n".join(code_lines)))
            continue
        if stripped.startswith("### "):
            blocks.append(MarkdownBlock(kind="h3", text=_clean_inline_markdown(stripped[4:])))
            i += 1
            continue
        if stripped.startswith("## "):
            blocks.append(MarkdownBlock(kind="h2", text=_clean_inline_markdown(stripped[3:])))
            i += 1
            continue
        if stripped.startswith("# "):
            blocks.append(MarkdownBlock(kind="h1", text=_clean_inline_markdown(stripped[2:])))
            i += 1
            continue
        if stripped.startswith("> "):
            q_parts = [_clean_inline_markdown(stripped[2:])]
            i += 1
            while i < n and lines[i].strip().startswith("> "):
                q_parts.append(_clean_inline_markdown(lines[i].strip()[2:]))
                i += 1
            blocks.append(MarkdownBlock(kind="quote", text=" ".join(q_parts)))
            continue
        if stripped.startswith("|") and "|" in stripped[1:]:
            table_rows: list[list[str]] = []
            while i < n and lines[i].strip().startswith("|"):
                raw_row = lines[i].strip().strip("|")
                cells = [_clean_inline_markdown(c.strip()) for c in raw_row.split("|")]
                if not all(set(c.replace(":", "").replace("-", "").strip()) == set() for c in cells):
                    table_rows.append(cells)
                i += 1
            if table_rows:
                blocks.append(MarkdownBlock(kind="table", rows=table_rows))
            continue
        if re.match(r"^(?:[-*+]\s+|\d+\.\s+)", stripped):
            item_txt = re.sub(r"^(?:[-*+]\s+)", "• ", stripped)
            blocks.append(MarkdownBlock(kind="bullet", text=_clean_inline_markdown(item_txt)))
            i += 1
            continue
        para_parts = [_clean_inline_markdown(stripped)]
        i += 1
        while i < n:
            nxt = lines[i].strip()
            if (
                not nxt
                or nxt.startswith(("#", ">", "|", "```", "- ", "* ", "+ "))
                or re.match(r"^\d+\.\s+", nxt)
            ):
                break
            para_parts.append(_clean_inline_markdown(nxt))
            i += 1
        blocks.append(MarkdownBlock(kind="paragraph", text=" ".join(para_parts)))
    return blocks


def _configure_pdf_fonts(pdf: Any) -> tuple[str, str, bool]:
    """Register local Unicode TrueType fonts when present, falling back to core PDF fonts."""
    font_candidates = [
        (
            "AppSans",
            Path(r"C:\Windows\Fonts\segoeui.ttf"),
            Path(r"C:\Windows\Fonts\segoeuib.ttf"),
            Path(r"C:\Windows\Fonts\segoeuii.ttf"),
        ),
        (
            "AppSans",
            Path(r"C:\Windows\Fonts\arial.ttf"),
            Path(r"C:\Windows\Fonts\arialbd.ttf"),
            Path(r"C:\Windows\Fonts\ariali.ttf"),
        ),
        (
            "AppSans",
            Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
            Path("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
            Path("/usr/share/fonts/truetype/dejavu/DejaVuSans-Oblique.ttf"),
        ),
    ]
    mono_candidates = [
        Path(r"C:\Windows\Fonts\consola.ttf"),
        Path(r"C:\Windows\Fonts\cour.ttf"),
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"),
    ]

    body_family = "Helvetica"
    mono_family = "Courier"
    unicode_ok = False

    if os.environ.get("HERMITCORE_FORCE_CORE_FONTS") != "1":
        for fam, reg, bold, ital in font_candidates:
            if reg.is_file() and bold.is_file():
                pdf.add_font(fam, "", str(reg))
                pdf.add_font(fam, "B", str(bold))
                if ital.is_file():
                    pdf.add_font(fam, "I", str(ital))
                body_family = fam
                unicode_ok = True
                break
        for mpath in mono_candidates:
            if mpath.is_file():
                pdf.add_font("AppMono", "", str(mpath))
                mono_family = "AppMono"
                break

    return body_family, mono_family, unicode_ok


def _create_styled_pdf(header_title: str, footer_note: str) -> tuple[Any, str, str, bool]:
    FPDF = _import_fpdf()

    class _AuditPdf(FPDF):
        def __init__(self) -> None:
            super().__init__(orientation="P", unit="mm", format="A4")
            self.header_text = header_title
            self.footer_text = footer_note
            self.body_font = "Helvetica"
            self.unicode_ok = False
            self.skip_header_on_first_page = False

        def header(self) -> None:
            if self.skip_header_on_first_page and self.page_no() == 1:
                return
            self.set_font(self.body_font, "B", 7.8)
            self.set_text_color(100, 116, 139)
            self.cell(
                0,
                5.5,
                _sanitize_for_font(self.header_text, self.unicode_ok),
                new_x="LMARGIN",
                new_y="NEXT",
                align="R",
            )
            self.set_draw_color(203, 213, 225)
            self.set_line_width(0.25)
            self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
            self.ln(3.5)

        def footer(self) -> None:
            if self.skip_header_on_first_page and self.page_no() == 1:
                return
            self.set_y(-14)
            self.set_draw_color(203, 213, 225)
            self.set_line_width(0.2)
            self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
            self.ln(1.8)
            self.set_font(self.body_font, "", 7.5)
            self.set_text_color(100, 116, 139)
            left_txt = _sanitize_for_font(self.footer_text, self.unicode_ok)
            self.cell(138, 5, left_txt, align="L")
            self.cell(0, 5, f"Pag. {self.page_no()}/{{nb}}", align="R")

    pdf = _AuditPdf()
    pdf.set_auto_page_break(auto=True, margin=19)
    pdf.set_margins(16, 17, 16)
    pdf.alias_nb_pages()
    body_fam, mono_fam, unicode_ok = _configure_pdf_fonts(pdf)
    pdf.body_font = body_fam
    pdf.unicode_ok = unicode_ok
    return pdf, body_fam, mono_fam, unicode_ok


def _ensure_space(pdf: Any, min_height_mm: float) -> None:
    """Prevent orphan headings or awkwardly split cards by breaking page early when needed."""
    remaining = pdf.h - pdf.b_margin - pdf.get_y()
    if remaining < min_height_mm:
        pdf.add_page()


def _render_table(
    pdf: Any,
    headers: list[str],
    rows: list[list[str]],
    body_fam: str,
    unicode_ok: bool,
    col_weights: list[float] | None = None,
    max_rows: int = 250,
) -> None:
    from fpdf.fonts import FontFace

    all_rows = [headers, *rows[:max_rows]] if headers else rows[:max_rows]
    if not all_rows:
        return
    max_cols = max(len(r) for r in all_rows)
    usable_w = pdf.w - pdf.l_margin - pdf.r_margin

    if col_weights and len(col_weights) == max_cols and sum(col_weights) > 0:
        total_w = sum(col_weights)
        col_widths = tuple((w / total_w) * usable_w for w in col_weights)
    else:
        col_widths = tuple(usable_w / max_cols for _ in range(max_cols))

    normalized: list[list[str]] = []
    for r in all_rows:
        padded = list(r) + [""] * (max_cols - len(r))
        normalized.append(
            [
                _sanitize_for_font(_soft_break_long_tokens(str(cell)[:380], 24), unicode_ok)
                for cell in padded
            ]
        )

    _ensure_space(pdf, 24.0)
    pdf.set_font(body_fam, "", 7.8)
    pdf.set_text_color(30, 41, 59)
    pdf.set_draw_color(203, 213, 225)
    header_style = FontFace(emphasis="BOLD", color=(255, 255, 255), fill_color=(15, 23, 42))

    with pdf.table(
        borders_layout="HORIZONTAL_LINES",
        cell_fill_color=(248, 250, 252),
        cell_fill_mode="ROWS",
        col_widths=col_widths,
        headings_style=header_style,
        line_height=4.3,
        padding=1.6,
        text_align="LEFT",
        first_row_as_headings=bool(headers),
        repeat_headings=1 if headers else 0,
    ) as table:
        for row_vals in normalized:
            row = table.row()
            for val in row_vals:
                row.cell(val)

    if len(rows) > max_rows:
        pdf.ln(1.2)
        pdf.set_font(body_fam, "", 7.5)
        pdf.set_text_color(100, 116, 139)
        pdf.cell(
            0,
            4.5,
            _sanitize_for_font(
                f"(Exibidas as primeiras {max_rows} linhas de {len(rows)}; consulte os arquivos CSV/JSON para o conjunto completo.)",
                unicode_ok,
            ),
            new_x="LMARGIN",
            new_y="NEXT",
        )


def _render_kpi_row(pdf: Any, kpis: list[KpiCard], body_fam: str, unicode_ok: bool) -> None:
    if not kpis:
        return
    _ensure_space(pdf, 24.0)
    usable_w = pdf.w - pdf.l_margin - pdf.r_margin
    gap = 2.5
    card_w = (usable_w - gap * (len(kpis) - 1)) / len(kpis)
    card_h = 18.0
    start_x = pdf.l_margin
    start_y = pdf.get_y()

    for idx, kpi in enumerate(kpis):
        cx = start_x + idx * (card_w + gap)
        accent = _KPI_ACCENT_RGB.get(kpi.accent, (30, 58, 138))
        pdf.set_fill_color(248, 250, 252)
        pdf.set_draw_color(226, 232, 240)
        pdf.set_line_width(0.25)
        pdf.rect(cx, start_y, card_w, card_h, style="DF")
        # Top accent stripe
        pdf.set_fill_color(*accent)
        pdf.rect(cx, start_y, card_w, 1.5, style="F")

        # Value
        pdf.set_xy(cx + 1.5, start_y + 3.2)
        pdf.set_font(body_fam, "B", 13)
        pdf.set_text_color(*accent)
        pdf.cell(card_w - 3.0, 6.5, _sanitize_for_font(kpi.value, unicode_ok), align="C")

        # Label
        pdf.set_xy(cx + 1.5, start_y + 11.0)
        pdf.set_font(body_fam, "", 6.8)
        pdf.set_text_color(71, 85, 105)
        pdf.cell(card_w - 3.0, 4.5, _sanitize_for_font(kpi.label, unicode_ok), align="C")

    pdf.set_y(start_y + card_h + 4.5)


def _render_finding_card(
    pdf: Any,
    block: PresentationBlock,
    body_fam: str,
    mono_fam: str,
    unicode_ok: bool,
) -> None:
    usable_w = pdf.w - pdf.l_margin - pdf.r_margin
    _ensure_space(pdf, 34.0)

    badge_bg, badge_fg = _SEV_BADGE_STYLE.get(block.severity, ((100, 116, 139), (255, 255, 255)))
    y_top = pdf.get_y()

    # Severity pill + title line
    pill_w = 24.0
    pdf.set_fill_color(*badge_bg)
    pdf.set_text_color(*badge_fg)
    pdf.set_font(body_fam, "B", 7.5)
    pdf.set_xy(pdf.l_margin, y_top)
    pdf.cell(pill_w, 5.8, _sanitize_for_font(block.severity.upper(), unicode_ok), align="C", fill=True)

    pdf.set_xy(pdf.l_margin + pill_w + 2.5, y_top)
    pdf.set_font(body_fam, "B", 9.2)
    pdf.set_text_color(15, 23, 42)
    pdf.multi_cell(
        usable_w - pill_w - 2.5,
        5.2,
        _sanitize_for_font(_soft_break_long_tokens(block.title, 54), unicode_ok),
    )

    # Description
    if block.text:
        pdf.set_x(pdf.l_margin + 2.0)
        pdf.set_font(body_fam, "", 8.5)
        pdf.set_text_color(51, 65, 85)
        pdf.multi_cell(
            usable_w - 2.0,
            4.5,
            _sanitize_for_font(_soft_break_long_tokens(block.text, 62), unicode_ok),
        )

    # Compact metadata lines
    meta_pairs = [(k, v) for k, v in block.badge_meta.items() if v]
    for k, v in meta_pairs:
        pdf.set_x(pdf.l_margin + 2.0)
        pdf.set_font(body_fam, "B", 7.8)
        pdf.set_text_color(71, 85, 105)
        lbl = _sanitize_for_font(f"{k}: ", unicode_ok)
        lbl_w = min(38.0, pdf.get_string_width(lbl) + 1.5)
        pdf.cell(lbl_w, 4.2, lbl)
        pdf.set_font(body_fam, "", 7.8)
        pdf.set_text_color(30, 41, 59)
        pdf.multi_cell(
            usable_w - 2.0 - lbl_w,
            4.2,
            _sanitize_for_font(_soft_break_long_tokens(v, 54), unicode_ok),
        )

    # Shaded evidence snippet block
    if block.items:
        _ensure_space(pdf, 12.0)
        pdf.ln(1.0)
        pdf.set_fill_color(248, 250, 252)
        pdf.set_draw_color(203, 213, 225)
        pdf.set_font(mono_fam, "", 7.2)
        pdf.set_text_color(15, 23, 42)
        ev_text = "\n".join(_soft_break_long_tokens(item, 72) for item in block.items)
        pdf.set_x(pdf.l_margin + 2.0)
        pdf.multi_cell(
            usable_w - 2.0,
            4.0,
            _sanitize_for_font(ev_text, unicode_ok),
            border="L",
            fill=True,
        )

    # Subtle bottom separator line
    pdf.ln(1.8)
    pdf.set_draw_color(226, 232, 240)
    pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
    pdf.ln(3.2)


def _render_presentation_block(
    pdf: Any,
    block: PresentationBlock,
    body_fam: str,
    mono_fam: str,
    unicode_ok: bool,
) -> None:
    usable_w = pdf.w - pdf.l_margin - pdf.r_margin
    san = lambda s: _sanitize_for_font(s, unicode_ok)

    if block.kind == "kpi_row":
        _render_kpi_row(pdf, block.kpis, body_fam, unicode_ok)
    elif block.kind == "chart" and block.chart is not None:
        render_vector_chart(pdf, block.chart, body_fam, san)
    elif block.kind == "heading":
        _ensure_space(pdf, 18.0)
        pdf.ln(2.0)
        pdf.set_font(body_fam, "B", 11)
        pdf.set_text_color(30, 58, 138)
        pdf.multi_cell(usable_w, 5.8, san(block.title))
        if block.text:
            pdf.set_font(body_fam, "", 8.8)
            pdf.set_text_color(51, 65, 85)
            pdf.multi_cell(usable_w, 4.6, san(_soft_break_long_tokens(block.text, 64)))
        pdf.ln(1.5)
    elif block.kind == "paragraph":
        pdf.set_font(body_fam, "", 9.0)
        pdf.set_text_color(30, 41, 59)
        pdf.multi_cell(usable_w, 4.8, san(_soft_break_long_tokens(block.text, 64)))
        pdf.ln(2.0)
    elif block.kind == "callout":
        _ensure_space(pdf, 20.0)
        sev_low = (block.severity or "").strip().lower()
        if sev_low == "critical":
            accent_rgb = (220, 38, 38)
            fill_rgb = (254, 242, 242)
            sym = "cross"
        elif sev_low == "high":
            accent_rgb = (217, 119, 6)
            fill_rgb = (255, 251, 235)
            sym = "warn"
        elif sev_low == "low":
            accent_rgb = (16, 185, 129)
            fill_rgb = (236, 253, 245)
            sym = "check"
        else:
            accent_rgb = (37, 99, 235)
            fill_rgb = (241, 245, 249)
            sym = ""

        y0 = pdf.get_y()
        x0 = pdf.l_margin
        pdf.set_fill_color(*fill_rgb)
        pdf.set_draw_color(*accent_rgb)
        pdf.set_line_width(0.8)
        callout_txt = f"{block.title}: {block.text}" if block.title else block.text
        icon_pad = 9.0 if sym else 0.0
        pdf.set_x(x0 + icon_pad)
        pdf.set_font(body_fam, "", 8.4)
        pdf.set_text_color(30, 41, 59)
        pdf.multi_cell(
            usable_w - icon_pad,
            4.6,
            san(_soft_break_long_tokens(callout_txt, 64)),
            border="L" if not sym else 0,
            fill=True,
        )
        y1 = pdf.get_y()
        if sym:
            # Draw crisp vector traffic-light badge on the left (red X, yellow !, green check)
            box_h = max(8.0, y1 - y0)
            pdf.set_fill_color(*fill_rgb)
            pdf.rect(x0, y0, icon_pad, box_h, style="F")
            pdf.set_draw_color(*accent_rgb)
            pdf.set_line_width(0.9)
            pdf.line(x0, y0, x0, y0 + box_h)
            cx = x0 + 4.8
            cy = y0 + min(5.2, box_h / 2.0)
            r = 2.6
            pdf.set_fill_color(*accent_rgb)
            pdf.ellipse(cx - r, cy - r, r * 2, r * 2, style="F")
            pdf.set_draw_color(255, 255, 255)
            pdf.set_line_width(0.55)
            if sym == "cross":
                pdf.line(cx - 1.1, cy - 1.1, cx + 1.1, cy + 1.1)
                pdf.line(cx - 1.1, cy + 1.1, cx + 1.1, cy - 1.1)
            elif sym == "check":
                pdf.line(cx - 1.2, cy + 0.1, cx - 0.3, cy + 1.0)
                pdf.line(cx - 0.3, cy + 1.0, cx + 1.3, cy - 1.0)
            else:
                pdf.line(cx, cy - 1.2, cx, cy + 0.3)
                pdf.line(cx, cy + 0.9, cx, cy + 1.3)
        pdf.set_line_width(0.2)
        pdf.ln(2.8)
    elif block.kind == "bullets":
        if block.title:
            _ensure_space(pdf, 16.0)
            pdf.set_font(body_fam, "B", 9.5)
            pdf.set_text_color(15, 23, 42)
            pdf.multi_cell(usable_w, 5.2, san(block.title))
            pdf.ln(0.8)
        pdf.set_font(body_fam, "", 8.6)
        pdf.set_text_color(30, 41, 59)
        for item in block.items:
            pdf.set_x(pdf.l_margin + 3.0)
            pdf.multi_cell(
                usable_w - 3.0,
                4.5,
                san(f"• {_soft_break_long_tokens(item, 60)}"),
            )
            pdf.ln(0.6)
        pdf.ln(1.5)
    elif block.kind == "table":
        if block.title:
            _ensure_space(pdf, 26.0)
            pdf.set_font(body_fam, "B", 9.5)
            pdf.set_text_color(15, 23, 42)
            pdf.multi_cell(usable_w, 5.2, san(block.title))
            pdf.ln(1.0)
        _render_table(
            pdf,
            block.headers,
            block.rows,
            body_fam,
            unicode_ok,
            col_weights=block.col_weights or None,
        )
        pdf.ln(3.0)
    elif block.kind == "code":
        _ensure_space(pdf, 16.0)
        pdf.set_fill_color(248, 250, 252)
        pdf.set_draw_color(203, 213, 225)
        pdf.set_font(mono_fam, "", 7.8)
        pdf.set_text_color(15, 23, 42)
        pdf.multi_cell(usable_w, 4.1, san(block.text), border=1, fill=True)
        pdf.ln(2.5)
    elif block.kind == "finding_card":
        _render_finding_card(pdf, block, body_fam, mono_fam, unicode_ok)


def _render_toc_page(pdf: Any, outline: Any) -> None:
    """Two-pass TOC callback rendered by fpdf2 with accurate final page numbers."""
    usable_w = pdf.w - pdf.l_margin - pdf.r_margin
    body_fam = pdf.body_font
    unicode_ok = pdf.unicode_ok
    san = lambda s: _sanitize_for_font(s, unicode_ok)

    pdf.set_font(body_fam, "B", 16)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 9, san("Sumário"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_draw_color(37, 99, 235)
    pdf.set_line_width(0.6)
    pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
    pdf.set_line_width(0.2)
    pdf.ln(5)

    for section in outline:
        indent = section.level * 5.0
        is_top = section.level == 0
        pdf.set_font(body_fam, "B" if is_top else "", 9.8 if is_top else 8.8)
        pdf.set_text_color(15, 23, 42) if is_top else pdf.set_text_color(51, 65, 85)

        title_txt = san(section.name)
        pg_txt = str(section.page_number)
        link = pdf.add_link(page=section.page_number)

        pdf.set_x(pdf.l_margin + indent)
        title_w = pdf.get_string_width(title_txt) + 2.0
        pg_w = 12.0
        dots_w = max(8.0, usable_w - indent - title_w - pg_w)
        dot_unit = max(1.0, pdf.get_string_width("."))
        dots = "." * max(2, int(dots_w / dot_unit) - 1)

        pdf.cell(min(title_w, usable_w - indent - pg_w - 6.0), 6.2, title_txt, link=link)
        pdf.set_text_color(148, 163, 184)
        pdf.cell(dots_w, 6.2, dots, align="R", link=link)
        pdf.set_text_color(30, 58, 138)
        pdf.set_font(body_fam, "B", 9.2)
        pdf.cell(pg_w, 6.2, pg_txt, align="R", link=link, new_x="LMARGIN", new_y="NEXT")


def render_document_to_pdf_bytes(doc: AuditReportDocument) -> bytes:
    """Render an `AuditReportDocument` into a styled engineering PDF with cover, real-pagination TOC, and vector charts."""
    footer = f"{doc.tool_label} | {doc.audit_id} | Offline & Somente Leitura"
    pdf, body_fam, mono_fam, unicode_ok = _create_styled_pdf(doc.title, footer)
    pdf.skip_header_on_first_page = True
    usable_w = pdf.w - pdf.l_margin - pdf.r_margin
    san = lambda s: _sanitize_for_font(s, unicode_ok)

    # 1. Cover Page
    pdf.add_page()
    pdf.set_fill_color(15, 23, 42)
    pdf.rect(0, 0, pdf.w, 74, style="F")
    pdf.set_fill_color(37, 99, 235)
    pdf.rect(0, 74, pdf.w, 2.2, style="F")

    # View badge on cover
    pdf.set_xy(pdf.l_margin, 15)
    pdf.set_fill_color(37, 99, 235)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font(body_fam, "B", 8)
    pdf.cell(42, 6, san(f"VISÃO: {doc.view.upper()}"), align="C", fill=True, new_x="LMARGIN", new_y="NEXT")

    pdf.ln(4)
    pdf.set_font(body_fam, "B", 21)
    pdf.set_text_color(255, 255, 255)
    pdf.multi_cell(usable_w, 9.5, san(doc.title))

    pdf.ln(2)
    pdf.set_font(body_fam, "", 10.5)
    pdf.set_text_color(203, 213, 225)
    pdf.multi_cell(usable_w, 5.5, san(doc.subtitle))

    # Execution Metadata Card on cover
    pdf.set_y(86)
    pdf.set_font(body_fam, "B", 11)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 7, san("Identificação e Escopo da Auditoria"), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(1.5)
    _render_table(
        pdf,
        headers=["Campo", "Valor"],
        rows=doc.metadata_rows,
        body_fam=body_fam,
        unicode_ok=unicode_ok,
        col_weights=[3.0, 7.0],
    )

    pdf.ln(6)
    pdf.set_fill_color(241, 245, 249)
    pdf.set_draw_color(37, 99, 235)
    pdf.set_line_width(0.6)
    pdf.set_font(body_fam, "", 8.4)
    pdf.set_text_color(30, 41, 59)
    pdf.multi_cell(usable_w, 4.8, san(doc.disclaimer), border="L", fill=True)
    pdf.set_line_width(0.2)

    # 2. Automatic 2-Pass Table of Contents with accurate page numbers
    pdf.add_page()
    pdf.insert_toc_placeholder(_render_toc_page, pages=1)

    # 3. Adaptive Chapters (only non-empty chapters present in `doc.chapters`)
    for ch_idx, chapter in enumerate(doc.chapters, start=1):
        pdf.add_page()
        ch_title = f"{ch_idx}. {chapter.title}"
        pdf.start_section(ch_title, level=0)

        # Chapter header banner
        pdf.set_font(body_fam, "B", 14.5)
        pdf.set_text_color(15, 23, 42)
        pdf.multi_cell(usable_w, 7.2, san(ch_title))
        pdf.set_draw_color(37, 99, 235)
        pdf.set_line_width(0.55)
        pdf.line(pdf.l_margin, pdf.get_y() + 0.8, pdf.w - pdf.r_margin, pdf.get_y() + 0.8)
        pdf.set_line_width(0.2)
        pdf.ln(3.0)

        if chapter.subtitle:
            pdf.set_font(body_fam, "", 8.8)
            pdf.set_text_color(100, 116, 139)
            pdf.multi_cell(usable_w, 4.5, san(chapter.subtitle))
            pdf.ln(3.5)

        for block in chapter.blocks:
            _render_presentation_block(pdf, block, body_fam, mono_fam, unicode_ok)

    return bytes(pdf.output())


def render_chapter_to_pdf_bytes(doc: AuditReportDocument, chapter: ReportChapter) -> bytes:
    """Render an individual chapter as a standalone styled PDF."""
    single_doc = AuditReportDocument(
        title=chapter.title,
        subtitle=chapter.subtitle or doc.subtitle,
        view=doc.view,
        audit_id=doc.audit_id,
        tool_label=doc.tool_label,
        generated_at=doc.generated_at,
        scope_label=doc.scope_label,
        status_label=doc.status_label,
        config_hash=doc.config_hash,
        catalog_label=doc.catalog_label,
        disclaimer=doc.disclaimer,
        metadata_rows=doc.metadata_rows,
        chapters=[chapter],
    )
    footer = f"{single_doc.tool_label} | {single_doc.audit_id} | Offline & Somente Leitura"
    pdf, body_fam, mono_fam, unicode_ok = _create_styled_pdf(chapter.title, footer)
    usable_w = pdf.w - pdf.l_margin - pdf.r_margin
    san = lambda s: _sanitize_for_font(s, unicode_ok)

    pdf.add_page()
    pdf.set_font(body_fam, "B", 15)
    pdf.set_text_color(15, 23, 42)
    pdf.multi_cell(usable_w, 7.5, san(chapter.title))
    pdf.set_draw_color(37, 99, 235)
    pdf.set_line_width(0.55)
    pdf.line(pdf.l_margin, pdf.get_y() + 0.8, pdf.w - pdf.r_margin, pdf.get_y() + 0.8)
    pdf.set_line_width(0.2)
    pdf.ln(3.0)
    if chapter.subtitle:
        pdf.set_font(body_fam, "", 8.8)
        pdf.set_text_color(100, 116, 139)
        pdf.multi_cell(usable_w, 4.6, san(chapter.subtitle))
        pdf.ln(3.5)

    for block in chapter.blocks:
        _render_presentation_block(pdf, block, body_fam, mono_fam, unicode_ok)
    return bytes(pdf.output())


def render_markdown_to_pdf_bytes(
    title: str,
    md_text: str,
    footer_note: str = "hermitcore | Auditoria Estática Offline e Somente Leitura",
) -> bytes:
    """Render an arbitrary Markdown document into a styled PDF byte payload."""
    pdf, body_fam, mono_fam, unicode_ok = _create_styled_pdf(title, footer_note)
    pdf.add_page()
    usable_w = pdf.w - pdf.l_margin - pdf.r_margin
    san = lambda s: _sanitize_for_font(s, unicode_ok)

    for block in parse_markdown_blocks(md_text):
        if block.kind == "h1":
            _ensure_space(pdf, 20.0)
            pdf.ln(2)
            pdf.set_font(body_fam, "B", 14.5)
            pdf.set_text_color(15, 23, 42)
            pdf.multi_cell(usable_w, 7.2, san(block.text))
            pdf.set_draw_color(37, 99, 235)
            pdf.set_line_width(0.5)
            pdf.line(pdf.l_margin, pdf.get_y() + 0.5, pdf.w - pdf.r_margin, pdf.get_y() + 0.5)
            pdf.set_line_width(0.2)
            pdf.ln(3.5)
        elif block.kind == "h2":
            _ensure_space(pdf, 16.0)
            pdf.ln(2.5)
            pdf.set_font(body_fam, "B", 11.5)
            pdf.set_text_color(30, 58, 138)
            pdf.multi_cell(usable_w, 6.0, san(block.text))
            pdf.ln(1.2)
        elif block.kind == "h3":
            _ensure_space(pdf, 14.0)
            pdf.ln(1.8)
            pdf.set_font(body_fam, "B", 10.0)
            pdf.set_text_color(51, 65, 85)
            pdf.multi_cell(usable_w, 5.2, san(block.text))
            pdf.ln(1.0)
        elif block.kind == "quote":
            _ensure_space(pdf, 14.0)
            pdf.set_fill_color(241, 245, 249)
            pdf.set_draw_color(37, 99, 235)
            pdf.set_font(body_fam, "", 8.8)
            pdf.set_text_color(30, 41, 59)
            pdf.multi_cell(usable_w, 4.8, san(_soft_break_long_tokens(block.text, 66)), border="L", fill=True)
            pdf.ln(2.2)
        elif block.kind == "code":
            _ensure_space(pdf, 14.0)
            pdf.set_fill_color(248, 250, 252)
            pdf.set_draw_color(203, 213, 225)
            pdf.set_font(mono_fam, "", 7.8)
            pdf.set_text_color(15, 23, 42)
            pdf.multi_cell(usable_w, 4.1, san(block.text), border=1, fill=True)
            pdf.ln(2.2)
        elif block.kind == "bullet":
            pdf.set_font(body_fam, "", 8.8)
            pdf.set_text_color(30, 41, 59)
            pdf.set_x(pdf.l_margin + 3)
            pdf.multi_cell(usable_w - 3, 4.6, san(_soft_break_long_tokens(block.text, 58)))
            pdf.ln(0.6)
        elif block.kind == "paragraph":
            pdf.set_font(body_fam, "", 9.0)
            pdf.set_text_color(30, 41, 59)
            pdf.multi_cell(usable_w, 4.8, san(_soft_break_long_tokens(block.text, 62)))
            pdf.ln(1.8)
        elif block.kind == "table" and block.rows:
            _render_table(pdf, block.rows[0], block.rows[1:], body_fam, unicode_ok)
            pdf.ln(2.5)
    return bytes(pdf.output())


def export_pdfs_for_audit_dir(
    audit_dir: Path,
    mode: str = "all",
    audited_roots: list[Path] | None = None,
    view: str = "full",
    result: Any | None = None,
    config: Any | None = None,
) -> list[Path]:
    """Generate professional PDF reports inside `<audit_dir>/pdf/` from consolidated audit data.

    `mode`: `'all'`, `'individual'`, or `'dossier'`.
    `view`: `'full'`, `'executive'`, or `'technical'`.
    """
    if mode not in ("all", "individual", "dossier"):
        raise ValueError(f"Invalid PDF export mode '{mode}' (expected 'all', 'individual', or 'dossier').")
    if view not in VALID_REPORT_VIEWS:
        raise ValueError(f"Invalid PDF view '{view}' (expected one of {VALID_REPORT_VIEWS}).")
    if not audit_dir.exists() or not audit_dir.is_dir():
        raise FileNotFoundError(f"Audit directory does not exist: {audit_dir}")

    _import_fpdf()

    safety_roots: list[Path] = list(audited_roots or [])
    if not safety_roots:
        meta_path = audit_dir / "metadata" / "audit_metadata.json"
        if meta_path.is_file():
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if meta.get("root_path"):
                    cand = Path(str(meta["root_path"]))
                    if cand.exists():
                        safety_roots.append(cand)
            except Exception:
                pass

    if result is not None:
        doc = build_presentation_from_result(
            result=result,
            config=config,
            view=view,
            output_parent=audit_dir.parent,
        )
    else:
        doc = build_presentation_from_audit_dir(audit_dir=audit_dir, view=view)

    generated: list[Path] = []
    if mode in ("all", "dossier"):
        suffix = "" if view == "full" else f"_{view}"
        dossier_name = f"audit_report{suffix}.pdf"
        dossier_bytes = render_document_to_pdf_bytes(doc)
        generated.append(atomic_write_bytes(audit_dir, f"pdf/{dossier_name}", dossier_bytes, safety_roots))

    if mode in ("all", "individual"):
        for idx, chapter in enumerate(doc.chapters, start=1):
            ch_bytes = render_chapter_to_pdf_bytes(doc, chapter)
            fname = f"pdf/{idx:02d}_{chapter.chapter_id}.pdf"
            generated.append(atomic_write_bytes(audit_dir, fname, ch_bytes, safety_roots))

    return generated
