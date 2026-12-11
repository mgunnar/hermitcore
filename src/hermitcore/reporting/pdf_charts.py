"""Native vector chart rendering for PDF reports using fpdf2 primitives (zero extra dependencies)."""

from __future__ import annotations

from typing import Any, Callable

from hermitcore.reporting.presentation_models import ChartSpec

SanitizeFn = Callable[[str], str]


def estimate_chart_height(spec: ChartSpec) -> float:
    """Return required vertical space in mm to prevent charts from splitting awkwardly across pages."""
    if spec.chart_type == "matrix_heatmap":
        return 18.0 + (len(spec.matrix_rows) + 1) * 7.5 + 8.0
    n_bars = max(1, len(spec.labels))
    return 18.0 + n_bars * 8.0 + 8.0


def render_vector_chart(
    pdf: Any,
    spec: ChartSpec,
    body_font: str,
    sanitize: SanitizeFn,
) -> None:
    """Render a crisp, print-friendly vector chart directly onto the current PDF page."""
    usable_w = pdf.w - pdf.l_margin - pdf.r_margin
    needed_h = estimate_chart_height(spec)
    if pdf.get_y() + needed_h > pdf.h - pdf.b_margin:
        pdf.add_page()

    box_x = pdf.l_margin
    box_y = pdf.get_y()

    # Subtle card frame around chart
    pdf.set_fill_color(250, 251, 253)
    pdf.set_draw_color(226, 232, 240)
    pdf.set_line_width(0.25)
    pdf.rect(box_x, box_y, usable_w, needed_h, style="DF")

    # Title & subtitle
    pdf.set_xy(box_x + 4, box_y + 3)
    pdf.set_font(body_font, "B", 9.5)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(usable_w - 8, 5, sanitize(spec.title), new_x="LMARGIN", new_y="NEXT")
    if spec.subtitle:
        pdf.set_x(box_x + 4)
        pdf.set_font(body_font, "", 7.5)
        pdf.set_text_color(100, 116, 139)
        pdf.cell(usable_w - 8, 4, sanitize(spec.subtitle), new_x="LMARGIN", new_y="NEXT")

    inner_y = box_y + 14.5
    if spec.chart_type == "matrix_heatmap":
        _draw_matrix_heatmap(pdf, spec, box_x + 5, inner_y, usable_w - 10, body_font, sanitize)
    else:
        _draw_horizontal_bars(pdf, spec, box_x + 5, inner_y, usable_w - 10, body_font, sanitize)

    pdf.set_y(box_y + needed_h + 4.0)


def _draw_horizontal_bars(
    pdf: Any,
    spec: ChartSpec,
    x: float,
    y: float,
    width: float,
    body_font: str,
    sanitize: SanitizeFn,
) -> None:
    if not spec.labels:
        return
    max_val = max(spec.values) if spec.values else 0
    total = sum(spec.values) if spec.values else 0
    label_w = min(56.0, width * 0.34)
    val_w = 24.0
    bar_max_w = max(20.0, width - label_w - val_w - 4.0)
    bar_x = x + label_w + 2.0
    row_h = 8.0

    # Faint vertical reference gridlines (25%, 50%, 75%, 100%)
    pdf.set_draw_color(226, 232, 240)
    pdf.set_line_width(0.15)
    grid_h = len(spec.labels) * row_h
    for frac in (0.25, 0.5, 0.75, 1.0):
        gx = bar_x + bar_max_w * frac
        pdf.line(gx, y, gx, y + grid_h)

    for idx, label in enumerate(spec.labels):
        val = spec.values[idx] if idx < len(spec.values) else 0
        color = spec.colors[idx] if idx < len(spec.colors) else (37, 99, 235)
        ry = y + idx * row_h

        # Label
        pdf.set_xy(x, ry + 1.0)
        pdf.set_font(body_font, "", 8)
        pdf.set_text_color(30, 41, 59)
        short_lbl = label if len(label) <= 30 else label[:27] + "..."
        pdf.cell(label_w, 5.2, sanitize(short_lbl), align="R")

        # Track background
        pdf.set_fill_color(241, 245, 249)
        pdf.rect(bar_x, ry + 1.4, bar_max_w, 4.6, style="F")

        # Value bar
        if max_val > 0 and val > 0:
            bw = max(1.8, (val / max_val) * bar_max_w)
            pdf.set_fill_color(*color)
            pdf.rect(bar_x, ry + 1.4, bw, 4.6, style="F")

        # Exact numeric value + share
        pct = f" ({round((val / total) * 100)}%)" if total > 0 and val > 0 else ""
        pdf.set_xy(bar_x + bar_max_w + 2.0, ry + 1.0)
        pdf.set_font(body_font, "B", 7.8)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(val_w, 5.2, sanitize(f"{val}{pct}"), align="L")


def _draw_matrix_heatmap(
    pdf: Any,
    spec: ChartSpec,
    x: float,
    y: float,
    width: float,
    body_font: str,
    sanitize: SanitizeFn,
) -> None:
    if not spec.matrix_rows or not spec.matrix_cols:
        return
    row_lbl_w = 38.0
    col_w = (width - row_lbl_w) / max(1, len(spec.matrix_cols))
    cell_h = 7.2
    max_cell = max((v for row in spec.matrix_values for v in row), default=0)

    # Column header row
    pdf.set_fill_color(30, 58, 138)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font(body_font, "B", 8)
    pdf.set_xy(x, y)
    pdf.cell(row_lbl_w, cell_h, sanitize("Severidade \\ Confiança"), border=1, align="C", fill=True)
    for col_idx, col_name in enumerate(spec.matrix_cols):
        pdf.set_xy(x + row_lbl_w + col_idx * col_w, y)
        pdf.cell(col_w, cell_h, sanitize(col_name), border=1, align="C", fill=True)

    # Data rows
    for r_idx, row_name in enumerate(spec.matrix_rows):
        ry = y + (r_idx + 1) * cell_h
        pdf.set_fill_color(241, 245, 249)
        pdf.set_text_color(15, 23, 42)
        pdf.set_font(body_font, "B", 8)
        pdf.set_xy(x, ry)
        pdf.cell(row_lbl_w, cell_h, sanitize(row_name), border=1, align="L", fill=True)

        row_vals = spec.matrix_values[r_idx] if r_idx < len(spec.matrix_values) else []
        for c_idx in range(len(spec.matrix_cols)):
            val = row_vals[c_idx] if c_idx < len(row_vals) else 0
            if val == 0:
                pdf.set_fill_color(255, 255, 255)
                pdf.set_text_color(148, 163, 184)
            else:
                intensity = val / max(1, max_cell)
                # Subtle heat tint: red-ish for Critical/High, blue-ish for Medium/Low/Info
                if row_name in ("Critical", "High"):
                    r = 254
                    g = int(242 - intensity * 82)
                    b = int(242 - intensity * 82)
                    pdf.set_fill_color(r, g, b)
                    pdf.set_text_color(153, 27, 27)
                else:
                    r = int(239 - intensity * 45)
                    g = int(246 - intensity * 30)
                    b = 255
                    pdf.set_fill_color(r, g, b)
                    pdf.set_text_color(30, 58, 138)
            pdf.set_font(body_font, "B" if val > 0 else "", 8.2)
            pdf.set_xy(x + row_lbl_w + c_idx * col_w, ry)
            pdf.cell(col_w, cell_h, str(val), border=1, align="C", fill=True)
