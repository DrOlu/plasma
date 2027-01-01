#!/usr/bin/env python3
"""Build the Plasma Product Guide and Operations Guide PDFs.

Sources live beside this script in tools/guides/*.md.  The renderer is a
small, dependency-light Markdown subset (headings, paragraphs, bullets,
tables, fenced code) built on ReportLab so the guides stay reproducible in
CI and use current version numbers from the front matter.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    KeepTogether,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    XPreformatted,
)
from reportlab.platypus.flowables import HRFlowable
from reportlab.platypus.tableofcontents import TableOfContents

ROOT = Path(__file__).resolve().parent.parent
GUIDES = ROOT / "tools" / "guides"

INK = colors.HexColor("#141111")
TEAL = colors.HexColor("#0f766e")
YELLOW = colors.HexColor("#f2c94c")
PAPER = colors.HexColor("#fff9ec")
MUTED = colors.HexColor("#5b6470")
LINE = colors.HexColor("#d8d1bf")
CODE_BG = colors.HexColor("#f7f4ea")


def parse_front_matter(text: str):
    meta = {}
    if text.startswith("---"):
        _, fm, body = text.split("---", 2)
        for line in fm.strip().splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                meta[key.strip().lower()] = value.strip()
        text = body.lstrip("\n")
    return meta, text


def inline(text: str, size: float = 9.5) -> str:
    parts = text.split("`")
    out = []
    for index, part in enumerate(parts):
        if index % 2 == 1:
            out.append(
                f'<font name="Courier" size="{max(7.2, size - 0.9)}">'
                f"{escape(part)}</font>"
            )
        else:
            escaped = escape(part)
            escaped = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", escaped)
            out.append(escaped)
    return "".join(out)


def is_separator(line: str) -> bool:
    cells = [c.strip() for c in line.strip().strip("|").split("|")]
    return bool(cells) and all(re.fullmatch(r":?-{2,}:?", c) for c in cells)


def parse_blocks(text: str):
    blocks = []
    lines = text.splitlines()
    i = 0
    para = []

    def flush_para():
        if para:
            blocks.append(("p", " ".join(x.strip() for x in para)))
            para.clear()

    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if stripped.startswith("```"):
            flush_para()
            i += 1
            code = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code.append(lines[i])
                i += 1
            i += 1
            blocks.append(("code", "\n".join(code)))
            continue
        if stripped.startswith("|") and i + 1 < len(lines) and \
                is_separator(lines[i + 1]):
            flush_para()
            rows = []
            header = [c.strip() for c in stripped.strip("|").split("|")]
            i += 2
            while i < len(lines) and lines[i].strip().startswith("|"):
                rows.append([c.strip() for c in
                             lines[i].strip().strip("|").split("|")])
                i += 1
            blocks.append(("table", (header, rows)))
            continue
        if stripped.startswith("# "):
            flush_para()
            blocks.append(("h1", stripped[2:].strip()))
            i += 1
            continue
        if stripped.startswith("## "):
            flush_para()
            blocks.append(("h2", stripped[3:].strip()))
            i += 1
            continue
        if stripped.startswith("### "):
            flush_para()
            blocks.append(("h3", stripped[4:].strip()))
            i += 1
            continue
        if stripped.startswith("- "):
            flush_para()
            items = []
            while i < len(lines) and lines[i].strip().startswith("- "):
                items.append(lines[i].strip()[2:].strip())
                i += 1
            blocks.append(("bullets", items))
            continue
        if re.match(r"^\d+\.\s+", stripped):
            flush_para()
            items = []
            while i < len(lines):
                m = re.match(r"^(\d+)\.\s+(.*)$", lines[i].strip())
                if not m:
                    break
                items.append((m.group(1), m.group(2).strip()))
                i += 1
            blocks.append(("numbered", items))
            continue
        if not stripped:
            flush_para()
            i += 1
            continue
        para.append(line)
        i += 1
    flush_para()
    return blocks


class GuideDoc(BaseDocTemplate):
    def __init__(self, filename, *, title, header, version, **kw):
        super().__init__(
            str(filename), pagesize=A4, leftMargin=2.0 * cm,
            rightMargin=2.0 * cm, topMargin=1.9 * cm,
            bottomMargin=1.9 * cm, title=title,
            author="Hyperspace / Plasma", subject=f"Plasma {version}",
            **kw
        )
        self.header_text = header
        self.version = version
        cover_frame = Frame(2.0 * cm, 1.8 * cm, A4[0] - 4.0 * cm,
                            A4[1] - 3.6 * cm, id="cover")
        body_frame = Frame(2.0 * cm, 1.75 * cm, A4[0] - 4.0 * cm,
                           A4[1] - 3.65 * cm, id="body")
        self.addPageTemplates([
            PageTemplate(id="cover", frames=[cover_frame],
                         onPage=self._cover_page),
            PageTemplate(id="body", frames=[body_frame],
                         onPage=self._body_page),
        ])

    def _cover_page(self, canvas, doc):
        width, height = A4
        canvas.saveState()
        canvas.setFillColor(PAPER)
        canvas.rect(0, 0, width, height, stroke=0, fill=1)
        canvas.setFillColor(INK)
        canvas.rect(0, height - 1.45 * cm, width, 1.45 * cm, stroke=0, fill=1)
        canvas.setFillColor(colors.white)
        canvas.setFont("Helvetica-Bold", 10)
        canvas.drawString(2.0 * cm, height - 0.95 * cm, "HYPERSPACE / PLASMA")
        canvas.setFillColor(YELLOW)
        canvas.rect(0, 0, 0.55 * cm, height, stroke=0, fill=1)
        canvas.setFillColor(INK)
        canvas.setFont("Helvetica-Bold", 8.5)
        canvas.drawString(2.0 * cm, 1.25 * cm, "PLASMA " + self.version)
        canvas.drawRightString(width - 2.0 * cm, 1.25 * cm, "01")
        canvas.restoreState()

    def _body_page(self, canvas, doc):
        width, height = A4
        canvas.saveState()
        canvas.setFillColor(TEAL)
        canvas.setFont("Helvetica-Bold", 8.5)
        canvas.drawString(2.0 * cm, height - 1.15 * cm, self.header_text)
        canvas.setFillColor(MUTED)
        canvas.setFont("Helvetica", 8.5)
        canvas.drawRightString(width - 2.0 * cm, height - 1.15 * cm,
                               "Hyperspace / plasma - " + self.version)
        canvas.setStrokeColor(LINE)
        canvas.setLineWidth(0.6)
        canvas.line(2.0 * cm, height - 1.32 * cm,
                    width - 2.0 * cm, height - 1.32 * cm)
        canvas.line(2.0 * cm, 1.42 * cm, width - 2.0 * cm, 1.42 * cm)
        canvas.setFont("Helvetica", 7.8)
        canvas.setFillColor(MUTED)
        canvas.drawString(2.0 * cm, 1.05 * cm,
                          "Hyperspace / Plasma - " + self.version)
        canvas.drawRightString(width - 2.0 * cm, 1.05 * cm,
                               f"{doc.page:02d}")
        canvas.restoreState()

    def afterFlowable(self, flowable):
        entry = getattr(flowable, "_toc_entry", None)
        if entry is not None:
            self.notify("TOCEntry", (entry[0], entry[1], self.page))


def styles():
    return {
        "eyebrow": ParagraphStyle(
            "Eyebrow", fontName="Helvetica-Bold", fontSize=10,
            leading=13, textColor=TEAL, spaceAfter=8, tracking=1),
        "cover_title": ParagraphStyle(
            "CoverTitle", fontName="Helvetica-Bold", fontSize=58,
            leading=60, textColor=INK, spaceAfter=4),
        "cover_sub": ParagraphStyle(
            "CoverSub", fontName="Helvetica-Bold", fontSize=18,
            leading=23, textColor=INK, spaceAfter=16),
        "meta_label": ParagraphStyle(
            "MetaLabel", fontName="Helvetica-Bold", fontSize=7.5,
            leading=10, textColor=MUTED),
        "meta_value": ParagraphStyle(
            "MetaValue", fontName="Helvetica-Bold", fontSize=10.5,
            leading=14, textColor=INK),
        "tagline": ParagraphStyle(
            "Tagline", fontName="Helvetica-Bold", fontSize=11.5,
            leading=16, textColor=TEAL, spaceBefore=16, spaceAfter=8),
        "blurb": ParagraphStyle(
            "Blurb", fontName="Helvetica", fontSize=9.5, leading=13.5,
            textColor=MUTED, spaceAfter=4),
        "toc_title": ParagraphStyle(
            "TOCTitle", fontName="Helvetica-Bold", fontSize=22,
            leading=26, textColor=INK, spaceAfter=12),
        "h1": ParagraphStyle(
            "H1", fontName="Helvetica-Bold", fontSize=18, leading=22,
            textColor=INK, spaceBefore=4, spaceAfter=4),
        "h2": ParagraphStyle(
            "H2", fontName="Helvetica-Bold", fontSize=12, leading=16,
            textColor=TEAL, spaceBefore=11, spaceAfter=4),
        "h3": ParagraphStyle(
            "H3", fontName="Helvetica-Bold", fontSize=10.3, leading=14,
            textColor=INK, spaceBefore=7, spaceAfter=3),
        "body": ParagraphStyle(
            "Body", fontName="Helvetica", fontSize=9.4, leading=13.6,
            textColor=colors.HexColor("#1f2937"), alignment=TA_LEFT,
            spaceAfter=5),
        "bullet": ParagraphStyle(
            "Bullet", fontName="Helvetica", fontSize=9.4, leading=13.2,
            textColor=colors.HexColor("#1f2937"), leftIndent=14,
            bulletIndent=3, spaceAfter=2.5),
        "code": ParagraphStyle(
            "Code", fontName="Courier", fontSize=8.1, leading=11.0,
            textColor=colors.HexColor("#111827"), backColor=CODE_BG,
            borderColor=LINE, borderWidth=0.5, borderPadding=6,
            spaceBefore=4, spaceAfter=8),
        "cell": ParagraphStyle(
            "Cell", fontName="Helvetica", fontSize=8.1, leading=11.0,
            textColor=colors.HexColor("#1f2937")),
        "cell_head": ParagraphStyle(
            "CellHead", fontName="Helvetica-Bold", fontSize=8.1,
            leading=11.0, textColor=colors.white),
    }


def build(source: Path, out_paths, *, header: str):
    meta, text = parse_front_matter(source.read_text(encoding="utf-8"))
    version = meta.get("version", "v2.4.0")
    st = styles()
    story = []
    # Cover
    story.append(Spacer(1, 1.4 * cm))
    story.append(Paragraph(escape(meta.get("eyebrow", "GUIDE")),
                           st["eyebrow"]))
    story.append(Paragraph(escape(meta.get("title", "Plasma")),
                           st["cover_title"]))
    story.append(Paragraph(escape(meta.get("subtitle", "")),
                           st["cover_sub"]))
    meta_table = Table(
        [[Paragraph("VERSION", st["meta_label"]),
          Paragraph("PLATFORM", st["meta_label"]),
          Paragraph("DATE", st["meta_label"])],
         [Paragraph(escape(version), st["meta_value"]),
          Paragraph(escape(meta.get("platform", "Windows x64")),
                    st["meta_value"]),
          Paragraph(escape(meta.get("date", "")), st["meta_value"])]],
        colWidths=[3.6 * cm, 8.2 * cm, 5.2 * cm])
    meta_table.setStyle(TableStyle([
        ("LINEABOVE", (0, 0), (-1, 0), 1.2, INK),
        ("LINEBELOW", (0, 0), (-1, 0), 0.5, LINE),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(meta_table)
    story.append(Paragraph(escape(meta.get("tagline", "")),
                           st["tagline"]))
    story.append(Paragraph(escape(meta.get("blurb", "")), st["blurb"]))
    story.append(NextPageTemplate("body"))
    story.append(PageBreak())
    # Contents
    story.append(Paragraph("Contents", st["toc_title"]))
    toc = TableOfContents()
    toc.dotsMinLevel = 0
    toc.levelStyles = [
        ParagraphStyle(name="TOC0", fontName="Helvetica-Bold", fontSize=9.8,
                       leading=12.8, textColor=INK, spaceBefore=2, leftIndent=0),
        ParagraphStyle(name="TOC1", fontName="Helvetica", fontSize=8.8,
                       leading=11.3, textColor=MUTED, leftIndent=14),
    ]
    story.append(toc)
    story.append(PageBreak())
    # Sections
    blocks = parse_blocks(text)
    first_h1 = True
    for kind, value in blocks:
        if kind == "h1":
            if not first_h1:
                story.append(PageBreak())
            first_h1 = False
            p = Paragraph(inline(value, 18), st["h1"])
            p._toc_entry = (0, value.replace("`", ""))
            story.append(p)
            story.append(HRFlowable(width="100%", thickness=1.2, color=TEAL,
                                    spaceBefore=2, spaceAfter=9))
        elif kind == "h2":
            p = Paragraph(inline(value, 12), st["h2"])
            p._toc_entry = (1, value.replace("`", ""))
            story.append(p)
        elif kind == "h3":
            story.append(Paragraph(inline(value, 10.3), st["h3"]))
        elif kind == "p":
            story.append(Paragraph(inline(value, 9.4), st["body"]))
        elif kind == "bullets":
            for item in value:
                story.append(Paragraph(inline(item, 9.4), st["bullet"],
                                       bulletText="\u2022"))
            story.append(Spacer(1, 3))
        elif kind == "numbered":
            for number, item in value:
                story.append(Paragraph(inline(item, 9.4), st["bullet"],
                                       bulletText=number + "."))
            story.append(Spacer(1, 3))
        elif kind == "code":
            story.append(XPreformatted(escape(value), st["code"]))
        elif kind == "table":
            header_cells, rows = value
            ncols = max(len(header_cells), max((len(r) for r in rows),
                                               default=0))
            data = [[Paragraph(inline(c, 8.1), st["cell_head"])
                     for c in header_cells + [""] * (ncols -
                                                     len(header_cells))]]
            for row in rows:
                padded = row + [""] * (ncols - len(row))
                data.append([Paragraph(inline(c, 8.1), st["cell"])
                             for c in padded])
            total_width = A4[0] - 4.0 * cm
            widths = [total_width / ncols] * ncols
            table = Table(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
            style = [
                ("BACKGROUND", (0, 0), (-1, 0), TEAL),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.4, LINE),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
            for idx in range(1, len(data)):
                if idx % 2 == 0:
                    style.append(("BACKGROUND", (0, idx), (-1, idx),
                                  colors.HexColor("#fbf9f3")))
            table.setStyle(TableStyle(style))
            story.append(table)
            story.append(Spacer(1, 8))
    # Write all outputs; multiBuild fills the TOC page numbers consistently.
    first_out = out_paths[0]
    first_out.parent.mkdir(parents=True, exist_ok=True)
    doc = GuideDoc(first_out, title=f"{header} - {version}",
                   header=header, version=version)
    doc.multiBuild(story)
    for extra in out_paths[1:]:
        extra.parent.mkdir(parents=True, exist_ok=True)
        extra.write_bytes(first_out.read_bytes())
    return {"source": str(source), "outputs": [str(p) for p in out_paths],
            "bytes": first_out.stat().st_size}


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    which = args[0] if args else "all"
    built = []
    if which in ("all", "product"):
        built.append(build(
            GUIDES / "product.md",
            [ROOT / "docs" / "Plasma_Product_Guide.pdf",
             ROOT / "website" / "Plasma_Product_Guide.pdf"],
            header="Plasma Product Guide"))
    if which in ("all", "operations"):
        built.append(build(
            GUIDES / "operations.md",
            [ROOT / "docs" / "Plasma_Operations_Guide.pdf",
             ROOT / "website" / "Plasma_Operations_Guide.pdf"],
            header="Plasma Operations Guide"))
    for item in built:
        print(item)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
