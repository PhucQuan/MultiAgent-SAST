"""Dựng tài liệu Word: kiến trúc, ý tưởng khoa học và hướng triển khai Aegis v3 (nhiều sơ đồ, ít chữ)."""
from __future__ import annotations

import json
from pathlib import Path

from docx import Document
from docx.enum.section import WD_ORIENT  # noqa: F401
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parents[2]
FIGS = ROOT / "docs/thesis/figs"
import os

OUT = Path(os.environ.get("AEGIS_OUT") or ROOT / "docs/thesis/123-kien-truc-y-tuong-huong-trien-khai-aegis-v3.docx")
BODY = os.environ.get("AEGIS_BODY", "body.py")
HEADER = os.environ.get("AEGIS_HEADER", "Aegis v3 · Kiến trúc, ý tưởng khoa học và hướng triển khai")
FONT = "Times New Roman"
NAVY = RGBColor(0x1E, 0x3A, 0x8A)

doc = Document()
sec = doc.sections[0]
sec.page_width, sec.page_height = Cm(21), Cm(29.7)
sec.left_margin, sec.right_margin, sec.top_margin, sec.bottom_margin = Cm(2.5), Cm(2.0), Cm(2.2), Cm(2.0)


def set_font(run_or_style, size=None, bold=None, italic=None, color=None):
    f = run_or_style.font
    f.name = FONT
    el = run_or_style.element if hasattr(run_or_style, "element") else run_or_style._element
    rpr = el.get_or_add_rPr() if hasattr(el, "get_or_add_rPr") else None
    if rpr is not None:
        rf = rpr.find(qn("w:rFonts"))
        if rf is None:
            rf = OxmlElement("w:rFonts")
            rpr.append(rf)
        for a in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
            rf.set(qn(a), FONT)
    if size:
        f.size = Pt(size)
    if bold is not None:
        f.bold = bold
    if italic is not None:
        f.italic = italic
    if color is not None:
        f.color.rgb = color


st = doc.styles
set_font(st["Normal"], 12)
st["Normal"].paragraph_format.space_after = Pt(4)
st["Normal"].paragraph_format.line_spacing = 1.15
for name, size, before in (("Heading 1", 16, 16), ("Heading 2", 13.5, 10)):
    s = st[name]
    set_font(s, size, True, False, NAVY)
    s.paragraph_format.space_before = Pt(before)
    s.paragraph_format.space_after = Pt(6)
    s.paragraph_format.keep_with_next = True
set_font(st["List Bullet"], 12)

fig_n = [0]
tab_n = [0]


def para(text="", bold=False, italic=False, size=None, align=None, color=None, after=None):
    p = doc.add_paragraph()
    r = p.add_run(text)
    set_font(r, size, bold, italic, color)
    if align:
        p.alignment = align
    if after is not None:
        p.paragraph_format.space_after = Pt(after)
    return p


def bullets(items):
    for t in items:
        p = doc.add_paragraph(style="List Bullet")
        r = p.add_run(t)
        set_font(r, 12)
        p.paragraph_format.space_after = Pt(2)


def figure(name, caption, width_cm=16.0):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.keep_with_next = True
    p.add_run().add_picture(str(FIGS / name), width=Cm(width_cm))
    fig_n[0] += 1
    para(f"Hình {fig_n[0]}. {caption}", italic=True, size=10.5, align=WD_ALIGN_PARAGRAPH.CENTER, after=10)


def shade(cell, hex_fill):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_fill)
    tcPr.append(shd)


def table(caption, header, rows, widths_cm, font=10.5, align_center_cols=()):
    tab_n[0] += 1
    p = para(f"Bảng {tab_n[0]}. {caption}", bold=True, size=11, after=3)
    p.paragraph_format.keep_with_next = True
    t = doc.add_table(rows=1, cols=len(header))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.autofit = False
    for i, h in enumerate(header):
        c = t.rows[0].cells[i]
        c.width = Cm(widths_cm[i])
        shade(c, "1E3A8A")
        c.paragraphs[0].text = ""
        r = c.paragraphs[0].add_run(h)
        set_font(r, font, True, None, RGBColor(255, 255, 255))
    for ri, row in enumerate(rows):
        cells = t.add_row().cells
        for i, v in enumerate(row):
            cells[i].width = Cm(widths_cm[i])
            if ri % 2 == 1:
                shade(cells[i], "F1F5F9")
            cells[i].paragraphs[0].text = ""
            r = cells[i].paragraphs[0].add_run(str(v))
            set_font(r, font)
            cells[i].paragraphs[0].paragraph_format.space_after = Pt(1)
            if i in align_center_cols:
                cells[i].paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.CENTER
    tr = t.rows[0]._tr.get_or_add_trPr()
    th = OxmlElement("w:tblHeader")
    th.set(qn("w:val"), "true")
    tr.append(th)
    doc.add_paragraph().paragraph_format.space_after = Pt(4)


# header / footer
hp = sec.header.paragraphs[0]
hr = hp.add_run(HEADER)
set_font(hr, 9, False, True, RGBColor(0x64, 0x74, 0x8B))
fp = sec.footer.paragraphs[0]
fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
run = fp.add_run()
set_font(run, 9)
for tag, txt in (("begin", None), (None, "PAGE"), ("end", None)):
    if tag:
        el = OxmlElement("w:fldChar")
        el.set(qn("w:fldCharType"), tag)
    else:
        el = OxmlElement("w:instrText")
        el.set(qn("xml:space"), "preserve")
        el.text = txt
    run._r.append(el)

exec(compile(Path(__file__).with_name(BODY).read_text(encoding="utf-8"), "body.py", "exec"))
