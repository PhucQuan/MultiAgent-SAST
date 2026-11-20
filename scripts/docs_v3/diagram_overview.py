"""Sơ đồ tổng quan Aegis theo phong cách sơ đồ kiến trúc có biểu tượng (vẽ bằng matplotlib, không cần ảnh ngoài)."""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
from matplotlib.patches import Circle, Ellipse, FancyArrowPatch, FancyBboxPatch, Polygon, Rectangle, Wedge

sys.path.insert(0, str(Path(__file__).parent))
from diagrams import OUT, PAL, new  # noqa: E402

OR = "#EA7A1B"      # màu mũi tên luồng dữ liệu
DARK = "#1F2937"
STATUS = {"done": "#16A34A", "wip": "#F59E0B", "todo": "#9CA3AF"}


def txt(ax, x, y, t, fs=8, c="#334155", ha="center", bold=False, italic=False):
    ax.text(x, y, t, ha=ha, va="center", fontsize=fs, color=c, fontweight="bold" if bold else "normal",
            style="italic" if italic else "normal", linespacing=1.25, zorder=9)


def top(fn):
    """Đưa mọi nét vẽ của biểu tượng lên trên khối nền."""
    def wrapped(ax, *a, **k):
        n_p, n_l = len(ax.patches), len(ax.lines)
        fn(ax, *a, **k)
        for art in list(ax.patches)[n_p:] + list(ax.lines)[n_l:]:
            art.set_zorder(8)
    return wrapped


# ---------- biểu tượng ----------
def ic_person(ax, cx, cy, s, col):
    ax.add_patch(Circle((cx, cy + 0.22 * s), 0.17 * s, fc=col, ec="none"))
    ax.add_patch(Wedge((cx, cy - 0.28 * s), 0.34 * s, 0, 180, fc=col, ec="none"))


def ic_folder(ax, cx, cy, s, col):
    ax.add_patch(Rectangle((cx - 0.4 * s, cy - 0.3 * s), 0.8 * s, 0.55 * s, fc=col, ec="none"))
    ax.add_patch(Rectangle((cx - 0.4 * s, cy + 0.24 * s), 0.32 * s, 0.12 * s, fc=col, ec="none"))


def ic_gear(ax, cx, cy, s, col):
    for k in range(8):
        a = k * np.pi / 4
        ax.plot([cx + 0.28 * s * np.cos(a), cx + 0.42 * s * np.cos(a)], [cy + 0.28 * s * np.sin(a), cy + 0.42 * s * np.sin(a)],
                color=col, lw=2.6, solid_capstyle="butt")
    ax.add_patch(Circle((cx, cy), 0.27 * s, fc="none", ec=col, lw=2.2))
    ax.add_patch(Circle((cx, cy), 0.1 * s, fc=col, ec="none"))


def ic_target(ax, cx, cy, s, col):
    ax.add_patch(Circle((cx, cy), 0.4 * s, fc="none", ec=col, lw=1.8))
    ax.add_patch(Circle((cx, cy), 0.24 * s, fc="none", ec=col, lw=1.8))
    ax.add_patch(Circle((cx, cy), 0.08 * s, fc=col, ec="none"))


def ic_magnifier(ax, cx, cy, s, col):
    ax.add_patch(Circle((cx - 0.08 * s, cy + 0.08 * s), 0.26 * s, fc="none", ec=col, lw=2.2))
    ax.plot([cx + 0.11 * s, cx + 0.38 * s], [cy - 0.11 * s, cy - 0.38 * s], color=col, lw=3, solid_capstyle="round")


def ic_pencil(ax, cx, cy, s, col):
    ax.plot([cx - 0.3 * s, cx + 0.22 * s], [cy - 0.3 * s, cy + 0.22 * s], color=col, lw=4.2, solid_capstyle="butt")
    ax.add_patch(Polygon([(cx + 0.26 * s, cy + 0.26 * s), (cx + 0.38 * s, cy + 0.38 * s), (cx + 0.18 * s, cy + 0.34 * s)], fc=col, ec="none"))
    ax.plot([cx - 0.38 * s, cx - 0.1 * s], [cy - 0.4 * s, cy - 0.4 * s], color=col, lw=1.4)


def ic_clip(ax, cx, cy, s, col):
    ax.add_patch(Rectangle((cx - 0.27 * s, cy - 0.38 * s), 0.54 * s, 0.74 * s, fc="white", ec=col, lw=1.6))
    ax.add_patch(Rectangle((cx - 0.13 * s, cy + 0.3 * s), 0.26 * s, 0.12 * s, fc=col, ec="none"))
    for dy in (0.12, -0.04, -0.2):
        ax.plot([cx - 0.15 * s, cx + 0.15 * s], [cy + dy * s, cy + dy * s], color=col, lw=1.2)


def ic_shield(ax, cx, cy, s, col):
    ax.add_patch(Polygon([(cx - 0.32 * s, cy + 0.36 * s), (cx + 0.32 * s, cy + 0.36 * s), (cx + 0.32 * s, cy - 0.04 * s),
                          (cx, cy - 0.42 * s), (cx - 0.32 * s, cy - 0.04 * s)], fc=col, ec="none"))
    ax.plot([cx - 0.14 * s, cx - 0.03 * s, cx + 0.17 * s], [cy, cy - 0.12 * s, cy + 0.16 * s], color="white", lw=2)


def ic_scales(ax, cx, cy, s, col):
    ax.plot([cx, cx], [cy - 0.38 * s, cy + 0.36 * s], color=col, lw=1.8)
    ax.plot([cx - 0.36 * s, cx + 0.36 * s], [cy + 0.28 * s, cy + 0.28 * s], color=col, lw=1.8)
    ax.plot([cx - 0.2 * s, cx + 0.2 * s], [cy - 0.4 * s, cy - 0.4 * s], color=col, lw=2.2)
    for sx in (-1, 1):
        x = cx + sx * 0.32 * s
        ax.plot([x, x - 0.14 * s, x + 0.14 * s, x], [cy + 0.28 * s, cy - 0.02 * s, cy - 0.02 * s, cy + 0.28 * s], color=col, lw=1)
        ax.add_patch(Wedge((x, cy - 0.02 * s), 0.16 * s, 180, 360, fc=col, ec="none"))


def ic_book(ax, cx, cy, s, col):
    ax.add_patch(Polygon([(cx - 0.4 * s, cy + 0.3 * s), (cx, cy + 0.2 * s), (cx, cy - 0.3 * s), (cx - 0.4 * s, cy - 0.2 * s)], fc="white", ec=col, lw=1.6))
    ax.add_patch(Polygon([(cx + 0.4 * s, cy + 0.3 * s), (cx, cy + 0.2 * s), (cx, cy - 0.3 * s), (cx + 0.4 * s, cy - 0.2 * s)], fc="white", ec=col, lw=1.6))


def ic_db(ax, cx, cy, s, col):
    ax.add_patch(Rectangle((cx - 0.3 * s, cy - 0.3 * s), 0.6 * s, 0.55 * s, fc=col, ec="none"))
    ax.add_patch(Ellipse((cx, cy - 0.3 * s), 0.6 * s, 0.2 * s, fc=col, ec="none"))
    ax.add_patch(Ellipse((cx, cy + 0.25 * s), 0.6 * s, 0.2 * s, fc="white", ec=col, lw=1.4))


def ic_cube(ax, cx, cy, s, col):
    ax.add_patch(Polygon([(cx, cy + 0.4 * s), (cx + 0.36 * s, cy + 0.2 * s), (cx + 0.36 * s, cy - 0.22 * s), (cx, cy - 0.42 * s),
                          (cx - 0.36 * s, cy - 0.22 * s), (cx - 0.36 * s, cy + 0.2 * s)], fc="white", ec=col, lw=1.8))
    ax.plot([cx - 0.36 * s, cx, cx + 0.36 * s], [cy + 0.2 * s, cy, cy + 0.2 * s], color=col, lw=1.4)
    ax.plot([cx, cx], [cy, cy - 0.42 * s], color=col, lw=1.4)


def ic_doc(ax, cx, cy, s, col):
    ax.add_patch(Rectangle((cx - 0.28 * s, cy - 0.4 * s), 0.56 * s, 0.8 * s, fc="white", ec=col, lw=1.6))
    for dy in (0.18, 0.02, -0.14, -0.28):
        ax.plot([cx - 0.16 * s, cx + 0.16 * s], [cy + dy * s, cy + dy * s], color=col, lw=1.2)


def ic_chart(ax, cx, cy, s, col):
    for i, h in enumerate((0.3, 0.55, 0.42)):
        ax.add_patch(Rectangle((cx - 0.36 * s + i * 0.26 * s, cy - 0.38 * s), 0.2 * s, h * s, fc=col, ec="none"))
    ax.plot([cx - 0.42 * s, cx + 0.42 * s], [cy - 0.4 * s, cy - 0.4 * s], color=col, lw=1.4)


for _n in ("ic_person", "ic_folder", "ic_gear", "ic_target", "ic_magnifier", "ic_pencil", "ic_clip", "ic_shield",
           "ic_scales", "ic_book", "ic_db", "ic_cube", "ic_doc", "ic_chart"):
    globals()[_n] = top(globals()[_n])


def ic_cloud_shape(ax, x0, y0, w, h):
    parts = [(0.18, 0.40, 0.2), (0.36, 0.62, 0.26), (0.62, 0.62, 0.27), (0.82, 0.40, 0.2), (0.5, 0.34, 0.3)]
    for fill in (False, True):
        for fx, fy, fr in parts:
            c = Circle((x0 + fx * w, y0 + fy * h), fr * h * 1.45 if False else fr * w * 0.62, fc="white" if fill else "#FFFFFF",
                       ec="none" if fill else OR, lw=2.2, zorder=3 if not fill else 4)
            ax.add_patch(c)


# ---------- khối ----------
def arrow(ax, p1, p2, dashed=False, rad=0.0, lw=2.0, c=OR, both=False):
    ax.add_patch(FancyArrowPatch(p1, p2, arrowstyle="<|-|>" if both else "-|>", mutation_scale=11, lw=lw, color=c,
                                 ls=(0, (3, 2)) if dashed else "-", connectionstyle=f"arc3,rad={rad}", shrinkA=0, shrinkB=0, zorder=6))


def panel(ax, x, y, w, h, title, sub=None, dashed=False):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=2", fc="white", ec=DARK, lw=1.6,
                                ls=(0, (4, 2)) if dashed else "-", zorder=2))
    txt(ax, x + w / 2, y + h - 2.6, title, 7.6, DARK, bold=True)
    if sub:
        txt(ax, x + w / 2, y + h - 5.0, sub, 6.2, "#6B7280")


def card(ax, x, y, w, h, title, sub, icon, fill, status, icolor=None, dashed=False):
    bg, ec, tx = PAL[fill]
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=1.4", fc=bg, ec=ec, lw=1.3,
                                ls=(0, (3, 2)) if dashed else "-", zorder=3))
    icon(ax, x + 3.6, y + h / 2, 5.2, icolor or ec)
    ax.text(x + 7.4, y + h / 2 + (1.5 if sub else 0), title, ha="left", va="center", fontsize=7, color=tx, fontweight="bold", zorder=9)
    if sub:
        ax.text(x + 7.4, y + h / 2 - 1.7, sub, ha="left", va="center", fontsize=5.7, color=tx, zorder=9, linespacing=1.2)
    ax.add_patch(Circle((x + w - 1.3, y + h - 1.3), 0.8, fc=STATUS[status], ec="white", lw=0.8, zorder=6))


def big_box(ax, x, y, w, h, title, icon, fill="gray", sub=None, status=None):
    bg, ec, tx = PAL[fill]
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=2", fc=bg, ec=DARK, lw=1.6, zorder=3))
    icon(ax, x + w / 2, y + h - 4.6, 6.4, OR)
    txt(ax, x + w / 2, y + 3.2 if not sub else y + 4.6, title, 7.2, tx, bold=True)
    if sub:
        txt(ax, x + w / 2, y + 1.7, sub, 5.6, tx)
    ax.zorder = 3
    if status:
        ax.add_patch(Circle((x + w - 1.3, y + h - 1.3), 0.8, fc=STATUS[status], ec="white", lw=0.8, zorder=6))


def fig_overview():
    fig, ax = new(8.4, 9.8)
    ax.set_ylim(0, 98)
    grad = np.linspace(0, 1, 256).reshape(-1, 1)
    from matplotlib.colors import LinearSegmentedColormap
    ax.imshow(grad[::-1], extent=[0, 84, 0, 98], aspect="auto", zorder=0,
              cmap=LinearSegmentedColormap.from_list("bg", ["#FFF9EC", "#FDE9B8"]))
    ax.add_patch(FancyBboxPatch((0.5, 0.5), 83, 97, boxstyle="round,pad=0,rounding_size=3", fc="none", ec="#F5B942", lw=2.2, zorder=1))

    # --- cột trái
    big_box(ax, 2.5, 78, 12, 15, "Người dùng", ic_person)
    big_box(ax, 2.5, 59, 12, 15, "Mã nguồn", ic_folder, sub="repo / commit")
    big_box(ax, 2.5, 40, 12, 15, "Cổng vào", ic_gear, sub="dòng lệnh / API")
    arrow(ax, (8.5, 78), (8.5, 74.3))
    arrow(ax, (8.5, 59), (8.5, 55.3))

    # --- mây LLM
    ic_cloud_shape(ax, 19, 74, 44, 22)
    txt(ax, 41, 90.2, "MÁY CHỦ LLM", 9.5, DARK, bold=True)
    txt(ax, 41, 87.0, "giao diện tương thích OpenAI · lưu đệm · đếm token", 6, "#4B5563")
    for i, (t, c) in enumerate([("Qwen 27B (đang dùng)", "#7C3AED"), ("Ollama · LM Studio", "#2563EB"), ("OpenAI", "#111827")]):
        x = 22.4 + i * 12.5
        ax.add_patch(FancyBboxPatch((x, 80.2), 11.6, 4.2, boxstyle="round,pad=0,rounding_size=1.2", fc="white", ec=c, lw=1.3, zorder=6))
        txt(ax, x + 5.8, 82.3, t, 5.2, c, bold=True)
    ax.set_zorder(1)

    # --- panel 1: Tầng 1
    px = [17.5, 41, 64.5]
    pw = [21.5, 21.5, 17.5]
    panel(ax, px[0], 26, pw[0], 45.5, "TẦNG 1 · TÌM ỨNG VIÊN", "mỗi thứ đều ra danh sách cảnh báo")
    card(ax, px[0] + 1.5, 52.5, pw[0] - 3, 11.5, "Máy quét", "Semgrep · CodeQL\nluật regex AgentGG", ic_target, "green", "done")
    card(ax, px[0] + 1.5, 39.5, pw[0] - 3, 11.5, "Thợ săn lỗi", "AI viết truy vấn\nCodeQL, tự sửa", ic_magnifier, "amber", "wip")
    card(ax, px[0] + 1.5, 27.5, pw[0] - 3, 10.5, "Thợ viết luật", "AI sinh luật quét\ncho framework mới", ic_pencil, "amber", "wip")

    # --- panel 2: Tầng 2
    panel(ax, px[1], 26, pw[1], 45.5, "TẦNG 2 · HỘI ĐỒNG LLM", "thẩm tra từng cảnh báo")
    card(ax, px[1] + 1.5, 55.5, pw[1] - 3, 9.2, "Điều tra viên", "gom hồ sơ bằng chứng", ic_clip, "gray", "done")
    # hai bên tranh luận
    bw = (pw[1] - 4.5) / 2
    for k, (t, fill, col) in enumerate([("Buộc tội", "red", "#DC2626"), ("Bào chữa", "blue", "#2563EB")]):
        x = px[1] + 1.5 + k * (bw + 1.5)
        bg, ec, tx = PAL[fill]
        ax.add_patch(FancyBboxPatch((x, 44), bw, 9.5, boxstyle="round,pad=0,rounding_size=1.4", fc=bg, ec=ec, lw=1.3, zorder=3))
        ic_person(ax, x + bw / 2, 49.6, 4.2, col)
        txt(ax, x + bw / 2, 45.6, t, 6.4, tx, bold=True)
        ax.add_patch(Circle((x + bw - 1.1, 52.4), 0.75, fc=STATUS["done"], ec="white", lw=0.8, zorder=6))
    arrow(ax, (px[1] + 1.5 + bw, 48.7), (px[1] + 1.5 + bw + 1.5, 48.7), both=True, lw=1.4, c="#6B7280")
    card(ax, px[1] + 1.5, 34, pw[1] - 3, 8.2, "Thẩm phán", "kết luận có dẫn bằng chứng", ic_scales, "green", "done")
    card(ax, px[1] + 1.5, 27.5, pw[1] - 3, 5.2, "Cổng chốt", None, ic_shield, "gray", "done")
    arrow(ax, (px[1] + pw[1] / 2, 55.5), (px[1] + pw[1] / 2, 53.6), lw=1.4, c="#6B7280")
    arrow(ax, (px[1] + pw[1] / 2, 44), (px[1] + pw[1] / 2, 42.3), lw=1.4, c="#6B7280")
    arrow(ax, (px[1] + pw[1] / 2, 34), (px[1] + pw[1] / 2, 32.8), lw=1.4, c="#6B7280")

    # --- panel 3: kiến thức
    panel(ax, px[2], 26, pw[2], 45.5, "KIẾN THỨC & NGỮ CẢNH", "tra cứu khi thẩm tra")
    card(ax, px[2] + 1.3, 52.5, pw[2] - 2.6, 11.5, "Sổ tay", "266 sổ tay\nchuyên gia AgentGG", ic_book, "amber", "done")
    card(ax, px[2] + 1.3, 39.5, pw[2] - 2.6, 11.5, "Đoạn mã", "quanh cảnh báo,\nnơi hàm được gọi", ic_doc, "gray", "done")
    card(ax, px[2] + 1.3, 27.5, pw[2] - 2.6, 10.5, "Thư viện", "SBOM + CVE,\nchỉ báo khi bị gọi", ic_db, "gray", "wip")

    # --- hàng dưới
    box_y, box_h = 8.5, 15
    big_box(ax, px[0], box_y, pw[0], box_h, "Thử tấn công thật", ic_cube, "gray", sub="Shannon trong Docker", status="todo")
    ax.add_patch(FancyBboxPatch((px[0], box_y), pw[0], box_h, boxstyle="round,pad=0,rounding_size=2", fc="none", ec="#6B7280", lw=1.4,
                                ls=(0, (4, 2)), zorder=4))
    big_box(ax, px[1], box_y, pw[1], box_h, "Báo cáo", ic_doc, "white", sub="JSON · SARIF · Markdown", status="done")
    big_box(ax, px[2], box_y, pw[2], box_h, "Chấm điểm", ic_chart, "green", sub="OWASP Benchmark", status="done")

    # --- thanh lưu trữ
    ax.add_patch(FancyBboxPatch((px[0], 1.8), px[2] + pw[2] - px[0], 5, boxstyle="round,pad=0,rounding_size=1.6", fc="white", ec=DARK, lw=1.6, zorder=3))
    ic_db(ax, px[0] + 4, 4.3, 4, OR)
    txt(ax, px[0] + 29, 4.3, "Lưu trữ: bộ nhớ đệm LLM · kết luận và biên bản tranh tụng (JSON)", 6.8, DARK, bold=True)

    # --- chú thích
    ax.add_patch(FancyBboxPatch((2.5, 2.5), 12, 33, boxstyle="round,pad=0,rounding_size=2", fc="white", ec=DARK, lw=1.6, zorder=3))
    txt(ax, 8.5, 33, "CHÚ THÍCH", 7, DARK, bold=True)
    arrow(ax, (3.6, 29.5), (7.4, 29.5), lw=2)
    txt(ax, 8.2, 29.5, "luồng\ndữ liệu", 5.6, DARK, ha="left")
    arrow(ax, (3.6, 24.5), (7.4, 24.5), dashed=True, lw=2)
    txt(ax, 8.2, 24.5, "luồng\nkiểm tra", 5.6, DARK, ha="left")
    for i, (k, t) in enumerate([("done", "đã chạy thật"), ("wip", "viết xong,\nchưa chạy thật"), ("todo", "chưa làm")]):
        y = 19.5 - i * 5.2
        ax.add_patch(Circle((4.6, y), 0.9, fc=STATUS[k], ec="white", lw=0.8, zorder=6))
        txt(ax, 6.4, y, t, 5.4, DARK, ha="left")

    # --- luồng dữ liệu chính
    arrow(ax, (14.5, 47.5), (px[0], 47.5))                 # cổng vào -> tầng 1
    arrow(ax, (px[0] + pw[0], 47.5), (px[1], 47.5))        # tầng 1 -> tầng 2
    txt(ax, (px[0] + pw[0] + px[1]) / 2, 50.2, "ứng\nviên", 4.6, OR, bold=True)
    arrow(ax, (px[2], 58), (px[1] + pw[1], 58), both=False, lw=1.8)   # kiến thức -> điều tra viên
    arrow(ax, (px[1] + pw[1], 44), (px[2], 44), lw=1.8, dashed=True)  # hỏi lại kiến thức
    arrow(ax, (px[1] + pw[1] / 2, 26), (px[1] + pw[1] / 2, box_y + box_h))        # tầng 2 -> báo cáo
    arrow(ax, (px[1] + pw[1], box_y + box_h / 2), (px[2], box_y + box_h / 2))      # báo cáo -> chấm điểm
    # Shannon -> Cổng chốt (đường gấp, nét đứt)
    ax.plot([px[0] + pw[0], px[0] + pw[0] + 1.6], [box_y + 8, box_y + 8], color=OR, lw=2, ls=(0, (3, 2)), zorder=6)
    ax.plot([px[0] + pw[0] + 1.6] * 2, [box_y + 8, 30], color=OR, lw=2, ls=(0, (3, 2)), zorder=6)
    arrow(ax, (px[0] + pw[0] + 1.6, 30), (px[1], 30), dashed=True)
    # LLM <-> tầng 1, tầng 2
    arrow(ax, (px[0] + 7, 74.5), (px[0] + 7, 71.5), lw=2)
    arrow(ax, (px[0] + 11, 71.5), (px[0] + 11, 74.5), dashed=True, lw=2)
    arrow(ax, (px[1] + 7, 74.5), (px[1] + 7, 71.5), lw=2)
    arrow(ax, (px[1] + 11, 71.5), (px[1] + 11, 74.5), dashed=True, lw=2)
    # lưu trữ
    for xx in (px[0] + pw[0] / 2, px[1] + pw[1] / 2 + 5, px[2] + pw[2] / 2):
        arrow(ax, (xx, box_y), (xx, 6.8), lw=1.4, c="#6B7280")

    fig.savefig(OUT / "w8_00_tong_quan.png", dpi=220, facecolor="white")
    import matplotlib.pyplot as plt
    plt.close(fig)


if __name__ == "__main__":
    fig_overview()
    print("ok")
