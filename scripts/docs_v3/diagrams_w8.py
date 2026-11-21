"""Sơ đồ cho báo cáo tiến độ tuần 8."""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from diagrams import PAL, RED, arr, box, new, save, txt  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
BENCH = ROOT / "artifacts/aegis_v3/bench_test120"
STATUS = {"done": "green", "wip": "amber", "todo": "gray"}


def fig_kien_truc_trang_thai():
    fig, ax = new(8.4, 4.9)
    txt(ax, 17, 49.6, "TẦNG 1 · tìm ứng viên", 7.6, PAL["blue"][2], bold=True, ha="left")
    txt(ax, 46, 27.7, "TẦNG 2 · thẩm tra từng ứng viên", 7.6, PAL["blue"][2], bold=True)
    box(ax, 2, 34, 10, 10, "Mã nguồn\nhoặc commit", "white", 7.2)
    box(ax, 17, 35, 15, 8, "Máy quét\nSemgrep, regex", "green", 7.2)
    box(ax, 34, 35, 15, 8, "Thợ săn lỗi\n(CodeQL)", "amber", 7.2)
    box(ax, 51, 35, 15, 8, "Thợ viết luật", "amber", 7.2)
    box(ax, 69, 34, 13, 10, "Gom về một\ndạng chung", "green", 7.2)
    arr(ax, (12, 39), (17, 39))
    arr(ax, (66, 39), (69, 39))
    arr(ax, (58.5, 43), (24.5, 43), c="#7C3AED", ls="--", rad=0.18)
    txt(ax, 41, 47.6, "luật mới cho máy quét", 6.4, "#4C1D95")
    # đường gấp từ Gom xuống Điều tra viên
    ax.plot([75.5, 75.5], [34, 30], color="#334155", lw=1.4)
    ax.plot([75.5, 11], [30, 30], color="#334155", lw=1.4)
    arr(ax, (11, 30), (11, 26))
    box(ax, 2, 16, 18, 10, "Điều tra viên\ngom hồ sơ bằng chứng", "green", 7)
    box(ax, 25, 16, 18, 10, "Hội đồng LLM\nbuộc tội · bào chữa\n· thẩm phán", "green", 7)
    box(ax, 48, 16, 15, 10, "Cổng chốt\nkiểm tra bằng chứng", "green", 7)
    box(ax, 68, 16, 14, 10, "Báo cáo\nJSON · SARIF · MD", "green", 7)
    for a, b in [(20, 25), (43, 48), (63, 68)]:
        arr(ax, (a, 21), (b, 21))
    box(ax, 2, 5, 18, 7, "Kho kiến thức\n266 sổ tay AgentGG", "green", 6.8)
    arr(ax, (11, 12), (11, 16))
    box(ax, 45, 5, 25, 7, "Kiểm chứng khai thác (PoC)\nchỉ đọc được báo cáo mẫu", "gray", 6.8)
    arr(ax, (57, 12), (57, 16))
    lx = 4
    for c, t in [("green", "đã chạy thật"), ("amber", "viết xong, chưa chạy thật"), ("gray", "chưa làm")]:
        box(ax, lx, 0.6, 3, 2, "", c, lw=1)
        txt(ax, lx + 4, 1.6, t, 6.8, ha="left")
        lx += 12 + len(t) * 0.9
    ax.set_ylim(0, 51)
    save(fig, "w8_01_kien_truc_trang_thai")


def fig_hoi_dong():
    fig, ax = new(8, 4.3)
    lanes = [("Buộc tội", 6, "red"), ("Bào chữa", 24, "blue"), ("Thẩm phán", 42, "green"), ("Cổng chốt\n(không dùng LLM)", 60, "gray")]
    for name, x, c in lanes:
        box(ax, x, 36, 17, 5.5, name, c, 7.6, True)
        ax.plot([x + 8.5, x + 8.5], [3, 36], color=PAL[c][1], lw=1, ls=":")
    steps = [(32, 6, 24, "1. Nêu lý do đây là lỗi thật", "red"),
             (26.5, 24, 6, "2. Chỉ ra chỗ code đã tự bảo vệ", "blue"),
             (21, 6, 24, "3. Phản bác", "red"),
             (15.5, 24, 6, "4. Phản bác", "blue"),
             (10, 24, 42, "5. Gửi toàn bộ tranh luận", "green"),
             (4.5, 42, 60, "6. Dòng dẫn có thật? Đủ tin cậy?", "gray")]
    for y, a, b, t, c in steps:
        arr(ax, (a + 8.5, y), (b + 8.5, y), c=PAL[c][1])
        txt(ax, (a + b) / 2 + 8.5, y + 1.9, t, 6.8, PAL[c][2])
    txt(ax, 62, 22, "5 lượt gọi LLM\ncho mỗi cảnh báo", 7.4, "#0F172A", bold=True)
    save(fig, "w8_02_hoi_dong")


def fig_ket_qua():
    import matplotlib.pyplot as plt
    res_file = BENCH / "results_rerun.json"
    ver_dir = BENCH / "verdicts"
    suffix = ".rerun.json" if res_file.exists() else ".json"
    res = json.loads((res_file if res_file.exists() else BENCH / "results.json").read_text(encoding="utf-8"))
    import importlib
    from aegis.eval.owasp import build_cases, load_expected
    exp = load_expected(next(Path("D:/BenchmarkPython").glob("expectedresults*.csv")))
    _, truth, _, _ = build_cases(ROOT / "artifacts/aegis_v3/semgrep_owasp_py.sarif", exp)
    order = [("S1_single", "S1\nmột LLM"), ("S3_court", "S3\nhội đồng")]
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(8.4, 3.6), gridspec_kw={"width_ratios": [1.5, 1]})
    cats = [("Loại đúng\n(cảnh báo sai bị bỏ)", "#059669"), ("Giữ lại\n(cảnh báo sai còn)", "#94A3B8"),
            ("Chuyển người xem", "#F59E0B"), ("Loại nhầm\n(lỗi thật bị bỏ)", "#DC2626")]
    n_fake = sum(1 for v in truth.values() if not v)
    xs, labels = [], []
    for i, (k, lab) in enumerate(order):
        vs = json.loads((ver_dir / f"{k}{suffix}").read_text(encoding="utf-8"))
        sel = {v["finding_id"]: v["label"] for v in vs}
        fake = Counter(l for i2, l in sel.items() if not truth[i2])
        real = Counter(l for i2, l in sel.items() if truth[i2])
        for off, (cnt, kind) in enumerate([(fake, "fake"), (real, "real")]):
            x = i * 3 + off
            xs.append(x)
            labels.append(("cảnh báo sai\n" if kind == "fake" else "lỗi thật\n") + lab.split("\n")[0])
            if kind == "fake":
                parts = [cnt["false_positive"], cnt["true_positive"], cnt["abstain"], 0]
            else:
                parts = [0, cnt["true_positive"], cnt["abstain"], cnt["false_positive"]]
            bottom = 0
            for (cn, col), p in zip(cats, parts):
                if p:
                    a1.bar(x, p, bottom=bottom, color=col, width=0.78, edgecolor="white")
                    if p >= 4:
                        a1.text(x, bottom + p / 2, str(p), ha="center", va="center", fontsize=8, color="white", fontweight="bold")
                bottom += p
    a1.set_xticks(xs)
    a1.set_xticklabels(["sai", "thật", "sai", "thật"], fontsize=8)
    for i, (k, lab) in enumerate(order):
        a1.text(i * 3 + 0.5, -13, lab.replace("\n", " "), ha="center", fontsize=8.5, fontweight="bold")
    a1.set_ylabel("số cảnh báo", fontsize=8)
    a1.set_title("Kết cục của 121 cảnh báo (72 sai, 49 thật)", fontsize=9, loc="left")
    a1.tick_params(labelsize=8)
    a1.spines[["top", "right"]].set_visible(False)
    handles = [plt.Rectangle((0, 0), 1, 1, color=c) for _, c in cats]
    a1.legend(handles, [c.replace("\n", " ") for c, _ in cats], fontsize=6.6, frameon=False, loc="upper center",
              bbox_to_anchor=(0.5, -0.2), ncol=2)
    toks = [res[k]["tokens_per_finding"] for k, _ in order]
    a2.bar([0, 1], toks, color=["#2563EB", "#7C3AED"], width=0.55)
    for x, t in zip([0, 1], toks):
        a2.text(x, t + 300, f"{t:,.0f}".replace(",", "."), ha="center", fontsize=8.5, fontweight="bold")
    a2.set_xticks([0, 1])
    a2.set_xticklabels([l.replace("\n", " ") for _, l in order], fontsize=8.5)
    a2.set_title("Token cho mỗi cảnh báo", fontsize=9, loc="left")
    a2.set_ylim(0, max(toks) * 1.18)
    a2.tick_params(labelsize=8)
    a2.spines[["top", "right"]].set_visible(False)
    fig.subplots_adjust(left=0.07, right=0.98, top=0.88, bottom=0.30, wspace=0.28)
    fig.savefig(ROOT / "docs/thesis/figs/w8_03_ket_qua.png", dpi=220, facecolor="white")
    plt.close(fig)


def fig_ke_hoach():
    fig, ax = new(8.4, 3.4)
    rows = [("Lặp lại S1, S3, S5 vài lần để đo độ dao động", 1, 2, "blue"),
            ("Đo bằng chứng AST và S2 (LLM có công cụ)", 1, 3, "blue"),
            ("Thêm bộ dữ liệu thứ hai (OWASP Java hoặc lỗ hổng thật)", 2, 4, "blue"),
            ("Thợ viết luật chạy thật trên FastAPI", 2, 4, "blue"),
            ("Cài CodeQL, chạy Thợ săn lỗi", 3, 5, "blue"),
            ("Viết khóa luận", 3, 5, "gray")]
    x0, wk = 44, 8.0
    for w in range(1, 5):
        ax.plot([x0 + (w - 1) * wk] * 2, [3, 29], color="#E2E8F0", lw=0.8)
        txt(ax, x0 + (w - 0.5) * wk, 31, f"Tuần {8 + w}", 7, c="#64748B")
    ax.plot([x0 + 4 * wk] * 2, [3, 29], color="#E2E8F0", lw=0.8)
    for i, (name, a, b, c) in enumerate(rows):
        y = 25 - i * 4.0
        txt(ax, 2, y + 1.2, name, 6.9, ha="left")
        box(ax, x0 + (a - 1) * wk, y, (b - a) * wk, 2.8, "", c, lw=1)
    ax.set_ylim(0, 34)
    save(fig, "w8_04_ke_hoach")


def main():
    fig_kien_truc_trang_thai()
    fig_hoi_dong()
    fig_ke_hoach()
    if (BENCH / "results.json").exists():
        fig_ket_qua()
    print("ok")


if __name__ == "__main__":
    main()
