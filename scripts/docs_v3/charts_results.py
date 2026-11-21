"""Biểu đồ kết quả trên toàn bộ tập thi (254 cảnh báo): so sánh S1, S3, S5 và đường đánh đổi theo ngưỡng theta."""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "artifacts/aegis_v3/bench_test_full/analysis_full.json"
OUT = ROOT / "docs/thesis/figs"
plt.rcParams["font.family"] = ["Arial", "DejaVu Sans"]
COL = {"S1": "#2563EB", "S3": "#7C3AED", "S5": "#059669"}


def load():
    return json.loads(SRC.read_text(encoding="utf-8"))


def style(ax):
    ax.spines[["top", "right"]].set_visible(False)
    ax.tick_params(labelsize=8)
    ax.grid(axis="y", color="#E2E8F0", lw=0.8)
    ax.set_axisbelow(True)


def vi(x, d=1):
    return f"{x:.{d}f}".replace(".", ",")


def fig_so_sanh():
    r = load()
    n_real = r["n_real"]
    rows = [("S1\nmột LLM", "S1"), ("S3\nhội đồng", "S3"), ("S5\nS1 rồi hội đồng", "S5")]
    fig, axs = plt.subplots(1, 3, figsize=(8.4, 3.5))
    labels = [a for a, _ in rows]
    ax = axs[0]
    for i, (_, k) in enumerate(rows):
        v, ci = r[k]["fp_reduction"] * 100, [x * 100 for x in r[k]["ci"]["fp_reduction"]]
        ax.bar(i, v, color=COL[k], width=0.6)
        ax.errorbar(i, v, yerr=[[v - ci[0]], [ci[1] - v]], color="#111827", capsize=4, lw=1.2)
        ax.text(i, ci[1] + 2.5, vi(v) + "%", ha="center", fontsize=8.5, fontweight="bold")
    ax.set_ylim(0, 105)
    ax.set_title("Cảnh báo sai được loại (%)\nCàng cao càng tốt", fontsize=8.6, loc="left")
    ax = axs[1]
    for i, (_, k) in enumerate(rows):
        v = r[k]["recall_loss"] * 100
        lo, hi = [x * 100 for x in r[k]["ci"]["recall_loss"]]
        if v == 0:
            hi = 3 / n_real * 100
        ax.bar(i, v, color=COL[k], width=0.6)
        ax.errorbar(i, v, yerr=[[v - lo if v else 0], [hi - v]], color="#111827", capsize=4, lw=1.2)
        ax.text(i, hi + 0.5, vi(v) + "%", ha="center", fontsize=8.5, fontweight="bold")
    ax.set_ylim(0, 14)
    ax.set_title("Lỗi thật bị loại nhầm (%)\nCàng thấp càng tốt", fontsize=8.6, loc="left")
    ax = axs[2]
    for i, (_, k) in enumerate(rows):
        t = r[k]["tokens"]
        ax.bar(i, t, color=COL[k], width=0.6)
        ax.text(i, t * 1.05 + 200, f"{t:,.0f}".replace(",", "."), ha="center", fontsize=8.5, fontweight="bold")
    ax.set_ylim(0, 29000)
    ax.set_title("Token mỗi cảnh báo\nCàng thấp càng rẻ", fontsize=8.6, loc="left")
    for ax in axs:
        style(ax)
        ax.set_xticks(range(3))
        ax.set_xticklabels(labels, fontsize=7.4)
    fig.text(0.01, 0.01, f"Thanh sai số: khoảng tin cậy 95% (bootstrap). Với 0 ca loại nhầm, cận trên theo quy tắc ba là {vi(3 / n_real * 100)}%. "
                         f"Toàn tập thi: {r['n']} cảnh báo ({n_real} lỗi thật).", fontsize=6.8, color="#64748B")
    fig.subplots_adjust(left=0.05, right=0.99, top=0.84, bottom=0.2, wspace=0.28)
    fig.savefig(OUT / "w8_05_so_sanh.png", dpi=220, facecolor="white")
    plt.close(fig)


def fig_danh_doi():
    r = load()
    pts = [p for p in r["theta_curve"] if p["theta"] <= 1.0]
    fig, ax = plt.subplots(figsize=(8.0, 3.9))
    xs = [r["S1"]["tokens"]] + [p["tokens"] for p in pts]
    ys = [r["S1"]["fp_reduction"] * 100] + [p["fp_reduction"] * 100 for p in pts]
    ax.plot(xs, ys, color=COL["S5"], lw=2, zorder=2)
    ax.scatter(xs[1:], ys[1:], s=46, color=COL["S5"], zorder=3, edgecolor="white")
    offs = {0.8: (8, -15), 0.85: (0, 9), 0.9: (0, 9), 0.95: (0, 9), 0.98: (0, 9)}
    for p in pts:
        ax.annotate(f"θ = {vi(p['theta'], 2) if p['theta'] in (0.85, 0.95, 0.98) else vi(p['theta'])}", (p["tokens"], p["fp_reduction"] * 100),
                    textcoords="offset points", xytext=offs.get(p["theta"], (0, 8)), ha="center", fontsize=7.2, color="#065F46")
    ax.scatter([r["S1"]["tokens"]], [r["S1"]["fp_reduction"] * 100], s=110, color=COL["S1"], zorder=4, edgecolor="white")
    ax.annotate("S1: một LLM", (r["S1"]["tokens"], r["S1"]["fp_reduction"] * 100), textcoords="offset points", xytext=(-6, -16), ha="left",
                fontsize=8.2, color=COL["S1"], fontweight="bold")
    s3 = r["S3"]
    ax.scatter([s3["tokens"]], [s3["fp_reduction"] * 100], s=110, color=COL["S3"], zorder=4, edgecolor="white")
    ax.annotate(f"S3: hội đồng\n(loại nhầm {vi(s3['recall_loss'] * 100)}% lỗi thật)", (s3["tokens"], s3["fp_reduction"] * 100), textcoords="offset points",
                xytext=(0, -34), ha="center", fontsize=8.2, color=COL["S3"], fontweight="bold")
    ch = next(p for p in pts if p["theta"] == 0.8)
    ax.scatter([ch["tokens"]], [ch["fp_reduction"] * 100], s=230, facecolor="none", edgecolor="#DC2626", lw=2, zorder=5)
    ax.annotate("ngưỡng chọn trên tập luyện", (ch["tokens"], ch["fp_reduction"] * 100), textcoords="offset points", xytext=(40, -48),
                fontsize=7.6, color="#DC2626", fontweight="bold", arrowprops=dict(arrowstyle="-", color="#DC2626", lw=0.8))
    ax.set_xscale("log")
    ax.set_xticks([3000, 5000, 10000, 20000])
    ax.get_xaxis().set_major_formatter(plt.FuncFormatter(lambda v, _: f"{v:,.0f}".replace(",", ".")))
    ax.xaxis.set_minor_formatter(plt.NullFormatter())
    ax.set_xlim(2300, 32000)
    ax.set_ylim(50, 82)
    ax.set_xlabel("Token mỗi cảnh báo (thang log, càng sang trái càng rẻ)", fontsize=8.2)
    ax.set_ylabel("Cảnh báo sai được loại (%)", fontsize=8.2)
    ax.set_title(f"Đường đánh đổi giữa chi phí và hiệu quả (toàn tập thi, {r['n']} cảnh báo)", fontsize=9.2, loc="left")
    ax.grid(color="#E2E8F0", lw=0.8)
    ax.set_axisbelow(True)
    ax.spines[["top", "right"]].set_visible(False)
    ax.tick_params(labelsize=8)
    fig.text(0.01, 0.005, "Mỗi điểm xanh lá là S5 với một ngưỡng θ: S1 kết luận với độ tin cậy dưới θ thì chuyển sang hội đồng.", fontsize=6.8, color="#64748B")
    fig.subplots_adjust(left=0.09, right=0.98, top=0.9, bottom=0.17)
    fig.savefig(OUT / "w8_06_danh_doi.png", dpi=220, facecolor="white")
    plt.close(fig)


if __name__ == "__main__":
    fig_so_sanh()
    fig_danh_doi()
    print("ok")
