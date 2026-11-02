"""Các hình của báo cáo. Mỗi hàm nhận dữ liệu đã tính, lưu PNG và trả về Figure."""
from __future__ import annotations

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from .categories import OTHER

C_AB, C_OT, C_IP, C_ALT = "#E8590C", "#1F4FD8", "#8A8A8A", "#2B8A3E"
NAMES = {"bi_lam_dung": ("Bị lạm dụng", C_AB), "ten_mien_khac": ("Tên miền khác", C_OT), "ip": ("Địa chỉ IP", C_IP)}
MODEL_NAMES = {"baseline": "Phương pháp gốc", "logreg": "Hồi quy logistic", "random_forest": "Random Forest",
               "hist_gb": "Gradient Boosting"}
plt.rcParams.update({"font.size": 11, "axes.spines.top": False, "axes.spines.right": False})


def overview(rq1, dt, sens, threshold, path):
    fig, axes = plt.subplots(1, 3, figsize=(17, 4.2))
    vals = [rq1["abused_share_eslds_%"], rq1["abused_share_reports_%"], rq1["url_group_%"].get("bi_lam_dung", 0)]
    bars = axes[0].bar(["% số eSLD", "% số báo cáo", "% số URL"], vals, color=C_AB)
    for b, v in zip(bars, vals):
        axes[0].text(b.get_x() + b.get_width() / 2, v + 0.8, f"{v:.1f}%", ha="center")
    axes[0].set_ylim(0, max(vals) * 1.25 + 1); axes[0].set_title("RQ1: tỷ trọng của nhóm bị lạm dụng")
    for frame, name, col in [(dt[dt["nhom"] == "bi_lam_dung"], "Bị lạm dụng", C_AB), (dt, "Tất cả tên miền", C_OT)]:
        x = np.sort(frame["period_days"].dropna().to_numpy())
        if len(x):
            axes[1].step(x, np.arange(1, len(x) + 1) / len(x), where="post", label=f"{name} (n={len(x)})", color=col, lw=2)
    axes[1].set_xlabel("Thời gian báo cáo (ngày)"); axes[1].set_ylabel("CDF"); axes[1].set_title("RQ2: khoảng thời gian tên miền bị báo cáo")
    axes[1].legend()
    axes[2].bar([f"< {t}" for t in sens["nguong_VT_duoi"]], sens["so_eSLD_bi_lam_dung"],
                color=[C_AB if t == threshold else C_OT for t in sens["nguong_VT_duoi"]])
    for i, v in enumerate(sens["so_eSLD_bi_lam_dung"]):
        axes[2].text(i, v + 0.3, str(v), ha="center")
    axes[2].set_title("Số dịch vụ bị lạm dụng theo ngưỡng VirusTotal (cột cam: ngưỡng của bài báo)")
    fig.tight_layout(); fig.savefig(path, dpi=200)
    return fig


def rq3_trend(cat, daily, path):
    fig, axes = plt.subplots(1, 2, figsize=(17, 4.5))
    c2 = cat.iloc[::-1]
    axes[0].barh(c2.index, c2["so_eSLD"], color=[C_IP if i == OTHER else C_AB for i in c2.index])
    for i, (n, r) in enumerate(zip(c2["so_eSLD"], c2["ty_le_tong_bao_cao_%"])):
        axes[0].text(n + 0.2, i, f"{n} eSLD · {r}% báo cáo", va="center", fontsize=10)
    axes[0].set_xlim(0, (c2["so_eSLD"].max() if len(c2) else 1) * 1.6 + 1); axes[0].set_title("RQ3: loại dịch vụ bị lạm dụng")
    dp = daily.replace(0, np.nan)
    for g in [c for c in ("ip", "ten_mien_khac", "bi_lam_dung") if c in daily.columns]:
        axes[1].plot(dp.index, dp[g], label=NAMES[g][0], color=NAMES[g][1], lw=2, marker="o", ms=3)
    axes[1].set_yscale("log"); axes[1].set_title("URL mới mỗi ngày (thang log)"); axes[1].legend()
    fig.autofmt_xdate(); fig.tight_layout(); fig.savefig(path, dpi=200)
    return fig


def survival(curves, counts, path):
    fig, ax = plt.subplots(figsize=(9, 4.5))
    for g, (t, s) in curves.items():
        ax.step(t, 100 * s, where="post", label=f"{NAMES[g][0]} (n={counts.get(g, 0)})", color=NAMES[g][1], lw=2)
    ax.set_xlabel("Số ngày kể từ khi được báo cáo"); ax.set_ylabel("% URL còn hoạt động (Kaplan–Meier)")
    ax.set_title("RQ4: thời gian tồn tại của URL độc hại (last_online của URLhaus)"); ax.legend()
    fig.tight_layout(); fig.savefig(path, dpi=200)
    return fig


def model_comparison(raw: pd.DataFrame, scheme: str, path):
    r = raw[raw["scheme"] == scheme]
    models = list(dict.fromkeys(r["model"]))
    fig, ax = plt.subplots(figsize=(11, 4.6))
    w = 0.8 / len(models)
    colors = [C_OT, C_AB, C_ALT, "#9C36B5", "#0B7285"]
    for i, m in enumerate(models):
        data = [r.loc[r["model"] == m, c].dropna().to_numpy() for c in ("precision", "recall", "f1")]
        pos = np.arange(3) + (i - (len(models) - 1) / 2) * w
        bp = ax.boxplot(data, positions=pos, widths=w * 0.85, patch_artist=True, manage_ticks=False)
        for b in bp["boxes"]:
            b.set_facecolor(colors[i % len(colors)]); b.set_alpha(0.85)
        for j, d in enumerate(data):
            ax.text(pos[j], 1.02, f"{d.mean():.2f}", ha="center", fontsize=8)
        ax.plot([], [], color=colors[i % len(colors)], lw=8, label=MODEL_NAMES.get(m, m))
    ax.set_xticks(range(3)); ax.set_xticklabels(["Precision", "Recall", "F1"]); ax.set_ylim(0, 1.08)
    n = r.groupby("model").size().iloc[0] if len(r) else 0
    ax.set_title(f"Precision, recall và F1 qua {n} lần đánh giá ({'chia theo nhóm' if scheme == 'group' else 'chia phân tầng'}); số ghi trên hộp là trung bình")
    ax.legend(loc="lower right", fontsize=9)
    fig.tight_layout(); fig.savefig(path, dpi=200)
    return fig


def coef_plot(coef: pd.Series, path):
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.barh(coef.index, coef.values, color=[C_AB if v > 0 else C_OT for v in coef.values])
    ax.set_title("Hệ số hồi quy logistic (đặc trưng đã chuẩn hóa)\nHệ số dương: nghiêng về dịch vụ hợp pháp bị lạm dụng")
    fig.tight_layout(); fig.savefig(path, dpi=200)
    return fig

def confusion_heatmap(cm, path, title="Ma trận nhầm lẫn (hồi quy logistic, chia theo nhóm)"):
    """Heatmap 2×2: hàng = nhãn thật, cột = dự đoán. Mỗi ô ghi số lượng và % theo hàng."""
    cm = np.asarray(cm)
    names = ["Độc hại (0)", "Bị lạm dụng (1)"]
    pct = cm / cm.sum(axis=1, keepdims=True)
    fig, ax = plt.subplots(figsize=(6.2, 4.6))
    im = ax.imshow(pct, cmap="Blues", vmin=0, vmax=1)
    for i in range(2):
        for j in range(2):
            ax.text(j, i, f"{cm[i, j]}\n({pct[i, j]:.0%})", ha="center", va="center", fontsize=14,
                    color="white" if pct[i, j] > 0.5 else "#14202E", fontweight="bold")
    ax.set_xticks([0, 1]); ax.set_xticklabels(names); ax.set_yticks([0, 1]); ax.set_yticklabels(names)
    ax.set_xlabel("Dự đoán"); ax.set_ylabel("Nhãn thật"); ax.set_title(title, fontsize=11)
    ax.spines[:].set_visible(False)
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04, label="Tỷ lệ theo hàng")
    fig.tight_layout(); fig.savefig(path, dpi=200, bbox_inches="tight")
    return fig



def model_bars(summ, scheme, path, models=("baseline", "logreg")):
    """Biểu đồ cột Precision/Recall/F1 trung bình (giống slide 6), lấy từ cv_summary."""
    s = summ[summ["scheme"] == scheme].set_index("model")
    models = [m for m in models if m in s.index]
    metrics = ["precision", "recall", "f1"]
    x = np.arange(len(metrics))
    w = 0.8 / len(models)
    colors = {"baseline": "#B9C3DA", "logreg": "#E9A7A9", "random_forest": "#A8D5B5", "hist_gb": "#CDB4DB"}
    fig, ax = plt.subplots(figsize=(6.4, 4.4))
    for i, m in enumerate(models):
        vals = [s.loc[m, f"{c}_mean"] for c in metrics]
        pos = x + (i - (len(models) - 1) / 2) * w
        ax.bar(pos, vals, w * 0.92, color=colors.get(m, "#CCCCCC"), label=MODEL_NAMES.get(m, m))
        for p, v in zip(pos, vals):
            ax.text(p, v + 0.015, f"{v:.2f}", ha="center", fontsize=10)
    ax.set_xticks(x); ax.set_xticklabels(["Precision", "Recall", "F1"]); ax.set_ylim(0, 1.1)
    ax.set_title("Trung bình 100 lần đánh giá (chia theo nhóm)" if scheme == "group" else "Trung bình (chia phân tầng)",
                 fontsize=11)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.1), ncol=2, fontsize=9, frameon=False)
    fig.tight_layout(); fig.savefig(path, dpi=200, bbox_inches="tight")
    return fig
