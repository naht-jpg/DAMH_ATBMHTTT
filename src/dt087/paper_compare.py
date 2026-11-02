"""Đối chiếu thêm với bài báo: các phân tích ở Mục 3 của Allegretta et al. (2025) làm lại trên URLhaus.

- Bảng 2 (top 20 tên miền theo số báo cáo)    -> table2_top_reports
- Bảng 3 (top 20 tên miền theo số subdomain)  -> table3_top_subdomains
- Mục 3.1–3.3 (báo cáo 1 lần, 1 bên báo cáo, không có subdomain) -> share_comparison
- Hình 2 (top dịch vụ bị lạm dụng theo thời gian, độ ổn định)     -> weekly_top
- Hình 3 (CDF thời gian báo cáo, nét đứt = tên miền > 10 báo cáo) -> cdf_period
- Hình 4 (heatmap xác suất bị lạm dụng theo số báo cáo × số bên báo cáo) -> heatmap_abuse_prob

Chỉ dùng dữ liệu đã có (bảng URL và bảng tên miền); không truy cập URL hay tên miền nào.
"""
from __future__ import annotations

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from .analysis import GROUP_ABUSED

# Số liệu bài báo (Allegretta et al., Computers & Security 149, 2025, Mục 3 và Bảng 2–3)
PAPER_TABLE2 = ["baiming728.com", "cloudfront.net", "aliyuncs.com", "lcirc.net", "dealbigdata.com", "glzip.com",
                "discordapp.com", "mediafire.com", "kpzip.com", "netai.net", "blackievirus.com", "yolox.net",
                "tietuku.com", "zhongguohao123.com", "amazonaws.com", "zol.com.cn", "ddns.net", "bejnz.com",
                "ow5dirasuek.com", "migsel.com"]
PAPER_SHARES = {
    "Bị lạm dụng: chỉ bị báo cáo 1 lần (%)": 39.7,
    "Tất cả: chỉ bị báo cáo 1 lần (%)": 74.1,
    "Tất cả: chỉ 1 bên báo cáo (%)": 97.1,
    "Tất cả: không có subdomain (%)": 99.7,
}
PAPER_MEDIANS = {"Báo cáo trung vị: bị lạm dụng": 3, "Báo cáo trung vị: tất cả": 1,
                 "Thời gian báo cáo trung vị (ngày): bị lạm dụng": 27, "Thời gian báo cáo trung vị (ngày): tất cả": 1}

GROUP_VI = {"bi_lam_dung": "Bị lạm dụng", "ngoai_Tranco": "Ngoài Tranco", "doc_hai_tren_VT": "Độc hại trên VT"}
C_AB, C_ALL, C_PAPER = "#E8590C", "#1F4FD8", "#ADB5BD"


def subdomain_counts(dom_urls: pd.DataFrame) -> pd.Series:
    """Số FQDN khác nhau dưới mỗi eSLD (bài báo Mục 3.3)."""
    return dom_urls.groupby("esld")["host"].nunique()


def table2_top_reports(dt: pd.DataFrame, n: int = 20) -> pd.DataFrame:
    t = dt.sort_values("reports", ascending=False).head(n)
    out = pd.DataFrame({
        "Tên miền (eSLD)": t["esld"],
        "Hạng Tranco": t["tranco_rank"].map(lambda v: "✗" if pd.isna(v) else f"{int(v):,}".replace(",", ".")),
        "Số báo cáo": t["reports"].astype(int),
        "Số bên báo cáo": t["reporters"].astype(int),
        "Nhóm": t["nhom"].map(GROUP_VI).fillna(t["nhom"]),
        "Có trong Bảng 2 bài báo": t["esld"].isin(PAPER_TABLE2).map({True: "có", False: ""}),
    })
    return out.reset_index(drop=True)


def table3_top_subdomains(dt: pd.DataFrame, sub: pd.Series, n: int = 20) -> pd.DataFrame:
    d = dt.set_index("esld")
    s = sub.sort_values(ascending=False).head(n)
    out = pd.DataFrame({
        "Tên miền (eSLD)": s.index,
        "Số subdomain (FQDN)": s.values.astype(int),
        "Số báo cáo": d["reports"].reindex(s.index).astype("Int64").values,
        "Nhóm": d["nhom"].reindex(s.index).map(GROUP_VI).values,
        "Loại dịch vụ": d["dich_vu"].reindex(s.index).values if "dich_vu" in d else "",
    })
    return out.reset_index(drop=True)


def share_comparison(dt: pd.DataFrame, sub: pd.Series) -> pd.DataFrame:
    ab = dt[dt["nhom"] == GROUP_ABUSED]
    s = sub.reindex(dt["esld"]).fillna(1)
    ours = {
        "Bị lạm dụng: chỉ bị báo cáo 1 lần (%)": 100 * (ab["reports"] == 1).mean(),
        "Tất cả: chỉ bị báo cáo 1 lần (%)": 100 * (dt["reports"] == 1).mean(),
        "Tất cả: chỉ 1 bên báo cáo (%)": 100 * (dt["reporters"] == 1).mean(),
        "Tất cả: không có subdomain (%)": 100 * (s <= 1).mean(),
    }
    med = {
        "Báo cáo trung vị: bị lạm dụng": ab["reports"].median(),
        "Báo cáo trung vị: tất cả": dt["reports"].median(),
        "Thời gian báo cáo trung vị (ngày): bị lạm dụng": ab["period_days"].median(),
        "Thời gian báo cáo trung vị (ngày): tất cả": dt["period_days"].median(),
    }
    rows = [{"Chỉ số": k, "Bài báo (CTA, 4 năm)": PAPER_SHARES[k], "Đồ án (URLhaus)": round(v, 1)}
            for k, v in ours.items()]
    rows += [{"Chỉ số": k, "Bài báo (CTA, 4 năm)": PAPER_MEDIANS[k], "Đồ án (URLhaus)": round(float(v), 1)}
             for k, v in med.items()]
    return pd.DataFrame(rows)


def overlap_table2(dt: pd.DataFrame) -> pd.DataFrame:
    d = dt.set_index("esld")
    rows = []
    for e in PAPER_TABLE2:
        if e in d.index:
            rows.append({"Tên miền": e, "Số báo cáo (đồ án)": int(d.loc[e, "reports"]),
                         "Nhóm (đồ án)": GROUP_VI.get(d.loc[e, "nhom"], d.loc[e, "nhom"])})
    return pd.DataFrame(rows)


def weekly_top(dom_urls: pd.DataFrame, abused: set, n: int = 10) -> pd.DataFrame:
    """Số URL mới mỗi tuần của n dịch vụ bị lạm dụng nhiều báo cáo nhất (tương tự Hình 2, theo tuần thay vì tháng)."""
    d = dom_urls[dom_urls["esld"].isin(abused)].dropna(subset=["ts"]).copy()
    if d.empty:
        return pd.DataFrame()
    d["tuan"] = d["ts"].dt.tz_localize(None).dt.to_period("W-SUN").dt.start_time.dt.strftime("%d/%m")
    top = d["esld"].value_counts().head(n).index
    tab = d[d["esld"].isin(top)].pivot_table(index="esld", columns="tuan", values="url", aggfunc="count", fill_value=0)
    cols = sorted(tab.columns, key=lambda s: pd.to_datetime(s, format="%d/%m"))
    return tab.loc[top, cols]


# ------------------------------------------------------------------ hình
def _table_figure(df: pd.DataFrame, title: str, path, col_widths=None, highlight_col=None):
    nrow = len(df)
    fig, ax = plt.subplots(figsize=(11, 0.3 * (nrow + 1)))
    ax.axis("off")
    tb = ax.table(cellText=df.astype(str).values, colLabels=list(df.columns), loc="center",
                  cellLoc="left", colLoc="left", colWidths=col_widths)
    tb.auto_set_font_size(False)
    tb.set_fontsize(10)
    tb.scale(1, 1.25)
    for (r, c), cell in tb.get_celld().items():
        cell.set_edgecolor("#868E96")
        cell.set_linewidth(0.5)
        if r == 0:
            cell.set_text_props(weight="bold")
            cell.set_facecolor("#F1F3F5")
        elif highlight_col is not None and df.iloc[r - 1][highlight_col] == "Bị lạm dụng":
            cell.set_facecolor("#FFF4E6")
    ax.set_title(title, fontsize=12, loc="left", pad=8)
    fig.tight_layout()
    fig.savefig(path, dpi=200, bbox_inches="tight")
    return fig


def plot_table2(tab: pd.DataFrame, path):
    return _table_figure(tab, "Top 20 tên miền theo số báo cáo (tương ứng Bảng 2 của bài báo); "
                         "nền cam = dịch vụ bị lạm dụng", path, [0.27, 0.12, 0.11, 0.13, 0.17, 0.2], "Nhóm")


def plot_table3(tab: pd.DataFrame, path):
    return _table_figure(tab, "Top 20 tên miền theo số subdomain (tương ứng Bảng 3 của bài báo); "
                         "nền cam = dịch vụ bị lạm dụng", path, [0.24, 0.19, 0.11, 0.15, 0.31], "Nhóm")


def plot_shares(comp: pd.DataFrame, path):
    c = comp[comp["Chỉ số"].str.endswith("(%)")]
    labels = [s.replace(" (%)", "") for s in c["Chỉ số"]]
    y = np.arange(len(c))
    fig, ax = plt.subplots(figsize=(9.5, 3.9))
    ax.barh(y + 0.2, c["Bài báo (CTA, 4 năm)"], 0.38, color=C_PAPER, label="Bài báo (CTA, 4 năm)")
    ax.barh(y - 0.2, c["Đồ án (URLhaus)"], 0.38, color=C_AB, label="Đồ án (URLhaus, 31 ngày)")
    for i, (p, o) in enumerate(zip(c["Bài báo (CTA, 4 năm)"], c["Đồ án (URLhaus)"])):
        ax.text(p + 1, i + 0.2, f"{p:.1f}%", va="center", fontsize=10)
        ax.text(o + 1, i - 0.2, f"{o:.1f}%", va="center", fontsize=10, fontweight="bold")
    ax.set_yticks(y)
    ax.set_yticklabels(labels)
    ax.invert_yaxis()
    ax.set_xlim(0, 112)
    ax.set_xlabel("% số tên miền")
    ax.set_title("So sánh với bài báo (Mục 3.1–3.3)", fontsize=12)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.18), ncol=2, fontsize=9, frameon=False)
    fig.tight_layout()
    fig.savefig(path, dpi=200, bbox_inches="tight")
    return fig


def plot_cdf_period(dt: pd.DataFrame, path, min_reports: int = 10):
    fig, ax = plt.subplots(figsize=(8.5, 4.4))
    ab = dt[dt["nhom"] == GROUP_ABUSED]
    for frame, name, col in [(ab, "Bị lạm dụng", C_AB), (dt, "Tất cả tên miền", C_ALL)]:
        for sub, ls, suffix in [(frame, "-", ""), (frame[frame["reports"] > min_reports], "--", f", > {min_reports} báo cáo")]:
            x = np.sort(sub["period_days"].dropna().to_numpy())
            if len(x):
                ax.step(np.r_[0, x], np.r_[0, np.arange(1, len(x) + 1) / len(x)], where="post", ls=ls, color=col, lw=2,
                        label=f"{name}{suffix} (n={len(x)})")
    ax.set_xlabel("Thời gian báo cáo: số ngày giữa báo cáo đầu và cuối")
    ax.set_ylabel("Tỷ lệ tích lũy (CDF)")
    ax.set_title("CDF thời gian báo cáo (tương ứng Hình 3 của bài báo)", fontsize=12)
    ax.legend(fontsize=9, loc="lower right")
    fig.tight_layout()
    fig.savefig(path, dpi=200, bbox_inches="tight")
    return fig


def heatmap_abuse_prob(dt: pd.DataFrame):
    rb = pd.cut(dt["reports"], [0, 1, 2, 5, 10, 50, np.inf], labels=["1", "2", "3–5", "6–10", "11–50", "> 50"])
    pb = pd.cut(dt["reporters"], [0, 1, 2, 3, 5, np.inf], labels=["1", "2", "3", "4–5", "≥ 6"])
    g = pd.DataFrame({"r": rb, "p": pb, "ab": dt["nhom"] == GROUP_ABUSED})
    prob = g.pivot_table(index="r", columns="p", values="ab", aggfunc="mean", observed=False) * 100
    cnt = g.pivot_table(index="r", columns="p", values="ab", aggfunc="size", observed=False)
    return prob, cnt


def plot_heatmap(prob: pd.DataFrame, cnt: pd.DataFrame, path):
    fig, ax = plt.subplots(figsize=(7.2, 4.8))
    data = prob.to_numpy(dtype=float)
    im = ax.imshow(np.ma.masked_invalid(data), cmap="Oranges", vmin=0, vmax=100, origin="lower", aspect="auto")
    for i in range(data.shape[0]):
        for j in range(data.shape[1]):
            n = cnt.iat[i, j]
            if n and n > 0:
                v = data[i, j]
                ax.text(j, i, f"{v:.0f}%\n(n={int(n)})", ha="center", va="center", fontsize=9,
                        color="white" if v > 60 else "#212529")
    ax.set_xticks(range(len(prob.columns)))
    ax.set_xticklabels(prob.columns)
    ax.set_yticks(range(len(prob.index)))
    ax.set_yticklabels(prob.index)
    ax.set_xlabel("Số bên báo cáo (reporter)")
    ax.set_ylabel("Số báo cáo")
    ax.set_title("Tỷ lệ là dịch vụ bị lạm dụng theo độ phổ biến và độ hiển thị\n(tương ứng Hình 4 của bài báo)",
                 fontsize=11)
    fig.colorbar(im, ax=ax, label="% tên miền bị lạm dụng")
    fig.tight_layout()
    fig.savefig(path, dpi=200, bbox_inches="tight")
    return fig


def plot_weekly(tab: pd.DataFrame, path):
    fig, ax = plt.subplots(figsize=(7.5, 0.42 * len(tab) + 1.4))
    im = ax.imshow(tab.to_numpy(), cmap="Blues", aspect="auto")
    for i in range(tab.shape[0]):
        for j in range(tab.shape[1]):
            v = tab.iat[i, j]
            ax.text(j, i, str(v), ha="center", va="center", fontsize=9,
                    color="white" if v > tab.to_numpy().max() * 0.6 else "#212529")
    ax.set_xticks(range(tab.shape[1]))
    ax.set_xticklabels([f"Tuần {c}" for c in tab.columns], fontsize=9)
    ax.set_yticks(range(tab.shape[0]))
    ax.set_yticklabels(tab.index)
    ax.set_title("Số URL mới mỗi tuần của 10 dịch vụ bị lạm dụng nhiều nhất\n(tương ứng Hình 2 của bài báo, theo tuần)",
                 fontsize=11)
    fig.colorbar(im, ax=ax, label="Số URL")
    fig.tight_layout()
    fig.savefig(path, dpi=200, bbox_inches="tight")
    return fig
