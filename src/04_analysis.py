"""
Script 04: Phân tích RQ1 và RQ2 (kèm RQ3/RQ4 bản nhẹ và độ nhạy của ngưỡng VirusTotal).

Đầu vào (đã có sau script 01b, 02, 03):
  ../data/urlhaus_snapshots/snapshot_*.json   (URL từ URLhaus)
  ../output/candidates_for_vt.csv             (eSLD nằm trong Tranco + hạng Tranco)
  ../output/vt_results.csv                    (kết quả VirusTotal)
Đầu ra: ../output/analysis/  (bảng CSV, biểu đồ PNG, summary.json)

Cách phân nhóm (theo phương pháp của bài báo, Mục 2.3):
  - "bị lạm dụng"  : eSLD nằm trong Tranco Top 1M VÀ VirusTotal có < 4 lượt phát hiện
  - các nhóm khác  : độc hại trên VT (>= 4), VT không có dữ liệu, hoặc không nằm trong Tranco
"""
import sys
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")

import glob
import json
import os
import re
from urllib.parse import urlparse

import numpy as np
import pandas as pd
import tldextract
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

SNAP_DIR = "../data/urlhaus_snapshots"
CAND_CSV = "../output/candidates_for_vt.csv"
VT_CSV = "../output/vt_results.csv"
OUT_DIR = "../output/analysis"
ABUSE_THRESHOLD = 4                      # giống bài báo: dưới 4 lượt phát hiện
SENSITIVITY = [1, 2, 4, 6, 10]           # thử nhiều ngưỡng (biến thể cải tiến)
IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

C_ABUSED = "#E8590C"
C_OTHER = "#1F4FD8"
plt.rcParams.update({"font.size": 11, "axes.spines.top": False, "axes.spines.right": False})


# ------------------------------------------------------------------ nạp dữ liệu
def classify_host(url):
    ext = tldextract.extract(url)
    if ext.suffix and ext.domain:
        return f"{ext.domain}.{ext.suffix}", "domain"
    if IPV4.match(ext.domain or ""):
        return None, "ip"
    return None, "other"


def as_list(v):
    if isinstance(v, list):
        return v
    if isinstance(v, str):
        return [t.strip() for t in v.split(",") if t.strip()]
    return []


def load_urls():
    files = sorted(glob.glob(f"{SNAP_DIR}/snapshot_*.json"))
    if not files:
        sys.exit("Không có snapshot nào. Chạy 01b_fetch_urlhaus_csv.py trước.")
    rows = []
    for path in files:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        for u in data.get("urls", []):
            if not u.get("url"):
                continue
            rows.append({
                "url": u["url"],
                "date_added": u.get("date_added"),
                "url_status": u.get("url_status"),
                "threat": u.get("threat"),
                "tags": as_list(u.get("tags")),
                "reporter": u.get("reporter"),
            })
    df = pd.DataFrame(rows)
    df["has_info"] = df["url_status"].notna() & df["reporter"].notna()
    df = df.sort_values("has_info").drop_duplicates("url", keep="last").drop(columns="has_info")
    kinds = df["url"].map(classify_host)
    df["esld"] = kinds.map(lambda x: x[0])
    df["kind"] = kinds.map(lambda x: x[1])
    df["ts"] = pd.to_datetime(df["date_added"], errors="coerce", utc=True)
    df["is_online"] = df["url_status"].astype(str).str.lower().eq("online")
    df["ext"] = df["url"].map(lambda u: os.path.splitext(urlparse(u).path)[1].lower().lstrip(".") or "None")
    return df


def to_bool(s):
    return s.astype(str).str.strip().str.lower().eq("true")


def load_vt():
    vt = pd.read_csv(VT_CSV)
    vt["vt_found"] = to_bool(vt["found"]) if "found" in vt else False
    for c in ("malicious", "suspicious"):
        vt[c] = pd.to_numeric(vt.get(c), errors="coerce")
    vt["det"] = vt["malicious"].fillna(0) + vt["suspicious"].fillna(0)
    return vt[["esld", "vt_found", "det"]]


# ------------------------------------------------------------------ main
if __name__ == "__main__":
    os.makedirs(OUT_DIR, exist_ok=True)
    urls = load_urls()
    cand = pd.read_csv(CAND_CSV)[["esld", "tranco_rank"]]
    vt = load_vt()

    t0, t1 = urls["ts"].min(), urls["ts"].max()
    span_days = (t1 - t0).total_seconds() / 86400 if pd.notna(t0) else float("nan")
    print(f"Dữ liệu: {len(urls)} URL duy nhất, từ {t0} đến {t1} (~{span_days:.1f} ngày)")

    # ---- bảng theo từng eSLD
    dom = urls[urls["kind"] == "domain"]
    g = dom.groupby("esld")
    dt = g.agg(reports=("url", "count"), first=("ts", "min"), last=("ts", "max"),
               reporters=("reporter", "nunique"), online_share=("is_online", "mean")).reset_index()
    dt["period_days"] = (dt["last"] - dt["first"]).dt.total_seconds() / 86400
    dt = dt.merge(cand, on="esld", how="left").merge(vt, on="esld", how="left")
    dt["vt_found"] = dt["vt_found"].fillna(False).astype(bool)
    dt["vt_queried"] = dt["esld"].isin(vt["esld"])

    def label(r, thr=ABUSE_THRESHOLD):
        if r["vt_found"] and r["det"] < thr:
            return "bi_lam_dung"
        if r["vt_found"]:
            return "doc_hai_tren_VT"
        if r["vt_queried"]:
            return "VT_khong_co_du_lieu"
        return "khong_xet_VT"

    dt["nhom"] = dt.apply(label, axis=1)
    dt["manual_label"] = ""          # cột để bạn gán nhãn thủ công cho phần cải tiến
    dt.sort_values("reports", ascending=False).to_csv(f"{OUT_DIR}/domains_table.csv", index=False, encoding="utf-8-sig")

    abused_set = set(dt.loc[dt["nhom"] == "bi_lam_dung", "esld"])
    urls["group"] = np.where(urls["kind"] == "ip", "ip",
                      np.where(urls["esld"].isin(abused_set), "bi_lam_dung", "ten_mien_khac"))

    n_dom = len(dt)
    n_ab = len(abused_set)
    n_cand = len(cand)
    n_q = int(dt["vt_queried"].sum())
    print(f"\n=== RQ1: mức độ phổ biến ===")
    print(f"Số eSLD duy nhất: {n_dom} | ứng viên trong Tranco: {n_cand} | đã truy vấn VT: {n_q}")
    if n_q < n_cand:
        print(f"  (còn {n_cand - n_q} ứng viên chưa truy vấn VT, chạy tiếp script 03 vào hôm sau)")
    print(f"Số eSLD bị lạm dụng (VT < {ABUSE_THRESHOLD}): {n_ab} = {100*n_ab/n_dom:.2f}% số eSLD")

    ab_reports = dt.loc[dt["nhom"] == "bi_lam_dung", "reports"].sum()
    share_reports = 100 * ab_reports / dt["reports"].sum()
    share = urls["group"].value_counts(normalize=True) * 100
    print(f"Nhóm bị lạm dụng đóng góp {share_reports:.1f}% số báo cáo có tên miền")
    print("Tỷ lệ URL theo nhóm: " + ", ".join(f"{k}={v:.1f}%" for k, v in share.items()))

    # ---- độ nhạy ngưỡng (biến thể)
    sens = []
    for thr in SENSITIVITY:
        sub = dt[dt["vt_found"] & (dt["det"] < thr)]
        sens.append({"nguong_VT_duoi": thr, "so_eSLD_bi_lam_dung": len(sub),
                     "ty_le_so_bao_cao_%": round(100 * sub["reports"].sum() / dt["reports"].sum(), 1)})
    sens = pd.DataFrame(sens)
    sens.to_csv(f"{OUT_DIR}/rq1_threshold_sensitivity.csv", index=False, encoding="utf-8-sig")
    print("\nĐộ nhạy theo ngưỡng VirusTotal:")
    print(sens.to_string(index=False))

    # ---- RQ2
    def stats(frame, name):
        big = frame[frame["reports"] >= 10]
        return {
            "nhom": name, "so_eSLD": len(frame),
            "bao_cao_trung_vi": frame["reports"].median(),
            "ty_le_chi_1_bao_cao_%": round(100 * (frame["reports"] == 1).mean(), 1),
            "thoi_gian_bao_cao_trung_vi_ngay": round(frame["period_days"].median(), 2),
            "so_ben_bao_cao_trung_vi": frame["reporters"].median(),
            "hang_Tranco_trung_vi": frame["tranco_rank"].median(),
            "so_eSLD_>=10_bao_cao": len(big),
        }
    ab = dt[dt["nhom"] == "bi_lam_dung"]
    rest = dt[dt["nhom"] != "bi_lam_dung"]
    rq2 = pd.DataFrame([stats(ab, "Bị lạm dụng"), stats(rest, "Tên miền khác"), stats(dt, "Tất cả tên miền")])
    rq2.to_csv(f"{OUT_DIR}/rq2_comparison.csv", index=False, encoding="utf-8-sig")
    print("\n=== RQ2: so sánh nhóm ===")
    print(rq2.T.to_string(header=False))
    print(f"Lưu ý: dữ liệu chỉ trải ~{span_days:.0f} ngày nên 'thời gian báo cáo' bị cắt ngắn so với bài báo (4 năm).")

    # ---- RQ3 bản nhẹ: loại mối đe dọa, thẻ, phần mở rộng
    dom_urls = urls[urls["kind"] != "ip"]
    tag_rows = []
    for grp, sub in dom_urls.groupby("group"):
        cnt = pd.Series([t for ts in sub["tags"] for t in ts]).value_counts().head(10)
        for t, c in cnt.items():
            tag_rows.append({"nhom": grp, "the": t, "so_url": int(c), "ty_le_%": round(100 * c / len(sub), 1)})
    pd.DataFrame(tag_rows).to_csv(f"{OUT_DIR}/rq3_top_tags.csv", index=False, encoding="utf-8-sig")
    ext_rows = []
    for grp, sub in urls.groupby("group"):
        cnt = sub["ext"].value_counts().head(10)
        for t, c in cnt.items():
            ext_rows.append({"nhom": grp, "phan_mo_rong": t, "so_url": int(c), "ty_le_%": round(100 * c / len(sub), 1)})
    pd.DataFrame(ext_rows).to_csv(f"{OUT_DIR}/rq3_top_extensions.csv", index=False, encoding="utf-8-sig")

    # ---- RQ4 bản nhẹ: tỷ lệ URL còn online tại thời điểm xuất file
    has_status = urls["url_status"].notna()
    onl = urls[has_status].groupby("group")["is_online"].mean().mul(100).round(1)
    print("\n=== RQ4 (bản nhẹ): % URL đang online tại thời điểm tải file ===")
    print(onl.to_string())
    print("  (URLhaus url_status chỉ là trạng thái tại lúc xuất file, chưa phải đo chủ động như bài báo)")
    onl.to_csv(f"{OUT_DIR}/rq4_online_share.csv", header=["ty_le_online_%"], encoding="utf-8-sig")

    # ---------------------------------------------------------------- biểu đồ
    # 1) RQ1: tỷ lệ eSLD / báo cáo / URL của nhóm bị lạm dụng
    fig, ax = plt.subplots(figsize=(6.5, 4))
    vals = [100 * n_ab / n_dom, share_reports, share.get("bi_lam_dung", 0)]
    bars = ax.bar(["% số eSLD", "% số báo cáo", "% số URL"], vals, color=C_ABUSED)
    for b, v in zip(bars, vals):
        ax.text(b.get_x() + b.get_width() / 2, v + 0.8, f"{v:.1f}%", ha="center", fontsize=11)
    ax.set_ylabel("Phần của nhóm bị lạm dụng (%)")
    ax.set_title("RQ1: nhóm bị lạm dụng chiếm bao nhiêu")
    ax.set_ylim(0, max(vals) * 1.2 + 1)
    fig.tight_layout(); fig.savefig(f"{OUT_DIR}/rq1_shares.png", dpi=200); plt.close(fig)

    # 2) RQ2: CDF thời gian báo cáo
    fig, ax = plt.subplots(figsize=(6.5, 4))
    for frame, name, col in [(ab, "Bị lạm dụng", C_ABUSED), (dt, "Tất cả tên miền", C_OTHER)]:
        x = np.sort(frame["period_days"].dropna().values)
        if len(x):
            ax.step(x, np.arange(1, len(x) + 1) / len(x), where="post", label=f"{name} (n={len(x)})", color=col, lw=2)
    ax.set_xlabel("Thời gian báo cáo (ngày, từ lần đầu đến lần cuối)")
    ax.set_ylabel("CDF"); ax.set_title("RQ2: thời gian báo cáo của tên miền"); ax.legend()
    fig.tight_layout(); fig.savefig(f"{OUT_DIR}/rq2_cdf_period.png", dpi=200); plt.close(fig)

    # 3) RQ2: số báo cáo trên mỗi tên miền (thang log)
    fig, ax = plt.subplots(figsize=(6.5, 4))
    data, labs = [], []
    for frame, name in [(ab, "Bị lạm dụng"), (rest, "Tên miền khác")]:
        if len(frame):
            data.append(frame["reports"].values); labs.append(f"{name}\n(n={len(frame)})")
    if data:
        bp = ax.boxplot(data, tick_labels=labs, patch_artist=True, showfliers=True)
        for patch, col in zip(bp["boxes"], [C_ABUSED, C_OTHER]):
            patch.set_facecolor(col); patch.set_alpha(0.55)
        ax.set_yscale("log"); ax.set_ylabel("Số báo cáo trên mỗi eSLD (log)")
        ax.set_title("RQ2: độ phổ biến trong báo cáo")
    fig.tight_layout(); fig.savefig(f"{OUT_DIR}/rq2_reports_box.png", dpi=200); plt.close(fig)

    # 4) Độ nhạy ngưỡng
    fig, ax = plt.subplots(figsize=(6.5, 4))
    ax.bar([f"< {t}" for t in sens["nguong_VT_duoi"]], sens["so_eSLD_bi_lam_dung"], color=C_OTHER)
    for i, v in enumerate(sens["so_eSLD_bi_lam_dung"]):
        ax.text(i, v + 0.3, str(v), ha="center")
    ax.axvline(SENSITIVITY.index(ABUSE_THRESHOLD), color=C_ABUSED, ls="--", lw=1)
    ax.set_xlabel("Ngưỡng số lượt phát hiện trên VirusTotal (đường cam = ngưỡng của bài báo)")
    ax.set_ylabel("Số eSLD bị lạm dụng"); ax.set_title("Độ nhạy của ngưỡng VirusTotal")
    fig.tight_layout(); fig.savefig(f"{OUT_DIR}/rq1_threshold_sensitivity.png", dpi=200); plt.close(fig)

    # 5) RQ4 bản nhẹ
    if len(onl):
        fig, ax = plt.subplots(figsize=(6.5, 4))
        order = [g_ for g_ in ["bi_lam_dung", "ten_mien_khac", "ip"] if g_ in onl.index]
        names = {"bi_lam_dung": "Bị lạm dụng", "ten_mien_khac": "Tên miền khác", "ip": "Địa chỉ IP"}
        ax.bar([names[o] for o in order], [onl[o] for o in order], color=[C_ABUSED, C_OTHER, "#8A8A8A"][:len(order)])
        for i, o in enumerate(order):
            ax.text(i, onl[o] + 0.8, f"{onl[o]:.1f}%", ha="center")
        ax.set_ylabel("% URL đang online"); ax.set_title("RQ4 (bản nhẹ): URL còn online khi tải file")
        fig.tight_layout(); fig.savefig(f"{OUT_DIR}/rq4_online_share.png", dpi=200); plt.close(fig)

    summary = {
        "so_url": int(len(urls)), "khoang_thoi_gian": [str(t0), str(t1)],
        "so_eSLD": int(n_dom), "so_ung_vien_Tranco": int(n_cand), "so_da_truy_van_VT": n_q,
        "so_eSLD_bi_lam_dung": int(n_ab), "ty_le_eSLD_bi_lam_dung_%": round(100 * n_ab / n_dom, 2),
        "ty_le_bao_cao_cua_nhom_bi_lam_dung_%": round(share_reports, 1),
        "ty_le_url_theo_nhom_%": {k: round(v, 1) for k, v in share.items()},
    }
    with open(f"{OUT_DIR}/summary.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    print(f"\n✅ Đã lưu bảng, biểu đồ và summary.json vào {OUT_DIR}")
    print("   Mở domains_table.csv để xem từng eSLD và điền cột manual_label (phục vụ phần cải tiến).")