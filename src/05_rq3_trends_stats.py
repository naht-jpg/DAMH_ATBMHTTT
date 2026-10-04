"""
Script 05 (chạy SAU 04_analysis.py): bổ sung các phần đề tài DT087 yêu cầu.
  (a) RQ3: phân loại dịch vụ bị lạm dụng (cloud, hosting, rút gọn URL, chia sẻ tệp, ...)
      bằng bộ luật (baseline) + độ bao phủ (coverage)
  (b) Xu hướng theo thời gian (temporal analysis): số URL mỗi ngày theo nhóm
  (c) Độ trung tâm đồ thị (graph centrality): đồ thị eSLD - họ malware
  (d) Kiểm định thống kê RQ2 (Mann-Whitney U) + bootstrap khoảng tin cậy 95% với 3 seed
  (e) Manifest tái lập: checksum SHA256 của dữ liệu đầu vào, tham số, phiên bản thư viện
Không gọi API nào, chỉ dùng dữ liệu đã có.
Cài thêm nếu thiếu:  pip install networkx scipy
"""
import sys
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")

import glob
import hashlib
import importlib.util
import json
import os
import platform
import time

import numpy as np
import pandas as pd
import networkx as nx
import scipy
from scipy.stats import mannwhitneyu
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("a04", os.path.join(HERE, "04_analysis.py"))
a04 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(a04)

OUT = a04.OUT_DIR
DOM_TABLE = f"{OUT}/domains_table.csv"
TRANCO_CSV = "../data/tranco_Q2K34-1m.csv/top-1m.csv"
SEEDS = [0, 1, 2]
N_BOOT = 2000
C_AB, C_OT, C_IP = "#E8590C", "#1F4FD8", "#8A8A8A"

# ---------------------------------------------------------------- (a) bộ luật phân loại dịch vụ (baseline)
# Khớp chính xác theo eSLD. Bạn có thể bổ sung tên miền vào danh sách khi xem file rq3_unclassified.csv.
CATEGORY_RULES = {
    "Cloud / CDN / lưu trữ đối tượng": [
        "amazonaws.com", "cloudfront.net", "r2.dev", "workers.dev", "pages.dev", "vercel.app", "netlify.app",
        "windows.net", "azurewebsites.net", "azureedge.net", "googleapis.com", "googleusercontent.com",
        "firebaseapp.com", "firebasestorage.app", "web.app", "appspot.com", "herokuapp.com", "onrender.com",
        "fly.dev", "b-cdn.net", "digitaloceanspaces.com", "imagekit.io", "aliyuncs.com", "myqcloud.com",
        "backblazeb2.com", "wasabisys.com", "google.com", "live.com", "sharepoint.com", "1drv.ms",
    ],
    "Hosting web / tạo website": [
        "000webhostapp.com", "weebly.com", "wixsite.com", "blogspot.com", "wordpress.com", "github.io",
        "glitch.me", "repl.co", "replit.app", "rf.gd", "epizy.com", "infinityfreeapp.com", "free.nf",
        "42web.io", "kesug.com", "byethost.com", "netai.net", "comuf.com", "comxa.com", "hol.es",
        "square.site", "webflow.io", "site123.me", "jimdofree.com",
    ],
    "Rút gọn URL": [
        "bit.ly", "tinyurl.com", "is.gd", "cutt.ly", "t.co", "rb.gy", "shorturl.at", "goo.gl", "ow.ly",
        "t.ly", "rebrand.ly", "tiny.cc", "v.gd", "s.id", "bit.do", "shorturl.me",
    ],
    "Chia sẻ tệp": [
        "mediafire.com", "mega.nz", "mega.co.nz", "dropbox.com", "dropboxusercontent.com", "pixeldrain.com",
        "anonfiles.com", "filen.io", "gofile.io", "transfer.sh", "catbox.moe", "uploadnow.io", "sendspace.com",
        "4shared.com", "wetransfer.com", "files.fm", "tmpfiles.org", "file.io", "krakenfiles.com", "od.lk",
        "megawrzuta.pl", "qu.ax", "litterbox.catbox.moe", "bashupload.com", "temp.sh",
    ],
    "Kho mã nguồn": [
        "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "bitbucket.com",
        "sourceforge.net", "codeberg.org", "gitee.com",
    ],
    "DNS động / tunnel": [
        "ddns.net", "duckdns.org", "no-ip.biz", "no-ip.org", "hopto.org", "eu.org", "dynu.net",
        "freeddns.org", "ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "serveo.net",
        "loca.lt", "zapto.org", "sytes.net", "myftp.biz", "ddnsking.com",
    ],
    "Nhắn tin / mạng xã hội": [
        "discordapp.com", "discord.com", "discordapp.net", "telegram.org", "t.me", "facebook.com",
        "vk.com", "twitter.com", "x.com",
    ],
}
OTHER_CAT = "Khác (chưa phân loại)"


def categorize(esld):
    for cat, lst in CATEGORY_RULES.items():
        if esld in lst:
            return cat
    return OTHER_CAT


# ---------------------------------------------------------------- (c) thẻ không phải họ malware
GENERIC_TAGS = {
    "exe", "elf", "dll", "32-bit", "64-bit", "zip", "rar", "7z", "sh", "bat", "ps1", "vbs", "js", "hta",
    "doc", "docx", "xls", "xlsx", "msi", "apk", "jar", "iso", "img", "lnk", "pdf", "txt", "html", "php",
    "arm", "arm4", "arm5", "arm6", "arm7", "aarch64", "mips", "mipsel", "x86", "x86-64", "x86_64", "i686",
    "powerpc", "ppc", "sparc", "m68k", "sh4", "ascii", "encrypted", "opendir", "payload", "malware",
    "botnet", "c2", "dropper", "loader", "stealer", "rat", "trojan", "ua-wget", "none", "geofenced",
    "ip-check", "github", "discord", "cloudflare", "macro", "script", "zip-encrypted",
}


def is_family(tag):
    t = tag.strip().lower()
    return bool(t) and t not in GENERIC_TAGS and not t.startswith(("dropped-by-", "ua-", "geo-"))


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def rank_biserial(u, n1, n2):
    return 2 * u / (n1 * n2) - 1


if __name__ == "__main__":
    if not os.path.exists(DOM_TABLE):
        sys.exit("Chưa có domains_table.csv. Chạy 04_analysis.py trước.")
    os.makedirs(OUT, exist_ok=True)
    t_start = time.time()

    urls = a04.load_urls()
    dt = pd.read_csv(DOM_TABLE)
    abused = set(dt.loc[dt["nhom"] == "bi_lam_dung", "esld"])
    urls["group"] = np.where(urls["kind"] == "ip", "ip",
                      np.where(urls["esld"].isin(abused), "bi_lam_dung", "ten_mien_khac"))
    report = {}

    # ============================================================ (a) RQ3
    dt["dich_vu"] = dt["esld"].map(categorize)
    ab = dt[dt["nhom"] == "bi_lam_dung"].copy()
    tot_rep = dt["reports"].sum()
    cat = (ab.groupby("dich_vu").agg(so_eSLD=("esld", "count"), so_bao_cao=("reports", "sum"))
             .sort_values("so_eSLD", ascending=False))
    cat["ty_le_eSLD_trong_nhom_%"] = (100 * cat["so_eSLD"] / max(len(ab), 1)).round(1)
    cat["ty_le_tong_bao_cao_%"] = (100 * cat["so_bao_cao"] / tot_rep).round(1)
    cat.to_csv(f"{OUT}/rq3_service_categories.csv", encoding="utf-8-sig")
    unclassified = ab[ab["dich_vu"] == OTHER_CAT][["esld", "reports", "tranco_rank", "det"]].sort_values("reports", ascending=False)
    unclassified.to_csv(f"{OUT}/rq3_unclassified.csv", index=False, encoding="utf-8-sig")
    coverage = 100 * (1 - len(unclassified) / max(len(ab), 1))
    threat = urls.loc[urls["kind"] == "domain", "threat"].fillna("(trống)").value_counts(normalize=True).mul(100).round(1)

    print("=== (a) RQ3: loại dịch vụ bị lạm dụng (bộ luật baseline) ===")
    print(cat.to_string())
    print(f"Độ bao phủ của bộ luật: {coverage:.1f}% số eSLD bị lạm dụng ({len(ab) - len(unclassified)}/{len(ab)})")
    print("Phân bố cột 'threat' của URLhaus (URL có tên miền): " + ", ".join(f"{k}={v}%" for k, v in threat.items()))
    report["rq3"] = {"coverage_%": round(coverage, 1), "n_abused": int(len(ab)),
                     "categories": cat.reset_index().to_dict(orient="records"),
                     "threat_share_%": threat.to_dict()}

    if len(cat):
        fig, ax = plt.subplots(figsize=(8, 4.2))
        c2 = cat.iloc[::-1]
        bars = ax.barh(c2.index, c2["so_eSLD"], color=[C_IP if i == OTHER_CAT else C_AB for i in c2.index])
        for b, n, r in zip(bars, c2["so_eSLD"], c2["ty_le_tong_bao_cao_%"]):
            ax.text(b.get_width() + 0.2, b.get_y() + b.get_height() / 2, f"{n} eSLD · {r}% báo cáo", va="center", fontsize=10)
        ax.set_xlabel("Số eSLD bị lạm dụng"); ax.set_title("RQ3: loại dịch vụ bị lạm dụng")
        ax.set_xlim(0, c2["so_eSLD"].max() * 1.6 + 1)
        fig.tight_layout(); fig.savefig(f"{OUT}/rq3_service_categories.png", dpi=200); plt.close(fig)

    # ============================================================ (b) xu hướng theo thời gian
    tsd = urls.dropna(subset=["ts"]).copy()
    tsd["day"] = tsd["ts"].dt.floor("D")
    daily = tsd.groupby(["day", "group"]).size().unstack(fill_value=0).sort_index()
    if len(daily) > 2:
        daily = daily.iloc[1:-1]          # bỏ ngày đầu và cuối vì thường không đủ 24 giờ
    daily.to_csv(f"{OUT}/temporal_daily_counts.csv", encoding="utf-8-sig")
    slopes = {}
    x = np.arange(len(daily))
    for gname in daily.columns:
        if len(daily) >= 3:
            slopes[gname] = round(float(np.polyfit(x, daily[gname].values, 1)[0]), 2)
    dom_daily = daily.drop(columns=["ip"], errors="ignore")
    ab_share_daily = (100 * dom_daily.get("bi_lam_dung", 0) / dom_daily.sum(axis=1).replace(0, np.nan)).round(1)
    print("\n=== (b) Xu hướng theo thời gian ===")
    print(f"Số ngày đủ dữ liệu: {len(daily)}")
    print("URL trung bình mỗi ngày: " + ", ".join(f"{k}={daily[k].mean():.1f}" for k in daily.columns))
    print("Độ dốc (URL thay đổi mỗi ngày): " + ", ".join(f"{k}={v:+}" for k, v in slopes.items()))
    print(f"Tỷ lệ URL bị lạm dụng trong URL có tên miền theo ngày: trung bình {ab_share_daily.mean():.1f}%, "
          f"thấp nhất {ab_share_daily.min():.1f}%, cao nhất {ab_share_daily.max():.1f}%")
    report["temporal"] = {"days": int(len(daily)), "mean_per_day": daily.mean().round(1).to_dict(),
                          "slope_per_day": slopes,
                          "abused_share_of_domain_urls_%": {"mean": round(float(ab_share_daily.mean()), 1),
                                                            "min": round(float(ab_share_daily.min()), 1),
                                                            "max": round(float(ab_share_daily.max()), 1)}}
    if len(daily):
        fig, ax = plt.subplots(figsize=(8, 4))
        names = {"bi_lam_dung": ("Tên miền bị lạm dụng", C_AB), "ten_mien_khac": ("Tên miền khác", C_OT), "ip": ("Địa chỉ IP", C_IP)}
        for gname in [g for g in ["ip", "ten_mien_khac", "bi_lam_dung"] if g in daily.columns]:
            ax.plot(daily.index, daily[gname], label=names[gname][0], color=names[gname][1], lw=2)
        ax.set_yscale("log"); ax.set_ylabel("Số URL mới mỗi ngày (log)")
        ax.set_title("Xu hướng URL mới theo ngày"); ax.legend()
        fig.autofmt_xdate(); fig.tight_layout(); fig.savefig(f"{OUT}/temporal_daily.png", dpi=200); plt.close(fig)

    # ============================================================ (c) độ trung tâm đồ thị
    G = nx.Graph()
    dom_urls = urls[(urls["kind"] == "domain") & urls["esld"].notna()]
    for esld, tags in zip(dom_urls["esld"], dom_urls["tags"]):
        for t in tags:
            if is_family(t):
                fam = "fam:" + t.strip()
                if G.has_edge(esld, fam):
                    G[esld][fam]["weight"] += 1
                else:
                    G.add_node(esld, kind="esld"); G.add_node(fam, kind="family")
                    G.add_edge(esld, fam, weight=1)
    print("\n=== (c) Đồ thị eSLD - họ malware ===")
    if G.number_of_edges():
        deg = nx.degree_centrality(G)
        k = None if G.number_of_nodes() <= 1500 else 500
        btw = nx.betweenness_centrality(G, k=k, seed=0)
        rows = []
        for n, d in G.nodes(data=True):
            if d["kind"] == "esld":
                rows.append({"esld": n, "so_ho_malware": G.degree(n), "degree_centrality": round(deg[n], 4),
                             "betweenness": round(btw[n], 4), "nhom": "bi_lam_dung" if n in abused else "ten_mien_khac",
                             "dich_vu": categorize(n)})
        gt = pd.DataFrame(rows).sort_values(["so_ho_malware", "betweenness"], ascending=False)
        gt.to_csv(f"{OUT}/graph_centrality.csv", index=False, encoding="utf-8-sig")
        n_fam = sum(1 for _, d in G.nodes(data=True) if d["kind"] == "family")
        print(f"Đồ thị: {len(gt)} eSLD, {n_fam} họ malware, {G.number_of_edges()} cạnh")
        print("Top 10 eSLD theo số họ malware:")
        print(gt.head(10)[["esld", "nhom", "dich_vu", "so_ho_malware", "betweenness"]].to_string(index=False))
        a_f = gt.loc[gt["nhom"] == "bi_lam_dung", "so_ho_malware"]
        o_f = gt.loc[gt["nhom"] == "ten_mien_khac", "so_ho_malware"]
        g_stat = {}
        if len(a_f) and len(o_f):
            u, pv = mannwhitneyu(a_f, o_f, alternative="two-sided")
            g_stat = {"median_families_abused": float(a_f.median()), "median_families_other": float(o_f.median()),
                      "U": float(u), "p_value": float(pv), "rank_biserial": round(rank_biserial(u, len(a_f), len(o_f)), 3)}
            print(f"Số họ malware trung vị: bị lạm dụng {a_f.median()} so với khác {o_f.median()} "
                  f"(Mann-Whitney p = {pv:.3g})")
        report["graph"] = {"n_esld": int(len(gt)), "n_families": int(n_fam), "n_edges": int(G.number_of_edges()),
                           "top10": gt.head(10).to_dict(orient="records"), "test": g_stat}
        top = gt.head(10).iloc[::-1]
        fig, ax = plt.subplots(figsize=(8, 4.2))
        ax.barh(top["esld"], top["so_ho_malware"], color=[C_AB if g == "bi_lam_dung" else C_OT for g in top["nhom"]])
        ax.set_xlabel("Số họ malware khác nhau (bậc của nút)")
        ax.set_title("Độ trung tâm: eSLD liên kết với nhiều họ malware nhất\n(cam = bị lạm dụng, xanh = tên miền khác)")
        fig.tight_layout(); fig.savefig(f"{OUT}/graph_top_degree.png", dpi=200); plt.close(fig)
    else:
        print("Không có thẻ họ malware nào để dựng đồ thị.")

    # ============================================================ (d) kiểm định + bootstrap 3 seed
    a_df = dt[dt["nhom"] == "bi_lam_dung"]
    o_df = dt[dt["nhom"] != "bi_lam_dung"]
    tests = {}
    print("\n=== (d) Kiểm định RQ2 (bị lạm dụng so với tên miền khác) ===")
    for col, name in [("reports", "số báo cáo"), ("period_days", "thời gian báo cáo")]:
        a_v, o_v = a_df[col].dropna(), o_df[col].dropna()
        if len(a_v) and len(o_v):
            u, pv = mannwhitneyu(a_v, o_v, alternative="two-sided")
            r = rank_biserial(u, len(a_v), len(o_v))
            tests[col] = {"U": float(u), "p_value": float(pv), "rank_biserial": round(r, 3), "n1": int(len(a_v)), "n2": int(len(o_v))}
            print(f"{name}: Mann-Whitney U = {u:.0f}, p = {pv:.3g}, hệ số rank-biserial = {r:.2f}")

    rep_arr = dt["reports"].to_numpy()
    is_ab = (dt["nhom"] == "bi_lam_dung").to_numpy()
    boot_rows = []
    for seed in SEEDS:
        rng = np.random.default_rng(seed)
        a_vals, o_vals = a_df["reports"].to_numpy(), o_df["reports"].to_numpy()
        med_a, med_o, share = [], [], []
        for _ in range(N_BOOT):
            med_a.append(np.median(rng.choice(a_vals, len(a_vals), replace=True)))
            med_o.append(np.median(rng.choice(o_vals, len(o_vals), replace=True)))
            idx = rng.integers(0, len(rep_arr), len(rep_arr))
            share.append(100 * rep_arr[idx][is_ab[idx]].sum() / rep_arr[idx].sum())
        for metric, arr in [("trung_vi_bao_cao_bi_lam_dung", med_a), ("trung_vi_bao_cao_khac", med_o),
                            ("ty_le_bao_cao_nhom_bi_lam_dung_%", share)]:
            lo, hi = np.percentile(arr, [2.5, 97.5])
            boot_rows.append({"seed": seed, "chi_so": metric, "CI95_thap": round(float(lo), 2), "CI95_cao": round(float(hi), 2)})
    boot = pd.DataFrame(boot_rows)
    boot.to_csv(f"{OUT}/bootstrap_ci_3seeds.csv", index=False, encoding="utf-8-sig")
    print(f"\nBootstrap khoảng tin cậy 95% ({N_BOOT} lần lấy mẫu, seed {SEEDS}):")
    print(boot.pivot(index="chi_so", columns="seed", values=["CI95_thap", "CI95_cao"]).to_string())
    report["stats"] = {"mann_whitney": tests, "bootstrap": boot_rows}

    # ============================================================ (e) manifest tái lập
    inputs = sorted(glob.glob(f"{a04.SNAP_DIR}/snapshot_*.json")) + [a04.CAND_CSV, a04.VT_CSV, DOM_TABLE]
    if os.path.exists(TRANCO_CSV):
        inputs.append(TRANCO_CSV)
    import tldextract
    manifest = {
        "run_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "duration_s": round(time.time() - t_start, 1),
        "params": {"abuse_threshold_vt_lt": a04.ABUSE_THRESHOLD, "sensitivity": a04.SENSITIVITY,
                   "seeds": SEEDS, "n_boot": N_BOOT},
        "inputs_sha256": {os.path.relpath(p, ".."): sha256(p) for p in inputs if os.path.exists(p)},
        "versions": {"python": platform.python_version(), "pandas": pd.__version__, "numpy": np.__version__,
                     "networkx": nx.__version__, "scipy": scipy.__version__, "matplotlib": matplotlib.__version__,
                     "tldextract": getattr(tldextract, "__version__", "?")},
        "platform": platform.platform(),
    }
    with open(f"{OUT}/run_manifest.json", "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    with open(f"{OUT}/summary05.json", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2, default=str)
    print(f"\n✅ Xong sau {manifest['duration_s']} giây. Kết quả và run_manifest.json nằm trong {OUT}")
    print("   Xem rq3_unclassified.csv: các eSLD bị lạm dụng mà bộ luật chưa phân loại được.")