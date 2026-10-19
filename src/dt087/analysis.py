"""Baseline của bài báo và tái lập RQ1–RQ3: bảng tên miền, nhóm, độ nhạy ngưỡng, kiểm định, bootstrap."""
from __future__ import annotations

import numpy as np
import pandas as pd
from scipy.stats import mannwhitneyu

from .categories import OTHER, categorize

GROUP_ABUSED = "bi_lam_dung"
GROUP_NAMES = {"bi_lam_dung": "Bị lạm dụng", "ten_mien_khac": "Tên miền khác", "ip": "Địa chỉ IP"}


def vt_frame(vt_data: dict) -> pd.DataFrame:
    rows = []
    for k, v in vt_data.items():
        found = v.get("found")
        found = str(found).strip().lower() == "true" if not isinstance(found, bool) else found
        mal = pd.to_numeric(v.get("malicious"), errors="coerce")
        sus = pd.to_numeric(v.get("suspicious"), errors="coerce")
        ok = bool(found) and "error" not in v
        rows.append({"esld": k, "vt_has": True, "vt_found": ok,
                     "vt_full": ("n_pop_ranks" in v) or (not found and "error" not in v),
                     "det": (0 if pd.isna(mal) else mal) + (0 if pd.isna(sus) else sus),
                     **{c: v.get(c) for c in ("reputation", "n_pop_ranks", "best_pop_rank", "creation_date",
                                              "n_categories", "categories", "queried_at")}})
    cols = ["esld", "vt_has", "vt_found", "vt_full", "det", "reputation", "n_pop_ranks", "best_pop_rank", "creation_date",
            "n_categories", "categories", "queried_at"]
    return pd.DataFrame(rows, columns=cols)


def paper_rule(in_tranco, vt_found, det, threshold: int):
    """Luật của bài báo (Mục 2.3): tên miền phổ biến (Tranco Top 1M) và VirusTotal < threshold phát hiện."""
    return np.asarray(in_tranco, bool) & np.asarray(vt_found, bool) & (np.asarray(det, float) < threshold)


def domain_table(urls: pd.DataFrame, tranco: pd.DataFrame, vt: pd.DataFrame, threshold: int) -> pd.DataFrame:
    dom = urls[urls["kind"] == "domain"]
    g = dom.groupby("esld")
    t = g.agg(reports=("url", "count"), first=("ts", "min"), last=("ts", "max"),
              reporters=("reporter", "nunique"), online_share=("is_online", "mean")).reset_index()
    t["period_days"] = (t["last"] - t["first"]).dt.total_seconds() / 86400
    t = t.merge(tranco.rename(columns={"domain": "esld"}), on="esld", how="left")
    t["in_tranco"] = t["tranco_rank"].notna()
    t = t.merge(vt, on="esld", how="left")
    t["vt_has"] = t["vt_has"].fillna(False).astype(bool)
    t["vt_found"] = t["vt_found"].fillna(False).astype(bool)
    t["vt_full"] = t["vt_full"].fillna(False).astype(bool)
    t["det"] = pd.to_numeric(t["det"], errors="coerce")
    abused = paper_rule(t["in_tranco"], t["vt_found"], t["det"].fillna(np.inf), threshold)
    t["nhom"] = np.select(
        [abused, t["in_tranco"] & t["vt_found"], t["in_tranco"] & t["vt_has"], t["in_tranco"]],
        [GROUP_ABUSED, "doc_hai_tren_VT", "VT_khong_co_du_lieu", "chua_tra_VT"], default="ngoai_Tranco")
    t["dich_vu_v1"] = t["esld"].map(lambda e: categorize(e, "v1"))
    t["dich_vu"] = t["esld"].map(lambda e: categorize(e, "v2"))
    return t.sort_values("reports", ascending=False).reset_index(drop=True)


def url_groups(urls: pd.DataFrame, abused: set) -> pd.Series:
    return pd.Series(np.where(urls["kind"] == "ip", "ip",
                              np.where(urls["esld"].isin(abused), GROUP_ABUSED, "ten_mien_khac")), index=urls.index)


def rq1_summary(dt: pd.DataFrame, urls: pd.DataFrame, groups: pd.Series) -> dict:
    ab = dt["nhom"] == GROUP_ABUSED
    return {"n_urls": len(urls), "n_eslds": len(dt), "n_in_tranco": int(dt["in_tranco"].sum()),
            "n_vt_has": int(dt["vt_has"].sum()), "n_abused": int(ab.sum()),
            "abused_share_eslds_%": round(float(100 * ab.mean()), 2),
            "abused_share_reports_%": round(float(100 * dt.loc[ab, "reports"].sum() / dt["reports"].sum()), 2),
            "url_group_%": (groups.value_counts(normalize=True) * 100).round(2).to_dict(),
            "group_counts": dt["nhom"].value_counts().to_dict()}


def sensitivity(dt: pd.DataFrame, thresholds: list[int]) -> pd.DataFrame:
    rows = []
    for t in thresholds:
        m = paper_rule(dt["in_tranco"], dt["vt_found"], dt["det"].fillna(np.inf), t)
        rows.append({"nguong_VT_duoi": t, "so_eSLD_bi_lam_dung": int(m.sum()),
                     "ty_le_so_bao_cao_%": round(100 * dt.loc[m, "reports"].sum() / dt["reports"].sum(), 2)})
    return pd.DataFrame(rows)


def _grp_stats(f: pd.DataFrame, name: str) -> dict:
    return {"nhom": name, "so_eSLD": len(f), "bao_cao_trung_vi": f["reports"].median(),
            "ty_le_chi_1_bao_cao_%": round(100 * (f["reports"] == 1).mean(), 1) if len(f) else None,
            "thoi_gian_bao_cao_trung_vi_ngay": round(f["period_days"].median(), 2) if len(f) else None,
            "hang_Tranco_trung_vi": f["tranco_rank"].median(),
            "so_eSLD_>=10_bao_cao": int((f["reports"] >= 10).sum())}


def rq2(dt: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    ab, rest = dt[dt["nhom"] == GROUP_ABUSED], dt[dt["nhom"] != GROUP_ABUSED]
    comp = pd.DataFrame([_grp_stats(ab, "Bị lạm dụng"), _grp_stats(rest, "Tên miền khác"),
                         _grp_stats(dt, "Tất cả")]).set_index("nhom")
    tests = []
    for col, name in [("reports", "Số báo cáo"), ("period_days", "Thời gian báo cáo"), ("reporters", "Số người báo cáo")]:
        a, o = ab[col].dropna(), rest[col].dropna()
        if len(a) and len(o):
            u, p = mannwhitneyu(a, o, alternative="two-sided")
            tests.append({"chi_so": name, "n_bi_lam_dung": len(a), "n_khac": len(o), "U": float(u), "p_value": float(p),
                          "rank_biserial": round(2 * u / (len(a) * len(o)) - 1, 3)})
    return comp, pd.DataFrame(tests)


def bootstrap(dt: pd.DataFrame, seeds: list[int], n_boot: int) -> pd.DataFrame:
    rep = dt["reports"].to_numpy()
    is_ab = (dt["nhom"] == GROUP_ABUSED).to_numpy()
    a_vals, o_vals = rep[is_ab], rep[~is_ab]
    rows = []
    if not len(a_vals) or not len(o_vals):
        return pd.DataFrame(columns=["seed", "chi_so", "CI95_thap", "CI95_cao"])
    for seed in seeds:
        rng = np.random.default_rng(seed)
        med_a = [np.median(rng.choice(a_vals, len(a_vals))) for _ in range(n_boot)]
        med_o = [np.median(rng.choice(o_vals, len(o_vals))) for _ in range(n_boot)]
        share = []
        for _ in range(n_boot):
            idx = rng.integers(0, len(rep), len(rep))
            share.append(100 * rep[idx][is_ab[idx]].sum() / rep[idx].sum())
        for m, arr in [("trung_vi_bao_cao_bi_lam_dung", med_a), ("trung_vi_bao_cao_khac", med_o),
                       ("ty_le_bao_cao_nhom_bi_lam_dung_%", share)]:
            lo, hi = np.percentile(arr, [2.5, 97.5])
            rows.append({"seed": seed, "chi_so": m, "CI95_thap": round(float(lo), 2), "CI95_cao": round(float(hi), 2)})
    return pd.DataFrame(rows)


def rq3_categories(dt: pd.DataFrame, urls_dom: pd.DataFrame) -> dict:
    ab = dt[dt["nhom"] == GROUP_ABUSED]
    tot = dt["reports"].sum()
    cat = (ab.groupby("dich_vu").agg(so_eSLD=("esld", "count"), so_bao_cao=("reports", "sum"))
             .sort_values("so_eSLD", ascending=False))
    cat["ty_le_eSLD_trong_nhom_%"] = (100 * cat["so_eSLD"] / max(len(ab), 1)).round(1)
    cat["ty_le_tong_bao_cao_%"] = (100 * cat["so_bao_cao"] / tot).round(1)

    def cov(col):
        c = ab[col] != OTHER
        return {"eSLD_%": round(float(100 * c.mean()), 1) if len(ab) else None,
                "bao_cao_%": round(float(100 * ab.loc[c, "reports"].sum() / max(ab["reports"].sum(), 1)), 1)}
    all_cov = round(float(100 * (dt["dich_vu"] != OTHER).mean()), 1)
    return {"table": cat, "coverage_v1": cov("dich_vu_v1"), "coverage_v2": cov("dich_vu"),
            "coverage_v2_all_eslds_%": all_cov,
            "unclassified": ab[ab["dich_vu"] == OTHER][["esld", "reports", "tranco_rank", "det"]],
            "threat_%": (urls_dom["threat"].fillna("(trống)").value_counts(normalize=True) * 100).round(1).to_dict(),
            "has_shortener": bool((ab["dich_vu"] == "Rút gọn URL").any())}


def vt_drift(legacy: dict, current: dict, in_tranco: set, threshold: int) -> pd.DataFrame:
    """So số phát hiện VirusTotal giữa hai lần tra (độ ổn định của nhãn baseline theo thời gian)."""
    rows = []
    for k in sorted(set(legacy) & set(current)):
        a, b = legacy[k], current[k]
        if not (a.get("found") and b.get("found")):
            continue
        da = (a.get("malicious") or 0) + (a.get("suspicious") or 0)
        db = (b.get("malicious") or 0) + (b.get("suspicious") or 0)
        rows.append({"esld": k, "in_tranco": k in in_tranco, "det_lan_dau": da, "det_lan_sau": db,
                     "chenh": db - da, "doi_nhom": (da < threshold) != (db < threshold)})
    return pd.DataFrame(rows, columns=["esld", "in_tranco", "det_lan_dau", "det_lan_sau", "chenh", "doi_nhom"])
