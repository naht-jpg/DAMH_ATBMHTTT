"""Phân tích theo thời gian: xu hướng URL mới mỗi ngày (có kiểm định) và RQ4 thời gian sống (Kaplan–Meier).

RQ4 là phép đo thụ động: dùng last_online do URLhaus ghi, không truy cập URL độc hại nào.
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from scipy.stats import kendalltau, linregress


def daily_counts(urls: pd.DataFrame, groups: pd.Series, trim_partial: bool = True) -> pd.DataFrame:
    d = urls.assign(group=groups).dropna(subset=["ts"])
    daily = d.groupby([d["ts"].dt.floor("D"), "group"]).size().unstack(fill_value=0).sort_index()
    full = pd.date_range(daily.index.min(), daily.index.max(), freq="D") if len(daily) else daily.index
    daily = daily.reindex(full, fill_value=0)
    daily.index.name = "day"
    if trim_partial and len(daily) > 2:
        daily = daily.iloc[1:-1]
    return daily


def trend_tests(daily: pd.DataFrame) -> pd.DataFrame:
    """Hồi quy tuyến tính (độ dốc, p) và Mann–Kendall (Kendall tau với thời gian) cho từng nhóm."""
    rows = []
    x = np.arange(len(daily))
    for c in daily.columns:
        y = daily[c].to_numpy(dtype=float)
        if len(y) < 4 or np.all(y == y[0]):
            rows.append({"nhom": c, "so_ngay": len(y), "trung_binh_moi_ngay": float(y.mean()) if len(y) else None})
            continue
        lr = linregress(x, y)
        tau, p_mk = kendalltau(x, y)
        rows.append({"nhom": c, "so_ngay": len(y), "trung_binh_moi_ngay": round(float(y.mean()), 2),
                     "do_doc_URL_moi_ngay": round(float(lr.slope), 3), "p_hoi_quy": float(lr.pvalue),
                     "kendall_tau": round(float(tau), 3), "p_mann_kendall": float(p_mk),
                     "ket_luan": ("tăng" if lr.slope > 0 else "giảm") + (" có ý nghĩa (p<0,05)" if p_mk < 0.05 else ", chưa có ý nghĩa")})
    return pd.DataFrame(rows)


def kaplan_meier(d: np.ndarray, e: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    order = np.argsort(d, kind="stable")
    d, e = d[order], e[order]
    times, surv, s = [0.0], [1.0], 1.0
    for t in np.unique(d[e == 1]):
        at_risk = (d >= t).sum()
        deaths = ((d == t) & (e == 1)).sum()
        if at_risk:
            s *= 1 - deaths / at_risk
            times.append(float(t)); surv.append(s)
    return np.array(times), np.array(surv)


def surv_at(times: np.ndarray, surv: np.ndarray, x: float) -> float:
    return float(surv[np.searchsorted(times, x, side="right") - 1])


def rq4_survival(urls: pd.DataFrame, groups: pd.Series):
    r = urls.assign(group=groups)
    r = r[r["url_status"].notna() & r["ts"].notna()].copy()
    lo_on = r.loc[r["is_online"], "last_online_ts"].dropna()
    t_end = max(r["ts"].max(), lo_on.max()) if len(lo_on) else r["ts"].max()
    online = r["is_online"]
    r["never_online"] = ~online & r["last_online_ts"].isna()
    r["dur_days"] = np.where(online, (t_end - r["ts"]).dt.total_seconds(),
                             (r["last_online_ts"] - r["ts"]).dt.total_seconds()) / 86400
    r["dur_days"] = r["dur_days"].fillna(0).clip(lower=0)
    r["event"] = (~online).astype(int)          # 1 = đã chết, 0 = còn sống lúc xuất file (bị kiểm duyệt phải)
    rows, curves = [], {}
    for gname in [g for g in ("bi_lam_dung", "ten_mien_khac", "ip") if g in set(r["group"])]:
        sub = r[r["group"] == gname]
        t, s = kaplan_meier(sub["dur_days"].to_numpy(), sub["event"].to_numpy())
        curves[gname] = (t, s)
        med = t[np.argmax(s <= 0.5)] if (s <= 0.5).any() else np.nan
        rows.append({"nhom": gname, "so_url": len(sub),
                     "online_luc_xuat_file_%": round(100 * sub["is_online"].mean(), 1),
                     "chua_tung_thay_online_%": round(100 * sub["never_online"].mean(), 1),
                     "con_song_sau_1_ngay_%": round(100 * surv_at(t, s, 1), 1),
                     "con_song_sau_7_ngay_%": round(100 * surv_at(t, s, 7), 1),
                     "con_song_sau_14_ngay_%": round(100 * surv_at(t, s, 14), 1),
                     "thoi_gian_song_trung_vi_ngay": None if np.isnan(med) else round(float(med), 2)})
    test = None
    try:
        from scipy.stats import CensoredData, logrank
        a, o = r[r["group"] == "bi_lam_dung"], r[r["group"] == "ten_mien_khac"]
        if len(a) and len(o):
            def cd(x):
                return CensoredData(uncensored=x.loc[x["event"] == 1, "dur_days"].to_numpy(),
                                    right=x.loc[x["event"] == 0, "dur_days"].to_numpy())
            lr = logrank(cd(a), cd(o))
            test = {"logrank_statistic": float(lr.statistic), "p_value": float(lr.pvalue)}
    except ImportError:
        test = {"note": "SciPy < 1.11, không có logrank"}
    return pd.DataFrame(rows), curves, test, t_end
