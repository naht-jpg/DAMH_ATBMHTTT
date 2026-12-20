"""Cải tiến: mô hình nhận diện "dịch vụ hợp pháp bị lạm dụng" thay cho luật ngưỡng cố định của bài báo.

Nhãn: 1 = dịch vụ/trang hợp pháp bị lạm dụng (kể cả trang bị xâm nhập), 0 = tên miền do kẻ tấn công lập ra.
Quy trình đánh giá (đặt trước khi chạy lại, xem docs/04_threat_model_va_tieu_chi.md):
- Kiểm định chéo phân tầng THEO NHÓM (StratifiedGroupKFold): tên miền gần giống nhau luôn cùng một phía.
- Lặp n_repeats lần với seed cố định; baseline và mô hình được chấm trên CÙNG phần kiểm tra.
- So sánh cặp bằng corrected resampled t-test (Nadeau & Bengio, 2003) vì các phần kiểm tra chồng lấn.
- Tập holdout giữ riêng chỉ đánh giá một lần, có ghi nhật ký.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
from scipy import stats
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import StratifiedGroupKFold, StratifiedKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from .analysis import paper_rule
from .domains import similarity_groups
from .graph import is_family

FEATURE_GROUPS = {
    "VirusTotal": ["det", "reputation"],
    "Độ phổ biến": ["in_tranco", "log_tranco", "log_pop", "n_pop_ranks"],
    "Tuổi tên miền": ["age_years", "age_missing"],
    "Cấu trúc URLhaus": ["log_fqdn", "log_reports", "n_families", "reporters"],
}
FEATURES = [f for g in FEATURE_GROUPS.values() for f in g]


# ------------------------------------------------------------------ đặc trưng
def build_features(dt: pd.DataFrame, dom_urls: pd.DataFrame, reference_ts: pd.Timestamp) -> pd.DataFrame:
    """Đặc trưng cho từng eSLD. Tuổi tên miền tính tới thời điểm cuối của dữ liệu (cố định, tái lập được)."""
    n_fqdn = dom_urls.groupby("esld")["host"].nunique().rename("n_fqdn")
    fam_rows = [(e, t.strip()) for e, ts in zip(dom_urls["esld"], dom_urls["tags"]) for t in ts if is_family(t)]
    n_fam = (pd.DataFrame(fam_rows, columns=["esld", "fam"]).groupby("esld")["fam"].nunique().rename("n_families")
             if fam_rows else pd.Series(dtype=float, name="n_families"))
    F = dt.merge(n_fqdn, on="esld", how="left").merge(n_fam, on="esld", how="left")
    F["n_families"] = F["n_families"].fillna(0)
    F["in_tranco"] = F["in_tranco"].astype(int)
    F["log_tranco"] = np.log10(F["tranco_rank"].fillna(1e7))          # ngoài Tranco coi như hạng 10 triệu
    F["det"] = F["det"].fillna(0)
    F["log_pop"] = np.log10(pd.to_numeric(F["best_pop_rank"], errors="coerce").fillna(1e8))
    F["n_pop_ranks"] = pd.to_numeric(F["n_pop_ranks"], errors="coerce").fillna(0)
    cd = pd.to_numeric(F["creation_date"], errors="coerce")
    ref = reference_ts.timestamp()
    F["age_years"] = ((ref - cd) / (365.25 * 86400)).clip(lower=0).fillna(0)
    F["age_missing"] = cd.isna().astype(int)
    F["log_fqdn"] = np.log10(F["n_fqdn"].fillna(1))
    F["log_reports"] = np.log10(F["reports"])
    F["reputation"] = pd.to_numeric(F["reputation"], errors="coerce").fillna(0)
    F["has_vt_full"] = F["vt_full"].astype(int)          # có đủ thuộc tính VirusTotal (tra bằng bản 8A/đầy đủ)
    return F


# ------------------------------------------------------------------ nhãn
def load_labels(path: Path, known: set | None = None) -> tuple[pd.DataFrame, dict]:
    lab = pd.read_csv(path, dtype=str, encoding="utf-8-sig").fillna("")
    if "esld" not in lab or "label" not in lab:
        raise ValueError(f"{path.name}: thiếu cột esld hoặc label")
    lab["esld"] = lab["esld"].str.strip().str.lower()
    bad = lab[~lab["label"].str.strip().isin(["", "0", "1"])]
    if len(bad):
        raise ValueError(f"{path.name}: nhãn không hợp lệ ở {list(bad['esld'][:5])} (chỉ được 0, 1 hoặc để trống)")
    dup = lab[lab["esld"].duplicated(keep=False)]
    if len(dup):
        raise ValueError(f"{path.name}: tên miền bị lặp: {sorted(set(dup['esld']))[:5]}")
    lab["label"] = pd.to_numeric(lab["label"], errors="coerce")
    info = {"rows": len(lab), "labeled": int(lab["label"].notna().sum()),
            "positive": int((lab["label"] == 1).sum()), "negative": int((lab["label"] == 0).sum())}
    if known is not None:
        info["not_in_data"] = sorted(set(lab["esld"]) - known)
    return lab, info


def labeled_set(F: pd.DataFrame, lab: pd.DataFrame) -> pd.DataFrame:
    D = F.merge(lab.dropna(subset=["label"])[["esld", "label"]], on="esld", how="inner")
    D = D[D["has_vt_full"] == 1].copy()
    D["label"] = D["label"].astype(int)
    return D.reset_index(drop=True)


# ------------------------------------------------------------------ mô hình
RF_TREES = 300          # số cây Random Forest; đặt qua config model.rf_trees


def make_model(name: str, seed: int = 0):
    if name == "logreg":
        return make_pipeline(StandardScaler(), LogisticRegression(class_weight="balanced", max_iter=5000))
    if name == "random_forest":
        return RandomForestClassifier(n_estimators=RF_TREES, min_samples_leaf=2, class_weight="balanced",
                                      random_state=seed, n_jobs=1)
    if name == "hist_gb":
        return HistGradientBoostingClassifier(max_depth=3, learning_rate=0.1, max_iter=200, l2_regularization=1.0,
                                              class_weight="balanced", random_state=seed)
    raise ValueError(f"Mô hình không hỗ trợ: {name}")


def _scores(y, p):
    """(precision, recall, F1) cho lớp 1. Phần kiểm tra không có mẫu dương: không xác định -> NaN (bị loại khi tổng hợp).
    Không dự đoán dương nào: precision không xác định (NaN), recall = F1 = 0."""
    y, p = np.asarray(y), np.asarray(p)
    if y.sum() == 0:
        return (np.nan, np.nan, np.nan)
    return (precision_score(y, p, zero_division=np.nan), recall_score(y, p, zero_division=0),
            f1_score(y, p, zero_division=0))


def cv_splits(y, groups, scheme: str, n_splits: int, n_repeats: int, seed: int):
    for r in range(n_repeats):
        if scheme == "group":
            cv = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=seed + r)
            it = cv.split(np.zeros(len(y)), y, groups)
        else:
            cv = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=seed + r)
            it = cv.split(np.zeros(len(y)), y)
        for k, (tr, te) in enumerate(it):
            yield r, k, tr, te


def evaluate_cv(D: pd.DataFrame, models: list[str], scheme: str, n_splits: int, n_repeats: int, seed: int,
                threshold: int, feats: list[str] = FEATURES, group_threshold: float = 0.8, return_pooled: bool = False):
    """Kết quả THÔ từng phần kiểm tra cho baseline và mọi mô hình (lưu nguyên, không chọn lọc).

    Với return_pooled=True trả thêm bảng gộp dự đoán ngoài phần của từng lần lặp (một giá trị mỗi lần lặp).
    """
    X = D[feats].to_numpy(dtype=float)
    y = D["label"].to_numpy()
    grp_map = similarity_groups(list(D["esld"]), group_threshold)
    groups = D["esld"].map(grp_map).to_numpy()
    base = paper_rule(D["in_tranco"], D["vt_found"], D["det"], threshold).astype(int)
    rows, oof = [], {}
    for r, k, tr, te in cv_splits(y, groups, scheme, n_splits, n_repeats, seed):
        if scheme == "group":
            assert not set(groups[tr]) & set(groups[te]), "Rò rỉ: một nhóm nằm ở cả train và test"
        common = {"scheme": scheme, "repeat": r, "fold": k, "n_train": len(tr), "n_test": len(te),
                  "pos_test": int(y[te].sum())}
        p, rc, f = _scores(y[te], base[te])
        rows.append({**common, "model": "baseline", "precision": p, "recall": rc, "f1": f, "fit_s": 0.0})
        oof.setdefault(("baseline", r), np.zeros(len(y), int))[te] = base[te]
        for m in models:
            t0 = time.perf_counter()
            est = make_model(m, seed=seed + r).fit(X[tr], y[tr])
            pred = est.predict(X[te])
            p, rc, f = _scores(y[te], pred)
            rows.append({**common, "model": m, "precision": p, "recall": rc, "f1": f,
                         "fit_s": round(time.perf_counter() - t0, 4)})
            oof.setdefault((m, r), np.zeros(len(y), int))[te] = pred
    raw = pd.DataFrame(rows)
    if not return_pooled:
        return raw
    pooled = pd.DataFrame([{"scheme": scheme, "model": m, "repeat": r,
                            **dict(zip(["precision", "recall", "f1"], _scores(y, pr)))} for (m, r), pr in oof.items()])
    return raw, pooled


def corrected_ttest(diff: np.ndarray, n_train: float, n_test: float) -> dict:
    """Corrected resampled t-test (Nadeau & Bengio 2003; Bouckaert & Frank 2004) cho kiểm định chéo lặp."""
    J = len(diff)
    m, s2 = float(np.mean(diff)), float(np.var(diff, ddof=1)) if len(diff) > 1 else 0.0
    se = np.sqrt((1 / J + n_test / n_train) * s2)
    if se == 0:
        return {"mean_diff": m, "ci_low": m, "ci_high": m, "t": np.inf if m else 0.0, "p_value": 0.0 if m else 1.0, "J": J}
    t = m / se
    tc = stats.t.ppf(0.975, J - 1)
    return {"mean_diff": m, "ci_low": m - tc * se, "ci_high": m + tc * se, "t": float(t),
            "p_value": float(2 * stats.t.sf(abs(t), J - 1)), "J": J}


def summarize(raw: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Bảng trung bình ± độ lệch chuẩn (+ khoảng 2,5–97,5%) và so sánh cặp mỗi mô hình với baseline.
    Phần kiểm tra có giá trị không xác định (NaN) bị loại; n_valid cho biết số phần được dùng."""
    rows = []
    for (sch, m), g in raw.groupby(["scheme", "model"], sort=False):
        r = {"scheme": sch, "model": m, "n_eval": len(g), "n_valid_f1": int(g["f1"].notna().sum())}
        for c in ("precision", "recall", "f1"):
            v = g[c].dropna()
            r[f"{c}_mean"] = v.mean(); r[f"{c}_std"] = v.std(ddof=1)
            r[f"{c}_p2.5"] = v.quantile(0.025); r[f"{c}_p97.5"] = v.quantile(0.975)
        rows.append(r)
    summ = pd.DataFrame(rows)
    comps = []
    for sch, g in raw.groupby("scheme", sort=False):
        b = g[g["model"] == "baseline"].set_index(["repeat", "fold"])
        for m in [x for x in g["model"].unique() if x != "baseline"]:
            a = g[g["model"] == m].set_index(["repeat", "fold"])
            for c in ("f1", "precision", "recall"):
                d = (a[c] - b[c]).dropna().to_numpy()
                if len(d) < 2:
                    continue
                res = corrected_ttest(d, a["n_train"].mean(), a["n_test"].mean())
                comps.append({"scheme": sch, "model": m, "metric": c, **res,
                              "model_better_%": round(100 * (d > 0).mean(), 1), "tie_%": round(100 * (d == 0).mean(), 1)})
    return summ, pd.DataFrame(comps)


def ablation(D, model: str, n_splits, n_repeats, seed, threshold, group_threshold) -> pd.DataFrame:
    full = evaluate_cv(D, [model], "group", n_splits, n_repeats, seed, threshold, FEATURES, group_threshold)
    f_full = full.loc[full["model"] == model, "f1"].mean()   # pandas bỏ qua NaN
    rows = [{"bo_nhom_dac_trung": "(đầy đủ)", "f1_mean": f_full, "f1_giam": 0.0}]
    for gname, cols in FEATURE_GROUPS.items():
        feats = [f for f in FEATURES if f not in cols]
        r = evaluate_cv(D, [model], "group", n_splits, n_repeats, seed, threshold, feats, group_threshold)
        f = r.loc[r["model"] == model, "f1"].mean()
        rows.append({"bo_nhom_dac_trung": gname, "f1_mean": f, "f1_giam": f_full - f})
    return pd.DataFrame(rows)


def oof_errors(D, model: str, n_splits, seed, threshold, group_threshold) -> tuple[pd.DataFrame, np.ndarray]:
    """Dự đoán ngoài phần (một lần lặp, chia theo nhóm) để phân tích lỗi."""
    X, y = D[FEATURES].to_numpy(dtype=float), D["label"].to_numpy()
    groups = D["esld"].map(similarity_groups(list(D["esld"]), group_threshold)).to_numpy()
    pred = np.zeros(len(y), int)
    for _, _, tr, te in cv_splits(y, groups, "group", n_splits, 1, seed):
        pred[te] = make_model(model, seed).fit(X[tr], y[tr]).predict(X[te])
    base = paper_rule(D["in_tranco"], D["vt_found"], D["det"], threshold).astype(int)
    out = D.assign(du_doan=pred, baseline=base, nhom_tuong_tu=groups)
    err = out[(out["du_doan"] != out["label"]) | (out["baseline"] != out["label"])]
    err = err.assign(loai_loi=np.select(
        [(err["du_doan"] != err["label"]) & (err["baseline"] != err["label"]), err["du_doan"] != err["label"]],
        ["cả hai sai", "chỉ mô hình sai"], default="chỉ baseline sai"))
    cols = ["esld", "label", "du_doan", "baseline", "loai_loi", "in_tranco", "tranco_rank", "det", "age_years",
            "n_pop_ranks", "n_fqdn", "reports"]
    return err[cols].sort_values(["loai_loi", "esld"]), confusion_matrix(y, pred, labels=[0, 1])


def fit_final(D, model: str, seed: int):
    return make_model(model, seed).fit(D[FEATURES].to_numpy(dtype=float), D["label"].to_numpy())


def coefficients(est) -> pd.Series | None:
    lr = est[-1] if hasattr(est, "steps") else None
    if lr is None or not hasattr(lr, "coef_"):
        return None
    return pd.Series(lr.coef_[0], index=FEATURES).sort_values()


# ------------------------------------------------------------------ holdout
def holdout_template(F: pd.DataFrame, dev_labels: pd.DataFrame, size: int, seed: int,
                     new_since: pd.Timestamp | None = None) -> pd.DataFrame:
    """Chọn tên miền cho tập kiểm tra giữ riêng (chưa có nhãn phát triển, có đủ dữ liệu VirusTotal).

    new_since: chỉ lấy tên miền xuất hiện lần đầu SAU mốc này (holdout theo thời gian: dữ liệu mô hình chưa từng thấy).
    Khi có mốc này, chia đều trong / ngoài Tranco để tập kiểm tra có đủ cả hai lớp.
    """
    pool = F[(F["has_vt_full"] == 1) & ~F["esld"].isin(set(dev_labels["esld"]))]
    if new_since is None:
        pick = pool.sample(n=min(size, len(pool)), random_state=seed)[["esld"]]
    else:
        pool = pool[pd.to_datetime(pool["first"], utc=True) > new_since]
        parts = []
        for flag, n in ((1, size // 2), (0, size - size // 2)):
            sub = pool[pool["in_tranco"] == flag]
            parts.append(sub.sample(n=min(n, len(sub)), random_state=seed)[["esld"]])
        pick = pd.concat(parts)
    pick = pick.sort_values("esld")
    pick["label"] = ""
    pick["tra_cuu"] = "https://www.google.com/search?q=%22" + pick["esld"] + "%22"
    pick["ghi_chu"] = ""
    return pick


def _hash_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()[:16]


def evaluate_holdout(D_dev, H, model: str, seed: int, threshold: int, log_path: Path, model_cfg: dict,
                     n_boot: int = 2000) -> dict:
    est = fit_final(D_dev, model, seed)
    y = H["label"].to_numpy()
    pm = est.predict(H[FEATURES].to_numpy(dtype=float))
    pb = paper_rule(H["in_tranco"], H["vt_found"], H["det"], threshold).astype(int)
    rng = np.random.default_rng(seed)
    boots = []
    for _ in range(n_boot):
        i = rng.integers(0, len(y), len(y))
        boots.append(_scores(y[i], pm[i])[2] - _scores(y[i], pb[i])[2])
    res = {"n": len(y), "positive": int(y.sum()),
           "baseline": dict(zip(["precision", "recall", "f1"], _scores(y, pb))),
           "model": dict(zip(["precision", "recall", "f1"], _scores(y, pm))),
           "f1_diff_ci95": [float(np.nanpercentile(boots, 2.5)), float(np.nanpercentile(boots, 97.5))]}
    entry = {"at": time.strftime("%Y-%m-%d %H:%M:%S"),
             "labels_hash": _hash_text(H[["esld", "label"]].to_csv(index=False)),
             "model_cfg_hash": _hash_text(json.dumps(model_cfg, sort_keys=True)), "result": res}
    history = json.loads(log_path.read_text(encoding="utf-8")) if log_path.exists() else []
    res["previous_evaluations"] = len(history)
    res["warning"] = None
    if history and any(h["model_cfg_hash"] != entry["model_cfg_hash"] or h["labels_hash"] != entry["labels_hash"]
                       for h in history):
        res["warning"] = ("Holdout đã từng được đánh giá với cấu hình/nhãn khác: kết quả này không còn là "
                          "đánh giá độc lập, phải ghi rõ trong báo cáo.")
    history.append(entry)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(json.dumps(history, ensure_ascii=False, indent=2, default=float), encoding="utf-8")
    return res
