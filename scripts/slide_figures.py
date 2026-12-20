"""Hình bổ sung cho slide cuối kỳ (theo hướng dẫn trình bày của GVHD):
    1) phân bố dữ liệu nhãn và đặc trưng theo lớp   -> figures/data_distribution.png
    2) đường ROC và Precision–Recall (dự đoán ngoài phần, CV chia theo nhóm, lần lặp đầu) -> figures/roc_pr_curves.png

Chỉ dùng tập phát triển (124 nhãn); KHÔNG đụng tới holdout. Cấu hình mô hình giống src/dt087/model.py.
Chạy: python scripts/slide_figures.py output/runs/<run_id>
"""
from __future__ import annotations

import importlib.util
import json
import sys

for _s in (sys.stdout, sys.stderr):   # Windows: console/pipe mặc định cp1252 không in được tiếng Việt
    if hasattr(_s, "reconfigure"):
        _s.reconfigure(encoding="utf-8")
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import auc, average_precision_score, precision_recall_curve, roc_curve
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
FEATURES = ["det", "reputation", "in_tranco", "log_tranco", "log_pop", "n_pop_ranks",
            "age_years", "age_missing", "log_fqdn", "log_reports", "n_families", "reporters"]
SEED, GROUP_THR = 42, 0.80
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10})
C1, C0 = "#2B7A3D", "#C0504D"



def model_cfg(run):
    """Tham số CV từ config_used.yaml của lần chạy (khớp src/dt087/model.py); thiếu thì dùng giá trị chính thức."""
    import yaml
    f = run / "config_used.yaml"
    mc = (yaml.safe_load(f.read_text(encoding="utf-8")) or {}).get("model", {}) if f.exists() else {}
    return (int(mc.get("n_splits", 5)), int(mc.get("cv_seed", 42)), int(mc.get("n_repeats", 20)),
            float(mc.get("group_similarity", 0.8)), int(mc.get("rf_trees", 300)), mc.get("holdout_new_since"))

def load_domains():
    spec = importlib.util.spec_from_file_location("dt087_domains", ROOT / "src" / "dt087" / "domains.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def labels(name):
    if not (ROOT / "data" / "labels" / name).exists():
        return pd.DataFrame({"esld": pd.Series(dtype=str), "label": pd.Series(dtype=float)})
    lab = pd.read_csv(ROOT / "data" / "labels" / name, dtype=str, encoding="utf-8-sig").fillna("")
    lab["esld"] = lab["esld"].str.strip().str.lower()
    lab["label"] = pd.to_numeric(lab["label"], errors="coerce")
    return lab


def main(run: Path):
    global SEED, GROUP_THR
    n_splits, SEED, _rep, GROUP_THR, trees, _since = model_cfg(run)
    F = pd.read_csv(run / "06_model" / "features.csv", encoding="utf-8-sig")
    dev, hold = labels("labels_dev.csv"), labels("labels_holdout.csv")
    D = F.merge(dev.dropna(subset=["label"])[["esld", "label"]], on="esld").query("has_vt_full == 1").reset_index(drop=True)
    X, y = D[FEATURES].to_numpy(float), D["label"].astype(int).to_numpy()

    # ------------------------------------------------------------ 1) phân bố dữ liệu
    fig, ax = plt.subplots(1, 4, figsize=(15, 3.6), gridspec_kw={"width_ratios": [1.1, 1, 1, 1]})
    hl = hold["label"]
    cnt = pd.DataFrame({"Lớp 1 (dịch vụ bị lạm dụng)": [int((y == 1).sum()), int((hl == 1).sum())],
                        "Lớp 0 (do kẻ tấn công lập)": [int((y == 0).sum()), int((hl == 0).sum())],
                        "Không xác định": [0, int(hl.isna().sum())]}, index=["Phát triển", "Holdout"])
    left = np.zeros(2)
    for col, c in zip(cnt.columns, (C1, C0, "#BDBDBD")):
        ax[0].barh(cnt.index, cnt[col], left=left, color=c, label=col)
        for i, v in enumerate(cnt[col]):
            if v:
                ax[0].text(left[i] + v / 2, i, str(v), ha="center", va="center", color="white", fontsize=10, weight="bold")
        left += cnt[col].to_numpy()
    ax[0].invert_yaxis()
    ax[0].set_title("(a) Số nhãn mỗi tập")
    ax[0].legend(frameon=False, fontsize=8, loc="upper center", bbox_to_anchor=(0.5, -0.18), ncol=1)
    for a, f, t in ((ax[1], "n_pop_ranks", "(b) Số bảng xếp hạng có mặt"), (ax[2], "age_years", "(c) Tuổi tên miền (năm)"),
                    (ax[3], "det", "(d) Số phát hiện VirusTotal")):
        data = [D.loc[D.label == 1, f], D.loc[D.label == 0, f]]
        bp = a.boxplot(data, tick_labels=["Lớp 1", "Lớp 0"], patch_artist=True, widths=0.5, medianprops=dict(color="black"))
        for patch, c in zip(bp["boxes"], (C1, C0)):
            patch.set_facecolor(c)
            patch.set_alpha(0.55)
        for i, d in enumerate(data, 1):
            a.scatter(np.random.default_rng(0).normal(i, 0.06, len(d)), d, s=8, color="black", alpha=0.35, zorder=3)
        a.set_title(t)
    for a in ax:
        for s in ("top", "right"):
            a.spines[s].set_visible(False)
    fig.suptitle(f"Phân bố dữ liệu nhãn ({len(y)} tên miền phát triển, {len(hold)} holdout) và ba đặc trưng chính theo lớp", y=1.02)
    fig.tight_layout()
    fig.savefig(run / "figures" / "data_distribution.png", dpi=200, bbox_inches="tight")
    plt.close(fig)

    # ------------------------------------------------------------ 2) ROC / PR ngoài phần (OOF)
    dom = load_domains()
    groups = D["esld"].map(dom.similarity_groups(list(D["esld"]), GROUP_THR)).to_numpy()
    models = {
        "Hồi quy logistic": lambda: make_pipeline(StandardScaler(), LogisticRegression(class_weight="balanced", max_iter=5000)),
        "Random Forest": lambda: RandomForestClassifier(n_estimators=trees, min_samples_leaf=2, class_weight="balanced",
                                                        random_state=SEED, n_jobs=1),
        "Gradient Boosting": lambda: HistGradientBoostingClassifier(max_depth=3, learning_rate=0.1, max_iter=200,
                                                                    l2_regularization=1.0, class_weight="balanced",
                                                                    random_state=SEED),
    }
    oof = {k: np.zeros(len(y)) for k in models}
    for tr, te in StratifiedGroupKFold(n_splits, shuffle=True, random_state=SEED).split(X, y, groups):
        for k, mk in models.items():
            oof[k][te] = mk().fit(X[tr], y[tr]).predict_proba(X[te])[:, 1]
    base = ((D["in_tranco"] == 1) & (D["det"] < 4)).astype(int).to_numpy()
    tp, fp = int(((base == 1) & (y == 1)).sum()), int(((base == 1) & (y == 0)).sum())
    b_tpr, b_fpr, b_prec = tp / (y == 1).sum(), fp / (y == 0).sum(), tp / max(base.sum(), 1)

    colors = {"Hồi quy logistic": "#E8590C", "Random Forest": "#2B8A3E", "Gradient Boosting": "#9C36B5"}
    res = {}
    fig, ax = plt.subplots(1, 2, figsize=(11, 4.4))
    for k, p in oof.items():
        f, t, _ = roc_curve(y, p)
        pr, rc, _ = precision_recall_curve(y, p)
        res[k] = {"roc_auc": float(auc(f, t)), "average_precision": float(average_precision_score(y, p))}
        ax[0].plot(f, t, color=colors[k], lw=2, label=f"{k} (AUC = {res[k]['roc_auc']:.3f})")
        ax[1].plot(rc, pr, color=colors[k], lw=2, label=f"{k} (AP = {res[k]['average_precision']:.3f})")
    ax[0].plot([0, 1], [0, 1], ls="--", color="#999", lw=1)
    ax[0].scatter([b_fpr], [b_tpr], s=90, color="#1F4FD8", marker="D", zorder=5, label="Luật gốc của bài báo")
    ax[1].scatter([b_tpr], [b_prec], s=90, color="#1F4FD8", marker="D", zorder=5, label="Luật gốc của bài báo")
    ax[0].set(xlabel="Tỷ lệ dương tính giả (FPR)", ylabel="Tỷ lệ dương tính thật (TPR)", title="(a) Đường ROC")
    ax[1].set(xlabel="Recall", ylabel="Precision", title="(b) Đường Precision–Recall", ylim=(0.4, 1.02))
    for a in ax:
        a.legend(frameon=False, fontsize=8.5, loc="lower right" if a is ax[0] else "lower left")
        for s in ("top", "right"):
            a.spines[s].set_visible(False)
    fig.suptitle(f"Dự đoán ngoài phần trên {len(y)} tên miền phát triển (CV {n_splits} phần chia theo nhóm, seed {SEED})", y=1.01)
    fig.tight_layout()
    fig.savefig(run / "figures" / "roc_pr_curves.png", dpi=200, bbox_inches="tight")
    plt.close(fig)
    res["baseline"] = {"tpr": b_tpr, "fpr": b_fpr, "precision": b_prec}
    (run / "06_model" / "roc_pr_oof.json").write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Dùng: python scripts/slide_figures.py output/runs/<run_id>")
    main(Path(sys.argv[1]).resolve())
