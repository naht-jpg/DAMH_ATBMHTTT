"""Hình bổ sung cho báo cáo cuối kỳ: giải thích mô hình (SHAP) và kiểm tra rò rỉ dữ liệu.

Chỉ ĐỌC kết quả của một lần chạy đã có (không huấn luyện lại trên holdout, không gọi API,
không ghi đè holdout_evaluation_log.json). Mô hình được dựng lại đúng như fit_final trong
src/dt087/model.py: StandardScaler + LogisticRegression(class_weight="balanced"), huấn luyện
trên 124 nhãn phát triển.

Cách chạy (từ thư mục gốc dự án, đã kích hoạt .venv, cần thêm gói shap: pip install shap):
    python scripts/extra_figures.py output/runs/20261204_224509_full90

Kết quả:
    <run>/figures/shap_logreg_beeswarm.png   phân bố đóng góp SHAP của từng đặc trưng
    <run>/figures/shap_logreg_bar.png        mức ảnh hưởng trung bình |SHAP|
    <run>/figures/leakage_checks.png         3 kiểm tra rò rỉ dữ liệu
    <run>/06_model/shap_logreg.csv           giá trị SHAP từng tên miền
    <run>/06_model/leakage_checks.json       số liệu của 3 kiểm tra
"""
from __future__ import annotations

import importlib.util
import json
import sys

for _s in (sys.stdout, sys.stderr):   # Windows: console/pipe mặc định cp1252 không in được tiếng Việt
    if hasattr(_s, "reconfigure"):
        _s.reconfigure(encoding="utf-8")
from difflib import SequenceMatcher
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import shap
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold, StratifiedKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
FEATURES = ["det", "reputation", "in_tranco", "log_tranco", "log_pop", "n_pop_ranks",
            "age_years", "age_missing", "log_fqdn", "log_reports", "n_families", "reporters"]
FEATURE_VI = {
    "det": "Số lượt phát hiện VirusTotal", "reputation": "Điểm uy tín VirusTotal",
    "in_tranco": "Có trong Tranco", "log_tranco": "log10 hạng Tranco", "log_pop": "log10 hạng phổ biến tốt nhất",
    "n_pop_ranks": "Số bảng xếp hạng có mặt", "age_years": "Tuổi tên miền (năm)",
    "age_missing": "Thiếu ngày đăng ký", "log_fqdn": "log10 số tên miền con",
    "log_reports": "log10 số báo cáo URLhaus", "n_families": "Số họ malware", "reporters": "Số người báo cáo",
}
GROUP_THR = 0.80          # config.yaml: model.group_similarity
N_SPLITS, CV_SEED, N_REPEATS = 5, 42, 20
HOLDOUT_SINCE = pd.Timestamp("2026-10-02 16:14:00", tz="UTC")   # config.yaml: model.holdout_new_since

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10})



def model_cfg(run):
    """Tham số CV từ config_used.yaml của lần chạy (khớp src/dt087/model.py); thiếu thì dùng giá trị chính thức."""
    import yaml
    f = run / "config_used.yaml"
    mc = (yaml.safe_load(f.read_text(encoding="utf-8")) or {}).get("model", {}) if f.exists() else {}
    return (int(mc.get("n_splits", 5)), int(mc.get("cv_seed", 42)), int(mc.get("n_repeats", 20)),
            float(mc.get("group_similarity", 0.8)), int(mc.get("rf_trees", 300)), mc.get("holdout_new_since"))

def load_domains_module():
    spec = importlib.util.spec_from_file_location("dt087_domains", ROOT / "src" / "dt087" / "domains.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def read_labels(path: Path) -> pd.DataFrame:
    lab = pd.read_csv(path, dtype=str, encoding="utf-8-sig").fillna("")
    lab["esld"] = lab["esld"].str.strip().str.lower()
    lab["label"] = pd.to_numeric(lab["label"], errors="coerce")
    return lab.dropna(subset=["label"])[["esld", "label"]]


def main(run_dir: Path):
    global N_SPLITS, CV_SEED, N_REPEATS, GROUP_THR, HOLDOUT_SINCE
    N_SPLITS, CV_SEED, N_REPEATS, GROUP_THR, _trees, _since = model_cfg(Path(run_dir))
    if _since:
        HOLDOUT_SINCE = pd.Timestamp(_since, tz="UTC")
    dom = load_domains_module()
    F = pd.read_csv(run_dir / "06_model" / "features.csv", encoding="utf-8-sig")
    T = pd.read_csv(run_dir / "03_baseline" / "domains_table.csv", encoding="utf-8-sig", usecols=["esld", "first"])
    F = F.merge(T, on="esld", how="left")
    dev = read_labels(ROOT / "data" / "labels" / "labels_dev.csv")
    hold = read_labels(ROOT / "data" / "labels" / "labels_holdout.csv")
    D = F.merge(dev, on="esld").query("has_vt_full == 1").reset_index(drop=True)
    H = F.merge(hold, on="esld").query("has_vt_full == 1").reset_index(drop=True)
    X, y = D[FEATURES].to_numpy(float), D["label"].astype(int).to_numpy()

    # ---------------------------------------------------------------- mô hình cuối (như fit_final)
    est = make_pipeline(StandardScaler(), LogisticRegression(class_weight="balanced", max_iter=5000)).fit(X, y)
    scaler, lr = est[0], est[-1]
    coef = pd.Series(lr.coef_[0], index=FEATURES)
    old = pd.read_csv(run_dir / "06_model" / "coefficients.csv", index_col=0, encoding="utf-8-sig")["he_so"]
    max_diff = float((coef - old.reindex(FEATURES)).abs().max())
    print(f"Chênh lệch hệ số so với coefficients.csv của lần chạy: {max_diff:.2e} (≈0 nghĩa là cùng mô hình)")

    # ---------------------------------------------------------------- SHAP (mô hình tuyến tính, nền = tập phát triển)
    Xs_dev = scaler.transform(X)
    explainer = shap.LinearExplainer(lr, shap.maskers.Independent(Xs_dev, max_samples=len(Xs_dev)))
    sv_dev = explainer(Xs_dev)
    sv_dev.feature_names = [FEATURE_VI[f] for f in FEATURES]
    sv_dev.data = X                       # hiển thị giá trị gốc (chưa chuẩn hóa) để dễ đọc màu
    shap_df = pd.DataFrame(sv_dev.values, columns=FEATURES).assign(esld=D["esld"], label=y)
    shap_df.to_csv(run_dir / "06_model" / "shap_logreg.csv", index=False, encoding="utf-8-sig")

    plt.figure()
    shap.plots.beeswarm(sv_dev, max_display=12, show=False)
    plt.gca().set_xlabel("Giá trị SHAP (đóng góp vào log-odds của lớp 1)")
    cb = plt.gcf().axes[-1]
    cb.set_ylabel("Giá trị đặc trưng (xanh: thấp, đỏ: cao)")
    plt.title("Đóng góp SHAP của từng đặc trưng (logreg, 124 tên miền phát triển)\n"
              "SHAP > 0: đẩy về lớp 1 'dịch vụ hợp pháp bị lạm dụng'", fontsize=10)
    plt.tight_layout()
    plt.savefig(run_dir / "figures" / "shap_logreg_beeswarm.png", dpi=200, bbox_inches="tight")
    plt.close("all")

    mean_abs = shap_df[FEATURES].abs().mean().sort_values()
    fig, ax = plt.subplots(figsize=(7, 4.5))
    ax.barh([FEATURE_VI[f] for f in mean_abs.index], mean_abs.values, color="#3b6ea5")
    ax.set_xlabel("Trung bình |SHAP| (đơn vị log-odds)")
    ax.set_title("Mức ảnh hưởng trung bình của từng đặc trưng")
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    fig.tight_layout()
    fig.savefig(run_dir / "figures" / "shap_logreg_bar.png", dpi=200)
    plt.close(fig)

    # ---------------------------------------------------------------- kiểm tra rò rỉ
    groups = D["esld"].map(dom.similarity_groups(list(D["esld"]), GROUP_THR)).to_numpy()
    shared = {"group": [], "stratified": []}
    for r in range(N_REPEATS):
        for scheme, cv in (("group", StratifiedGroupKFold(N_SPLITS, shuffle=True, random_state=CV_SEED + r)),
                           ("stratified", StratifiedKFold(N_SPLITS, shuffle=True, random_state=CV_SEED + r))):
            it = cv.split(X, y, groups) if scheme == "group" else cv.split(X, y)
            for tr, te in it:
                # số tên miền kiểm tra có "anh em" gần giống nằm trong tập huấn luyện
                shared[scheme].append(int(np.isin(groups[te], groups[tr]).sum()))

    def norm(e):
        return dom._norm(dom.sld_label(e))

    dev_names = [norm(e) for e in D["esld"]]
    nearest = []
    for e in H["esld"]:
        a = norm(e)
        nearest.append(max(SequenceMatcher(None, a, b).ratio() for b in dev_names))
    nearest = np.array(nearest)
    overlap = sorted(set(D["esld"]) & set(H["esld"]))
    d_first = pd.to_datetime(D["first"], utc=True)
    h_first = pd.to_datetime(H["first"], utc=True)

    res = {
        "n_dev": int(len(D)), "n_holdout_labeled": int(len(H)),
        "cv_group_test_domains_with_similar_in_train": {"total": int(sum(shared["group"])),
                                                        "folds": len(shared["group"])},
        "cv_stratified_test_domains_with_similar_in_train": {"total": int(sum(shared["stratified"])),
                                                             "folds": len(shared["stratified"]),
                                                             "mean_per_fold": float(np.mean(shared["stratified"]))},
        "holdout_dev_exact_overlap": overlap,
        "holdout_nearest_similarity": {"max": float(nearest.max()), "median": float(np.median(nearest)),
                                       "n_ge_threshold": int((nearest >= GROUP_THR).sum()), "threshold": GROUP_THR},
        "holdout_first_seen_min": str(h_first.min()), "holdout_since": str(HOLDOUT_SINCE),
        "holdout_all_after_since": bool((h_first > HOLDOUT_SINCE).all()),
        "dev_first_seen_max": str(d_first.max()),
        "coef_max_abs_diff_vs_run": max_diff,
    }
    (run_dir / "06_model" / "leakage_checks.json").write_text(json.dumps(res, ensure_ascii=False, indent=2),
                                                              encoding="utf-8")

    fig, axes = plt.subplots(1, 3, figsize=(15, 4.3))
    ax = axes[0]
    vals = [sum(shared["stratified"]) / len(shared["stratified"]), sum(shared["group"]) / len(shared["group"])]
    bars = ax.bar(["Chia ngẫu nhiên\n(StratifiedKFold)", "Chia theo nhóm\n(StratifiedGroupKFold)"], vals,
                  color=["#c0504d", "#3b6ea5"])
    for b, v in zip(bars, vals):
        ax.text(b.get_x() + b.get_width() / 2, v, f"{v:.1f}", ha="center", va="bottom")
    ax.set_ylabel("Tên miền test có \"anh em\" trong train\n(trung bình mỗi fold)")
    ax.set_title(f"(a) Cross-validation, {len(shared['group'])} fold mỗi cách")
    ax = axes[1]
    ax.hist(nearest, bins=np.linspace(0, 1, 21), color="#3b6ea5", edgecolor="white")
    ax.axvline(GROUP_THR, color="#c0504d", ls="--", label=f"Ngưỡng gộp nhóm {GROUP_THR}")
    ax.set_xlabel("Độ giống với tên miền gần nhất trong tập phát triển")
    ax.set_ylabel("Số tên miền holdout")
    ax.set_title(f"(b) Holdout ↔ tập phát triển: trùng khớp = {len(overlap)}")
    ax.legend(frameon=False)
    ax = axes[2]
    ax.scatter(d_first, np.zeros(len(d_first)) + 1, s=12, alpha=.6, color="#7f7f7f", label="Tập phát triển")
    ax.scatter(h_first, np.zeros(len(h_first)), s=12, alpha=.8, color="#3b6ea5", label="Holdout")
    ax.axvline(HOLDOUT_SINCE, color="#c0504d", ls="--", label=f"Mốc {HOLDOUT_SINCE:%d/%m/%Y}")
    ax.set_yticks([0, 1], ["Holdout", "Phát triển"])
    ax.set_ylim(-0.6, 1.6)
    ax.set_xlabel("Lần đầu xuất hiện trên URLhaus")
    ax.set_title("(c) Holdout chỉ gồm tên miền xuất hiện sau mốc")
    ax.legend(frameon=False, fontsize=8, loc="upper left")
    fig.autofmt_xdate()
    for a in axes:
        for s in ("top", "right"):
            a.spines[s].set_visible(False)
    fig.tight_layout()
    fig.savefig(run_dir / "figures" / "leakage_checks.png", dpi=200)
    plt.close(fig)
    print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Dùng: python scripts/extra_figures.py output/runs/<run_id>")
    main(Path(sys.argv[1]).resolve())
