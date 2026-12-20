"""DEMO cuối kỳ DT087: phân loại một tên miền (eSLD) là dịch vụ bị lạm dụng (lớp 1) hay do kẻ tấn công lập (lớp 0).

Mô hình: StandardScaler + LogisticRegression(class_weight="balanced"), huấn luyện lại trên 124 tên miền
của tập phát triển (giống src/dt087/model.py). Với mỗi tên miền, in ra:
  - xác suất lớp 1 của mô hình và quyết định của luật ngưỡng (baseline của bài báo: trong Tranco và VT < 4),
  - nhãn thật nếu tên miền có nhãn (tập phát triển hoặc holdout),
  - 3 đặc trưng đóng góp nhiều nhất (hệ số chuẩn hóa x giá trị chuẩn hóa = giá trị SHAP của mô hình tuyến tính).

Chạy (từ thư mục gốc dự án):
  python scripts/demo_predict.py output/runs/20261204_224509_full90 bore.pub file.garden c1s.su github.com
  python scripts/demo_predict.py output/runs/20261204_224509_full90 --holdout     # chạy toàn bộ 49 tên miền holdout có nhãn
  python scripts/demo_predict.py output/runs/20261204_224509_full90 --top 10      # 10 tên miền ngoài Tranco có xác suất cao nhất

Chỉ đọc dữ liệu đã xử lý trong run (features.csv); không gọi API, không truy cập URL độc hại.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
FEATURES = ["det", "reputation", "in_tranco", "log_tranco", "log_pop", "n_pop_ranks",
            "age_years", "age_missing", "log_fqdn", "log_reports", "n_families", "reporters"]
TEN = {"det": "số phát hiện VirusTotal", "reputation": "điểm uy tín VT", "in_tranco": "có trong Tranco",
       "log_tranco": "log hạng Tranco", "log_pop": "log hạng phổ biến tốt nhất", "n_pop_ranks": "số bảng xếp hạng có mặt",
       "age_years": "tuổi tên miền (năm)", "age_missing": "thiếu ngày đăng ký", "log_fqdn": "log số tên miền con",
       "log_reports": "log số báo cáo URLhaus", "n_families": "số họ malware", "reporters": "số người báo cáo"}
VT_THRESHOLD = 4

for _s in (sys.stdout, sys.stderr):   # Windows: console/pipe mặc định cp1252 không in được tiếng Việt
    if hasattr(_s, "reconfigure"):
        _s.reconfigure(encoding="utf-8")


def read_labels(name: str) -> pd.DataFrame:
    if not (ROOT / "data" / "labels" / name).exists():
        return pd.DataFrame(columns=["esld", "label"])
    lab = pd.read_csv(ROOT / "data" / "labels" / name, dtype=str, encoding="utf-8-sig").fillna("")
    lab["esld"] = lab["esld"].str.strip().str.lower()
    lab["label"] = pd.to_numeric(lab["label"], errors="coerce")
    return lab.dropna(subset=["label"])[["esld", "label"]]


def main() -> None:
    ap = argparse.ArgumentParser(description="Demo phân loại dịch vụ bị malware lạm dụng (DT087)")
    ap.add_argument("run", type=Path, help="thư mục run, vd output/runs/20261204_224509_full90")
    ap.add_argument("domains", nargs="*", help="các tên miền cần phân loại (eSLD hoặc FQDN)")
    ap.add_argument("--holdout", action="store_true", help="chạy toàn bộ tập holdout có nhãn")
    ap.add_argument("--top", type=int, default=0, help="liệt kê N tên miền ngoài Tranco có xác suất lớp 1 cao nhất")
    a = ap.parse_args()

    run = a.run if a.run.is_absolute() else ROOT / a.run
    F = pd.read_csv(run / "06_model" / "features.csv", encoding="utf-8-sig")
    F["esld"] = F["esld"].str.lower()
    F = F[F["has_vt_full"] == 1].set_index("esld")
    dev, hold = read_labels("labels_dev.csv"), read_labels("labels_holdout.csv")

    D = F.join(dev.set_index("esld"), how="inner")
    model = make_pipeline(StandardScaler(), LogisticRegression(class_weight="balanced", max_iter=5000))
    model.fit(D[FEATURES].to_numpy(float), D["label"].astype(int).to_numpy())
    sc, lr = model.named_steps["standardscaler"], model.named_steps["logisticregression"]
    print(f"Đã huấn luyện Logistic Regression trên {len(D)} tên miền phát triển "
          f"({int(D.label.sum())} lớp 1 / {int((D.label == 0).sum())} lớp 0).\n")

    known = pd.concat([dev.assign(tap="phát triển"), hold.assign(tap="holdout")]).drop_duplicates("esld").set_index("esld")

    if a.top:
        P = F.assign(p=model.predict_proba(F[FEATURES].to_numpy(float))[:, 1])
        P = P[(P.in_tranco == 0) & (~P.index.isin(known.index))].sort_values("p", ascending=False).head(a.top)
        print(f"{a.top} tên miền NGOÀI Tranco, chưa có nhãn, mô hình cho xác suất lớp 1 cao nhất:")
        for d, r in P.iterrows():
            print(f"  {d:<32} p = {r.p:.3f}   VT = {int(r.det)}")
        print("(luật ngưỡng của bài báo bỏ sót toàn bộ nhóm này vì chúng không có trong Tranco)\n")
        if not a.domains and not a.holdout:
            return

    names = list(a.domains)
    if a.holdout:
        names += hold["esld"].tolist()
    if not names:
        ap.error("cần ít nhất một tên miền, hoặc --holdout / --top")

    try:
        import tldextract
        ext = tldextract.TLDExtract(suffix_list_urls=())
        to_esld = lambda s: ext(s).top_domain_under_public_suffix or s  # noqa: E731
    except Exception:  # tldextract cũ hoặc chưa cài
        to_esld = lambda s: s  # noqa: E731

    dung = {"mo_hinh": 0, "nguong": 0, "n": 0}
    for raw in names:
        d = to_esld(raw.strip().lower())
        if d not in F.index:
            print(f"■ {raw}: không có trong dữ liệu URLhaus 90 ngày của run này "
                  f"(demo chỉ phân loại tên miền đã thu thập đặc trưng).\n")
            continue
        x = F.loc[d, FEATURES].to_numpy(float).reshape(1, -1)
        p = float(model.predict_proba(x)[0, 1])
        pred = int(p >= 0.5)
        base = int(F.loc[d, "in_tranco"] == 1 and F.loc[d, "det"] < VT_THRESHOLD)
        contrib = lr.coef_[0] * sc.transform(x)[0]
        top = np.argsort(-np.abs(contrib))[:3]
        lop = lambda k: "lớp 1 (bị lạm dụng)" if k else "lớp 0 (kẻ tấn công lập)"  # noqa: E731
        print(f"■ {d}")
        print(f"   Mô hình    : p(lớp 1) = {p:.3f} → {lop(pred)}")
        print(f"   Luật ngưỡng: in_tranco = {int(F.loc[d, 'in_tranco'])}, VT = {int(F.loc[d, 'det'])} → {lop(base)}")
        if d in known.index:
            y = int(known.loc[d, "label"])
            ok = lambda k: "đúng" if k == y else "SAI"  # noqa: E731
            print(f"   Nhãn thật  : {lop(y)} [tập {known.loc[d, 'tap']}] — mô hình {ok(pred)}, luật ngưỡng {ok(base)}")
            if known.loc[d, "tap"] == "holdout":
                dung["n"] += 1
                dung["mo_hinh"] += pred == y
                dung["nguong"] += base == y
        print("   Lý do chính: " + "; ".join(
            f"{TEN[FEATURES[i]]} = {F.loc[d, FEATURES[i]]:.2f} ({contrib[i]:+.2f})" for i in top))
        print()
    if dung["n"]:
        print(f"Trên {dung['n']} tên miền holdout: mô hình đúng {dung['mo_hinh']}/{dung['n']}, "
              f"luật ngưỡng đúng {dung['nguong']}/{dung['n']}.")


if __name__ == "__main__":
    main()
