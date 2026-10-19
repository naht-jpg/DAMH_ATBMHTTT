import numpy as np
import pandas as pd
import pytest

from dt087 import model


def _toy(n=60, seed=0):
    rng = np.random.default_rng(seed)
    y = np.array([1] * (n // 2) + [0] * (n // 2))
    D = pd.DataFrame({f: rng.normal(size=n) for f in model.FEATURES})
    D["age_years"] = np.where(y == 1, rng.uniform(5, 20, n), rng.uniform(0, 1, n))
    D["in_tranco"] = np.where(y == 1, rng.random(n) < 0.6, 0).astype(int)
    D["det"] = np.where(y == 1, rng.integers(0, 6, n), rng.integers(3, 12, n))
    D["vt_found"] = True
    D["label"] = y
    letters = list("abcdefghijklmnopqrstuvwxyz")
    D["esld"] = ["".join(rng.choice(letters, 10)) + (".com" if l else ".top") for l in y]   # tên ngẫu nhiên, khác nhau
    return D


def test_scores_undefined_cases():
    assert all(np.isnan(model._scores([0, 0], [0, 1])))                # không có mẫu dương
    p, r, f = model._scores([1, 0], [0, 0])                            # không dự đoán dương nào
    assert np.isnan(p) and r == 0 and f == 0


def test_corrected_ttest_wider_than_naive():
    d = np.array([0.1, 0.05, 0.12, 0.08, 0.02, 0.09, 0.11, 0.07, 0.04, 0.1])
    res = model.corrected_ttest(d, n_train=80, n_test=20)
    naive_se = d.std(ddof=1) / np.sqrt(len(d))
    assert res["ci_high"] - res["ci_low"] > 2 * 1.96 * naive_se         # hiệu chỉnh làm khoảng rộng hơn
    assert res["ci_low"] < res["mean_diff"] < res["ci_high"]


def test_group_cv_has_no_leakage_and_is_reproducible():
    D = _toy()
    a = model.evaluate_cv(D, ["logreg"], "group", 5, 2, 42, 4)
    b = model.evaluate_cv(D, ["logreg"], "group", 5, 2, 42, 4)
    pd.testing.assert_frame_equal(a.drop(columns="fit_s"), b.drop(columns="fit_s"))
    assert set(a["model"]) == {"baseline", "logreg"} and len(a) == 2 * 5 * 2


def test_group_split_keeps_similar_names_together():
    D = _toy()
    D.loc[0, "esld"], D.loc[1, "esld"] = "acitvated.win", "activatd.win"
    groups = D["esld"].map(model.similarity_groups(list(D["esld"]), 0.8)).to_numpy()
    for _, _, tr, te in model.cv_splits(D["label"].to_numpy(), groups, "group", 5, 3, 0):
        assert not ({0, 1} & set(tr) and {0, 1} & set(te))


@pytest.mark.parametrize("name", ["logreg", "random_forest", "hist_gb"])
def test_models_fit_predict(name):
    D = _toy()
    est = model.make_model(name, 0).fit(D[model.FEATURES].to_numpy(float), D["label"])
    assert set(np.unique(est.predict(D[model.FEATURES].to_numpy(float)))) <= {0, 1}


def test_unknown_model():
    with pytest.raises(ValueError):
        model.make_model("svm")


def test_load_labels_validation(tmp_path):
    p = tmp_path / "l.csv"
    p.write_text("esld,label\na.com,1\nb.com,2\n", "utf-8")
    with pytest.raises(ValueError, match="không hợp lệ"):
        model.load_labels(p)
    p.write_text("esld,label\na.com,1\nA.com,0\n", "utf-8")
    with pytest.raises(ValueError, match="lặp"):
        model.load_labels(p)
    p.write_text("﻿esld,label,ghi_chu\na.com,1,x\nb.com,,y\nc.com,0,z\n", "utf-8")   # có BOM như file Excel
    lab, info = model.load_labels(p, {"a.com", "b.com"})
    assert info["labeled"] == 2 and info["not_in_data"] == ["c.com"]


def test_summarize_paired():
    D = _toy()
    raw = model.evaluate_cv(D, ["logreg"], "stratified", 5, 3, 0, 4)
    summ, comps = model.summarize(raw)
    assert {"baseline", "logreg"} == set(summ["model"])
    assert set(comps["metric"]) == {"f1", "precision", "recall"}
