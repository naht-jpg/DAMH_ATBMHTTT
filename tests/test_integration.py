"""Kiểm thử tích hợp: chạy toàn bộ pipeline trên dự án dữ liệu giả, kiểm tra đủ kết quả và tính tái lập."""
import json

import pandas as pd
import pytest

pytestmark = pytest.mark.slow        # chạy nhanh bỏ qua nhóm này: python -m pytest -m "not slow"

from dt087.config import load_config
from dt087.pipeline import Pipeline

EXPECTED = ["02_data/quality_report.json", "03_baseline/domains_table.csv", "03_baseline/rq2_mannwhitney.csv",
            "04_temporal/trend_tests.csv", "04_temporal/rq4_survival.csv", "05_graph/centrality_esld.csv",
            "06_model/cv_raw_results.csv", "06_model/cv_paired_tests.csv", "06_model/ablation.csv",
            "06_model/error_analysis.csv", "07_report/paper_mapping.csv", "07_report/success_criteria.csv",
            "figures/map_network.png", "figures/map_network_interactive.html", "timings.csv", "run_manifest.json",
            "config_used.yaml", "run.log"]


def test_full_pipeline_and_reproducibility(project):
    cfg = load_config(project)
    p1 = Pipeline(cfg, tag="a").run_all()
    for f in EXPECTED:
        assert (p1.run.dir / f).exists(), f
    man = json.loads((p1.run.dir / "run_manifest.json").read_text("utf-8"))
    assert man["inputs_sha256"] and all(len(v["sha256"]) == 64 for v in man["inputs_sha256"].values())
    assert {"python", "pandas", "scikit-learn"} <= set(man["versions"])
    # lần chạy thứ hai cho cùng kết quả (seed cố định)
    p2 = Pipeline(load_config(project), tag="b").run_all()
    for f in ["03_baseline/domains_table.csv", "06_model/cv_raw_results.csv", "06_model/ablation.csv"]:
        a = pd.read_csv(p1.run.dir / f).drop(columns=["fit_s"], errors="ignore")
        b = pd.read_csv(p2.run.dir / f).drop(columns=["fit_s"], errors="ignore")
        pd.testing.assert_frame_equal(a, b)
    # bản sao cấu hình không chứa bí mật và chép đúng tham số
    assert "VT_API_KEY" not in (p1.run.dir / "config_used.yaml").read_text("utf-8")


def test_holdout_flow(project):
    cfg = load_config(project)
    p = Pipeline(cfg, tag="h1").run_all()
    tpl = cfg.path("labels_holdout").with_name("labels_holdout_TEMPLATE.csv")
    assert tpl.exists()
    t = pd.read_csv(tpl, encoding="utf-8-sig")
    dev = set(pd.read_csv(cfg.path("labels_dev"), encoding="utf-8-sig")["esld"])
    assert not set(t["esld"]) & dev                        # holdout tách biệt với tập phát triển
    # gán nhãn giả cho holdout theo cấu trúc tên (chỉ để kiểm thử luồng)
    t["label"] = [1 if ("-fx." in e and not e.split("-fx.")[0][-1].isdigit()) else 0 for e in t["esld"]]
    t.to_csv(cfg.path("labels_holdout"), index=False, encoding="utf-8-sig")
    p2 = Pipeline(load_config(project), tag="h2").run_all()
    if len(t) >= 10:
        res = json.loads((p2.run.dir / "06_model/holdout_result.json").read_text("utf-8"))
        assert res["previous_evaluations"] == 0 and res["warning"] is None
        # đổi cấu hình rồi đánh giá lại -> phải có cảnh báo
        p3 = Pipeline(load_config(project, overrides={"model": {"primary": "random_forest"}}), tag="h3").run_all()
        res3 = json.loads((p3.run.dir / "06_model/holdout_result.json").read_text("utf-8"))
        assert res3["previous_evaluations"] == 1 and res3["warning"]


def test_holdout_overlap_is_rejected(project):
    cfg = load_config(project)
    dev = pd.read_csv(cfg.path("labels_dev"), encoding="utf-8-sig")
    dev.head(12).to_csv(cfg.path("labels_holdout"), index=False, encoding="utf-8-sig")
    with pytest.raises(ValueError, match="Rò rỉ"):
        Pipeline(cfg, tag="leak").run_all()
