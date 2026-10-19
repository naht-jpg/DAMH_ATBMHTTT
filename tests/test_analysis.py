import numpy as np
import pandas as pd

from dt087 import analysis
from dt087.categories import OTHER, RULES_V1, RULES_V2, categorize


def test_paper_rule_requires_tranco_and_low_detections():
    r = analysis.paper_rule([True, True, False, True], [True, True, True, False], [0, 4, 0, 0], 4)
    assert r.tolist() == [True, False, False, False]      # det=4 không < 4; ngoài Tranco; VT không có dữ liệu


def test_categories_v1_subset_of_v2_and_no_conflict():
    for k, v in RULES_V1.items():
        assert set(v) <= set(RULES_V2[k])
    assert categorize("github.com") == "Kho mã nguồn"
    assert categorize("unknown-fx.com") == OTHER and categorize(None) == OTHER
    assert categorize("volces.com", "v1") == OTHER and categorize("volces.com", "v2") != OTHER


def test_vt_frame_handles_legacy_and_errors():
    vt = analysis.vt_frame({"a.com": {"found": "True", "malicious": 1, "suspicious": 2},
                            "b.com": {"found": False, "error": "Timeout"},
                            "c.com": {"found": True, "malicious": 0, "suspicious": 0, "n_pop_ranks": 3}})
    vt = vt.set_index("esld")
    assert vt.loc["a.com", "det"] == 3 and vt.loc["a.com", "vt_found"] and not vt.loc["a.com", "vt_full"]
    assert not vt.loc["b.com", "vt_found"] and not vt.loc["b.com", "vt_full"]
    assert vt.loc["c.com", "vt_full"]


def test_domain_table_groups(cfg):
    from dt087.ingest import load_urls
    from dt087.tranco import load_tranco
    from dt087.virustotal import VTCache
    urls, _ = load_urls(cfg)
    dt = analysis.domain_table(urls, load_tranco(cfg.path("tranco_csv")),
                               analysis.vt_frame(VTCache(cfg).data), 4)
    ab = dt[dt["nhom"] == analysis.GROUP_ABUSED]
    assert len(ab) > 0 and ab["in_tranco"].all() and (ab["det"] < 4).all()
    assert (dt.loc[~dt["in_tranco"], "nhom"] == "ngoai_Tranco").all()
    sens = analysis.sensitivity(dt, [1, 4, 10])
    assert sens["so_eSLD_bi_lam_dung"].is_monotonic_increasing
    comp, tests = analysis.rq2(dt)
    assert {"Số báo cáo", "Thời gian báo cáo"} <= set(tests["chi_so"])
    boot = analysis.bootstrap(dt, [0, 1], 100)
    assert (boot["CI95_thap"] <= boot["CI95_cao"]).all()
    b2 = analysis.bootstrap(dt, [0, 1], 100)
    pd.testing.assert_frame_equal(boot, b2)                 # seed cố định -> tái lập được


def test_vt_drift():
    d = analysis.vt_drift({"a.com": {"found": True, "malicious": 2}, "b.com": {"found": True, "malicious": 5}},
                          {"a.com": {"found": True, "malicious": 6}, "b.com": {"found": True, "malicious": 5}},
                          {"a.com"}, 4)
    assert d.set_index("esld").loc["a.com", "doi_nhom"] and not d.set_index("esld").loc["b.com", "doi_nhom"]
