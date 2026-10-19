import networkx as nx
import numpy as np
import pandas as pd

from dt087 import geo, graph, temporal


def test_kaplan_meier_known_values():
    # 4 URL: chết ở ngày 1, 2; còn sống (bị kiểm duyệt) ở ngày 2, 3
    t, s = temporal.kaplan_meier(np.array([1.0, 2.0, 2.0, 3.0]), np.array([1, 1, 0, 0]))
    assert np.allclose(t, [0, 1, 2]) and np.allclose(s, [1, 0.75, 0.75 * (1 - 1 / 3)])
    assert temporal.surv_at(t, s, 1.5) == 0.75


def test_trend_detects_increase():
    idx = pd.date_range("2026-09-01", periods=20, freq="D")
    daily = pd.DataFrame({"bi_lam_dung": np.arange(20) * 2 + 5, "ip": [10] * 20}, index=idx)
    tr = temporal.trend_tests(daily).set_index("nhom")
    assert tr.loc["bi_lam_dung", "do_doc_URL_moi_ngay"] > 1.9 and tr.loc["bi_lam_dung", "p_mann_kendall"] < 0.01
    assert pd.isna(tr.loc["ip"].get("p_hoi_quy"))                 # chuỗi hằng: không kiểm định


def test_is_family_filters_generic_tags():
    assert graph.is_family("AsyncRAT") and not graph.is_family("exe") and not graph.is_family("dropped-by-x")


def test_centrality_star():
    dom = pd.DataFrame({"esld": ["a.com", "b.com", "c.com"],
                        "tags": [["Mozi"], ["Mozi", "Lumma"], ["Lumma"]]})
    G = graph.build_graph(dom)
    cen = graph.centrality(G, {"b.com"})
    es = cen["esld"].set_index("node")
    assert es.loc["b.com", "degree"] == 2 and es.loc["b.com", "betweenness"] > es.loc["a.com", "betweenness"]
    assert cen["summary"]["n_components"] == 1


def test_geo_lookup(tmp_path):
    p = tmp_path / "db.csv"
    p.write_text("1.0.0.0,1.0.0.255,AU\n8.8.8.0,8.8.8.255,US\n2001:db8::,2001:db8::ffff,ZZ\n", "utf-8")
    db = geo.CountryDB(p)
    assert db.lookup("8.8.8.8") == "US" and db.lookup("1.0.0.7") == "AU" and db.lookup("9.9.9.9") is None
    urls = pd.DataFrame({"kind": ["ip", "ip", "domain"], "host": ["8.8.8.8", "5.5.5.5", "a.com"]})
    out = geo.ip_countries(urls, p).set_index("country")
    assert out.loc["US", "so_url"] == 1 and out.loc["(không rõ)", "so_url"] == 1
    assert geo.ip_countries(urls, tmp_path / "missing.csv") is None
