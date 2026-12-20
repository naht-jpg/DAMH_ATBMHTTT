import json

import pytest

from dt087 import ingest

CSV = """# URLhaus Database Dump
# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
"1","2026-09-01 10:00:00","http://a.dropbox.com/x.exe","online","2026-09-02 00:00:00","malware_download","AsyncRAT,exe","https://u/1/","r1"
"2","2026-09-01 11:00:00","http://1.2.3.4/m","offline","","malware_download","Mozi,elf","https://u/2/","r2"

"3","2026-09-02 00:00:00","http://short.row"
"4","2026-09-02 00:00:00","http://x.github.com/a","offline","None","malware_download","None","https://u/4/","r3","EXTRA"
"""


def test_parse_counts_malformed():
    rows, st = ingest.parse_urlhaus_csv(CSV)
    assert [r["id"] for r in rows] == ["1", "2"]
    assert st["malformed_short"] == 1 and st["malformed_long"] == 1 and st["comment_lines"] == 2


def test_parse_tags_with_commas_kept_in_quotes():
    rows, _ = ingest.parse_urlhaus_csv(CSV)
    assert ingest._split_tags(rows[0]["tags"]) == ["AsyncRAT", "exe"]


def test_parse_rejects_wrong_schema():
    with pytest.raises(ValueError):
        ingest.parse_urlhaus_csv("# id,dateadded,link\n1,2,3\n")


def test_none_values_cleaned():
    assert ingest._clean("None") is None and ingest._clean(" ") is None and ingest._clean("x") == "x"
    assert ingest._split_tags("None") == [] and ingest._split_tags(None) == []


def test_load_dedup_and_quality(cfg):
    urls, per_file = ingest.load_urls(cfg)
    assert urls["url"].is_unique
    q = ingest.quality_report(urls, per_file)
    assert q["duplicates_removed"] > 0                 # bản trùng trong CSV + trùng giữa JSON và CSV
    assert q["malformed_rows"] == 1
    assert set(q["host_kind_%"]) <= {"domain", "ip", "other"}
    assert q["span_days"] > 25


def test_dedup_prefers_record_with_info(tmp_path, cfg):
    snap_dir = cfg.path("snapshots_dir")
    for p in snap_dir.glob("*.json"):
        p.unlink()
    u = "http://dedup.github.com/a"
    (snap_dir / "snapshot_a.json").write_text(json.dumps({"urls": [
        {"url": u, "date_added": "2026-09-05 00:00:00", "url_status": "offline", "reporter": "r", "tags": []}]}), "utf-8")
    (snap_dir / "snapshot_b.json").write_text(json.dumps({"urls": [
        {"url": u, "date_added": "2026-09-05 00:00:00", "url_status": None, "reporter": None, "tags": []}]}), "utf-8")
    urls, _ = ingest.load_urls(cfg)
    row = urls[urls["url"] == u].iloc[0]
    assert row["url_status"] == "offline" and row["reporter"] == "r"


def test_no_data_raises(cfg):
    for d in ("snapshots_dir", "raw_csv_dir"):
        for p in cfg.path(d).glob("*"):
            p.unlink()
    with pytest.raises(FileNotFoundError):
        ingest.load_urls(cfg)


def test_full90_keeps_only_window(tmp_path):
    """Chế độ full90: chỉ giữ URL thêm trong cửa sổ ngày trước thời điểm xuất file; bỏ phần cũ (chỉ gồm URL còn online)."""
    import yaml
    from dt087.config import load_config
    from dt087.ingest import load_urls, quality_report
    d = tmp_path / "data" / "urlhaus_full" / "full.csv"
    d.mkdir(parents=True)
    head = ("################\n# abuse.ch URLhaus Database Dump (CSV)\n# Last updated: 2026-12-01 05:00:00 (UTC)\n#\n"
            "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n")
    rows = ['"1","2026-11-30 10:00:00","http://a.example.org/x","online","2026-11-30 10:00:00","malware_download","t","l","r1"',
            '"2","2026-09-05 10:00:00","http://b.example.org/y","offline","","malware_download","t","l","r2"',
            '"3","2026-08-01 10:00:00","http://c.example.org/z","online","2026-11-30 10:00:00","malware_download","t","l","r3"']
    (d / "csv.txt").write_text(head + "\n".join(rows) + "\n", encoding="utf-8")
    cfg = {"paths": {"full_dump_dir": "data/urlhaus_full", "snapshots_dir": "s", "raw_csv_dir": "r"},
           "data": {"mode": "full90", "window_days": 90}}
    (tmp_path / "config.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    urls, pf = load_urls(load_config(tmp_path / "config.yaml"))
    assert sorted(urls["url"]) == ["http://a.example.org/x", "http://b.example.org/y"]
    q = quality_report(urls, pf)
    assert q["data_mode"] == "full90" and q["files"][0]["rows_older_dropped"] == 1
    assert q["files"][0]["older_online_share_pct"] == 100.0
