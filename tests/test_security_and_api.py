"""Kiểm thử âm (negative tests): khóa API không lộ ra log/thông báo lỗi, không gọi mạng khi tắt cờ,
xử lý quota và lỗi xác thực của API."""
import logging

import pytest

from dt087 import ingest, virustotal
from dt087.config import load_config, redact

SECRET = "SECRETKEY1234567890"


class FakeResp:
    def __init__(self, status, payload=None, content=b""):
        self.status_code, self._p, self.content = status, payload, content

    def json(self):
        return self._p

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class Recorder:
    def __init__(self):
        self.log = logging.getLogger("test.recorder")
        self.counters = {}

    def count(self, k, n=1):
        self.counters[k] = self.counters.get(k, 0) + n


def test_redact_removes_secret(project, monkeypatch):
    monkeypatch.setenv("VT_API_KEY", SECRET)
    cfg = load_config(project)
    assert SECRET not in redact(f"https://x/{SECRET}/recent.csv", cfg)


def _age_raw_files(cfg):
    import os
    for p in cfg.path("raw_csv_dir").glob("*.csv"):
        os.utime(p, (0, 0))                                       # coi như đã tải từ lâu


def test_urlhaus_error_message_does_not_leak_key(project, monkeypatch):
    monkeypatch.setenv("URLHAUS_AUTH_KEY", SECRET)
    cfg = load_config(project)
    _age_raw_files(cfg)

    class Boom:
        def get(self, url, timeout):
            raise ConnectionError(f"failed for {url}")       # requests thật cũng chèn URL (có khóa) vào lỗi
    with pytest.raises(RuntimeError) as ei:
        ingest.fetch_recent_csv(cfg, logging.getLogger("t"), session=Boom())
    assert SECRET not in str(ei.value) and ei.value.__cause__ is None


def test_urlhaus_http_error_does_not_leak_key(project, monkeypatch):
    monkeypatch.setenv("URLHAUS_AUTH_KEY", SECRET)
    cfg = load_config(project)
    _age_raw_files(cfg)

    class S:
        def get(self, url, timeout):
            return FakeResp(403)
    with pytest.raises(RuntimeError) as ei:
        ingest.fetch_recent_csv(cfg, logging.getLogger("t"), session=S())
    assert SECRET not in str(ei.value) and "403" in str(ei.value)


def test_urlhaus_saves_raw_file(project, monkeypatch):
    monkeypatch.setenv("URLHAUS_AUTH_KEY", SECRET)
    cfg = load_config(project)
    _age_raw_files(cfg)

    class S:
        def get(self, url, timeout):
            assert SECRET in url                                  # khóa nằm trong đường dẫn export
            return FakeResp(200, content=b"# id,dateadded,url\n1,2026-09-01,http://x.github.com/a\n")
    out = ingest.fetch_recent_csv(cfg, logging.getLogger("t"), session=S())
    assert out.exists() and out.read_bytes().startswith(b"# id")


def test_urlhaus_missing_key(cfg):
    with pytest.raises(RuntimeError, match="URLHAUS_AUTH_KEY"):
        ingest.fetch_recent_csv(cfg, logging.getLogger("t"))


def test_urlhaus_respects_min_interval(project, monkeypatch, tmp_path):
    monkeypatch.setenv("URLHAUS_AUTH_KEY", SECRET)
    cfg = load_config(project)
    (cfg.path("raw_csv_dir") / "recent_29990101_000000.csv").write_text("# x\n", "utf-8")   # vừa tải xong

    class Never:
        def get(self, *a, **k):
            raise AssertionError("không được tải lại trong vòng 5 phút")
    out = ingest.fetch_recent_csv(cfg, logging.getLogger("t"), session=Never())
    assert out.name == "recent_29990101_000000.csv"


def test_vt_requires_key(cfg):
    with pytest.raises(RuntimeError, match="VT_API_KEY"):
        virustotal.VTCache(cfg).fill(["new-fx.com"], cfg, Recorder())


def test_vt_cache_hit_makes_no_call(project, monkeypatch):
    monkeypatch.setenv("VT_API_KEY", SECRET)
    cfg = load_config(project)
    cache = virustotal.VTCache(cfg)
    assert cache.has_full("dropbox.com")
    rec = Recorder()
    calls = cache.fill(["dropbox.com"], cfg, rec, session=None, sleep=lambda s: None)   # requests.get bị chặn
    assert calls == 0


def test_vt_quota_stops_and_saves(project, monkeypatch):
    monkeypatch.setenv("VT_API_KEY", SECRET)
    cfg = load_config(project)
    cache = virustotal.VTCache(cfg)
    seq = iter([FakeResp(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 1},
                                                        "popularity_ranks": {"X": {"rank": 10}}, "creation_date": 1}}}),
                FakeResp(429)])

    class S:
        def get(self, url, headers, timeout):
            assert headers["x-apikey"] == SECRET
            return next(seq)
    rec = Recorder()
    calls = cache.fill(["aa-fx.com", "bb-fx.com", "cc-fx.com"], cfg, rec, session=S(), sleep=lambda s: None)
    assert calls == 1 and cache.has_full("aa-fx.com") and "bb-fx.com" not in cache.data
    assert rec.counters["virustotal_api_calls"] == 1
    assert "aa-fx.com" in virustotal.VTCache(cfg).data            # đã ghi xuống đĩa


def test_vt_bad_key_raises(project, monkeypatch):
    monkeypatch.setenv("VT_API_KEY", SECRET)
    cfg = load_config(project)

    class S:
        def get(self, url, headers, timeout):
            return FakeResp(401)
    with pytest.raises(PermissionError):
        virustotal.VTCache(cfg).fill(["zz-fx.com"], cfg, Recorder(), session=S(), sleep=lambda s: None)


def test_flags_off_means_no_network(cfg):
    """Chạy toàn bộ với cờ tắt: requests.get bị chặn bởi conftest, nếu có lời gọi mạng test sẽ hỏng."""
    from dt087.pipeline import Pipeline
    assert not cfg["flags"]["fetch_urlhaus"] and not cfg["flags"]["query_vt"]
    Pipeline(cfg, tag="nonet").ingest().tranco_vt()


def test_secrets_never_written_to_run_files(project, monkeypatch):
    monkeypatch.setenv("VT_API_KEY", SECRET)
    monkeypatch.setenv("URLHAUS_AUTH_KEY", SECRET)
    from dt087.pipeline import Pipeline
    p = Pipeline(load_config(project), tag="secret").ingest().tranco_vt()
    p.log.info(f"thử ghi khóa {SECRET}")
    p.run.write_manifest()
    for f in p.run.dir.rglob("*"):
        if f.is_file() and f.suffix in (".log", ".json", ".yaml", ".csv"):
            assert SECRET not in f.read_text(encoding="utf-8", errors="ignore"), f.name
