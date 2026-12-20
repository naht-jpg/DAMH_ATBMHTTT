"""Tra danh tiếng tên miền trên VirusTotal (API v3, Public API) có cache.

- Chỉ gọi endpoint /domains/{domain}: lấy metadata danh tiếng, KHÔNG truy cập tên miền.
- Public API: 4 yêu cầu/phút, 500/ngày, chỉ dùng phi thương mại (docs.virustotal.com).
- Mỗi kết quả ghi kèm thời điểm tra (queried_at) vì số phát hiện thay đổi theo thời gian.
- Cache ghi sau MỖI tên miền nên dừng giữa chừng hay chạy tiếp hôm sau đều được.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from .config import Config

API = "https://www.virustotal.com/api/v3/domains/{}"
FULL_FIELDS = ("creation_date", "n_pop_ranks")


class QuotaExceeded(RuntimeError):
    pass


def parse_attributes(a: dict) -> dict:
    st = a.get("last_analysis_stats") or {}
    ranks = [v.get("rank") for v in (a.get("popularity_ranks") or {}).values() if isinstance(v, dict) and v.get("rank")]
    votes = a.get("total_votes") or {}
    cats = a.get("categories") or {}
    return {"found": True, "malicious": st.get("malicious", 0), "suspicious": st.get("suspicious", 0),
            "harmless": st.get("harmless", 0), "undetected": st.get("undetected", 0),
            "reputation": a.get("reputation", 0), "n_categories": len(cats),
            "categories": "; ".join(sorted(set(cats.values()))),
            "n_pop_ranks": len(ranks), "best_pop_rank": min(ranks) if ranks else None,
            "creation_date": a.get("creation_date"),
            "votes_malicious": votes.get("malicious", 0), "votes_harmless": votes.get("harmless", 0)}


def query_domain(domain: str, api_key: str, timeout: int = 20, session=None) -> dict:
    import requests
    get = (session or requests).get
    r = get(API.format(domain), headers={"x-apikey": api_key}, timeout=timeout)
    if r.status_code == 404:
        return {"found": False}
    if r.status_code == 429:
        raise QuotaExceeded("Hết quota VirusTotal (HTTP 429)")
    if r.status_code in (401, 403):
        raise PermissionError(f"VirusTotal từ chối khóa API (HTTP {r.status_code})")
    r.raise_for_status()
    return parse_attributes(r.json()["data"]["attributes"])


class VTCache:
    """Cache hợp nhất {esld: bản ghi}. Lần đầu gộp các cache cũ (chỉ đọc) theo thứ tự ưu tiên trong config."""

    def __init__(self, cfg: Config):
        self.path = cfg.path("vt_cache")
        self.data: dict[str, dict] = {}
        self.sources: dict[str, str] = {}
        if self.path.exists():
            self.data = json.loads(self.path.read_text(encoding="utf-8"))
            self.sources = {k: "cache" for k in self.data}
        for legacy in cfg.paths("vt_legacy"):
            if not legacy.exists():
                continue
            raw = json.loads(legacy.read_text(encoding="utf-8"))
            recs = raw.get("done", raw) if isinstance(raw, dict) else {}
            for k, v in recs.items():
                if k not in self.data and isinstance(v, dict):
                    self.data[k] = v
                    self.sources[k] = legacy.name
        self.legacy_files = [p for p in cfg.paths("vt_legacy") if p.exists()]

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, ensure_ascii=False, indent=1), encoding="utf-8")
        tmp.replace(self.path)

    def has_full(self, esld: str) -> bool:
        r = self.data.get(esld)
        return bool(r) and (r.get("found") is False or all(f in r for f in FULL_FIELDS)) and "error" not in r

    def fill(self, eslds: list[str], cfg: Config, run, session=None, sleep=time.sleep) -> int:
        """Tra các tên miền chưa có dữ liệu đầy đủ. Trả về số lần gọi API."""
        key = cfg.secret("VT_API_KEY")
        if not key:
            raise RuntimeError("Thiếu VT_API_KEY trong file .env")
        vcfg = cfg["virustotal"]
        missing = [e for e in eslds if not self.has_full(e)]
        todo = missing[: int(vcfg["daily_limit"])]
        run.log.info(f"VirusTotal: đã có {len(eslds) - len(missing)}/{len(eslds)} tên miền, còn thiếu {len(missing)}, "
                     f"lần này tra {len(todo)}")
        calls = 0
        for i, e in enumerate(todo, 1):
            try:
                rec = query_domain(e, key, int(vcfg["timeout"]), session=session)
            except QuotaExceeded as ex:
                run.log.info(str(ex)); break
            except PermissionError:
                raise
            except Exception as ex:
                rec = {"found": False, "error": type(ex).__name__}
            calls += 1
            rec["queried_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
            self.data[e] = rec
            self.sources[e] = "query"
            self.save()
            if i % 20 == 0:
                run.log.info(f"  {i}/{len(todo)}")
            if i < len(todo):
                sleep(float(vcfg["sleep_seconds"]))
        run.count("virustotal_api_calls", calls)
        return calls
