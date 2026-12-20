"""Bước 2 và ingest: tải, đọc, chuẩn hóa, loại trùng dữ liệu URLhaus và thống kê chất lượng.

Nguồn: export CSV "recent" của URLhaus (URL thêm trong 30 ngày gần nhất).
An toàn: chỉ tải file metadata do abuse.ch công bố; không truy cập URL độc hại nào.
Link export chứa Auth-Key nên không bao giờ được in hay ghi log.
"""
from __future__ import annotations

import csv
import io
import json
import os
import time
from pathlib import Path

import pandas as pd

from .config import Config, redact
from .domains import classify_host, hostname

EXPORT_URL_TEMPLATE = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"
DEFAULT_COLS = ["id", "dateadded", "url", "url_status", "last_online", "threat", "tags", "urlhaus_link", "reporter"]
MIN_FETCH_INTERVAL_S = 300   # abuse.ch: không tải quá 5 phút một lần

SCHEMA = {   # schema chuẩn hóa của bảng URL sau ingest
    "url": "URL độc hại do URLhaus công bố (chuỗi, khóa chính sau loại trùng)",
    "date_added": "Thời điểm URLhaus ghi nhận (UTC)",
    "url_status": "online / offline / unknown lúc xuất file",
    "last_online": "Lần cuối URLhaus thấy URL còn sống (UTC, có thể trống)",
    "threat": "Loại mối đe dọa (malware_download)",
    "tags": "Danh sách thẻ (họ malware, định dạng tệp...)",
    "reporter": "Tài khoản báo cáo",
    "source_file": "File snapshot/CSV gốc chứa bản ghi được giữ",
    "host": "Hostname (chữ thường)",
    "esld": "eSLD trích bằng tldextract (None nếu host là IP)",
    "kind": "domain / ip / other",
}


# ---------------------------------------------------------------- tải dữ liệu
def fetch_recent_csv(cfg: Config, log, session=None) -> Path | None:
    """Tải export CSV 30 ngày, lưu NGUYÊN BẢN vào raw_csv_dir. Trả về đường dẫn file mới."""
    import requests
    key = cfg.secret("URLHAUS_AUTH_KEY")
    url = cfg.secret("URLHAUS_RECENT_CSV_URL") or (EXPORT_URL_TEMPLATE.format(key=key) if key else None)
    if not url:
        raise RuntimeError("Thiếu URLHAUS_AUTH_KEY trong file .env")
    out_dir = cfg.path("raw_csv_dir")
    out_dir.mkdir(parents=True, exist_ok=True)
    recent = sorted(out_dir.glob("recent_*.csv"), key=lambda p: p.stat().st_mtime)
    if recent and time.time() - recent[-1].stat().st_mtime < MIN_FETCH_INTERVAL_S:
        log.info("Bỏ qua: lần tải trước chưa quá 5 phút (quy định của abuse.ch).")
        return recent[-1]
    get = (session or requests).get
    try:
        resp = get(url, timeout=120)
    except Exception as e:   # thông báo lỗi của requests chứa nguyên URL (có khóa) -> không in e
        raise RuntimeError(f"Lỗi mạng khi tải URLhaus ({type(e).__name__})") from None
    if resp.status_code != 200:
        raise RuntimeError(redact(f"URLhaus trả về mã {resp.status_code}. Kiểm tra Auth-Key.", cfg))
    out = out_dir / f"recent_{time.strftime('%Y%m%d_%H%M%S')}.csv"
    out.write_bytes(resp.content)
    log.info(f"Đã lưu file gốc {out.name} ({len(resp.content):,} byte)")
    return out


# ---------------------------------------------------------------- đọc dữ liệu
def parse_urlhaus_csv(text: str) -> tuple[list[dict], dict]:
    """Đọc CSV của URLhaus. Trả về (danh sách bản ghi, thống kê dòng lỗi)."""
    cols, data_lines, n_comment = None, [], 0
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("#"):
            n_comment += 1
            body = s.lstrip("#").strip()
            if body.lower().startswith("id,"):
                cols = [c.strip().strip('"') for c in body.split(",")]
            continue
        data_lines.append(line)
    cols = cols or DEFAULT_COLS
    if "url" not in cols:
        raise ValueError("Sai schema: file CSV không có cột 'url'")
    rows, n_short, n_long = [], 0, 0
    for rec in csv.reader(io.StringIO("\n".join(data_lines)), skipinitialspace=True):
        if len(rec) < len(cols):
            n_short += 1
            continue
        if len(rec) > len(cols):
            n_long += 1
            continue
        rows.append(dict(zip(cols, rec)))
    return rows, {"comment_lines": n_comment, "data_lines": len(data_lines),
                  "malformed_short": n_short, "malformed_long": n_long, "parsed": len(rows)}


def _split_tags(v) -> list[str]:
    if isinstance(v, list):
        items = v
    elif isinstance(v, str):
        items = v.split(",")
    else:
        items = []
    return [t.strip() for t in items if isinstance(t, str) and t.strip() and t.strip().lower() not in ("none", "null")]


def _clean(v):
    if v is None:
        return None
    s = str(v).strip()
    return None if s.lower() in ("", "none", "null", "nan") else s


def _records_from_json(path: Path) -> tuple[list[dict], dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out = []
    for u in data.get("urls", []):
        out.append({"url": _clean(u.get("url")), "date_added": _clean(u.get("date_added")),
                    "url_status": _clean(u.get("url_status")), "last_online": _clean(u.get("last_online")),
                    "threat": _clean(u.get("threat")), "tags": _split_tags(u.get("tags")),
                    "reporter": _clean(u.get("reporter"))})
    return out, {"parsed": len(out), "malformed_short": 0, "malformed_long": 0}


def _records_from_csv(path: Path) -> tuple[list[dict], dict]:
    rows, stats = parse_urlhaus_csv(path.read_text(encoding="utf-8", errors="replace"))
    out = [{"url": _clean(r.get("url")), "date_added": _clean(r.get("dateadded")),
            "url_status": _clean(r.get("url_status")), "last_online": _clean(r.get("last_online")),
            "threat": _clean(r.get("threat")), "tags": _split_tags(r.get("tags")),
            "reporter": _clean(r.get("reporter"))} for r in rows]
    return out, stats


def data_mode(cfg: Config) -> str:
    return (cfg.raw.get("data") or {}).get("mode", "midterm")


def source_files(cfg: Config) -> list[Path]:
    """File nguồn theo chế độ dữ liệu (config.yaml > data.mode).

    - midterm: snapshot JSON (theo tên) rồi CSV 30 ngày trong raw_csv_dir (theo tên) — đúng bộ dữ liệu giữa kỳ.
    - full90 : mọi file .csv/.txt trong full_dump_dir (kể cả thư mục con do giải nén tạo ra), xếp theo thời điểm xuất.
    """
    if data_mode(cfg) == "full90":
        d = cfg.path("full_dump_dir")
        files = [f for f in d.rglob("*") if f.is_file() and f.suffix.lower() in (".csv", ".txt")]
        return sorted(files, key=lambda f: (dump_time(f) or pd.Timestamp.min.tz_localize("UTC"), str(f)))
    return (sorted(cfg.path("snapshots_dir").glob("snapshot_*.json"))
            + sorted(cfg.path("raw_csv_dir").glob("recent_*.csv")))


def dump_time(path: Path):
    """Thời điểm xuất file đọc từ dòng '# Last updated: YYYY-MM-DD HH:MM:SS (UTC)' ở đầu file dump của URLhaus."""
    import re
    with open(path, encoding="utf-8", errors="replace") as fh:
        for _, line in zip(range(30), fh):
            m = re.search(r"Last updated:\s*([0-9-]+ [0-9:]+)", line)
            if m:
                return pd.Timestamp(m.group(1), tz="UTC")
    return None


def load_urls(cfg: Config) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Đọc mọi nguồn, chuẩn hóa, loại trùng theo URL. Trả về (bảng URL, thống kê từng file)."""
    files = source_files(cfg)
    mode = data_mode(cfg)
    if not files:
        where = "data/urlhaus_full/" if mode == "full90" else "data/urlhaus_snapshots/"
        raise FileNotFoundError(f"Chưa có dữ liệu URLhaus cho chế độ '{mode}': chép file vào {where}")
    window = int((cfg.raw.get("data") or {}).get("window_days", 90))
    recs, per_file = [], []
    for order, f in enumerate(files):
        rows, st = (_records_from_json if f.suffix == ".json" else _records_from_csv)(f)
        st = {"file": f.name, **st}
        if mode == "full90":
            t_dump = dump_time(f)
            if t_dump is None:
                raise ValueError(f"{f.name}: không thấy dòng 'Last updated' của URLhaus, không lọc được {window} ngày")
            start = t_dump - pd.Timedelta(days=window)
            ts = pd.to_datetime(pd.Series([r["date_added"] for r in rows], dtype="object"), errors="coerce", utc=True)
            keep = (ts >= start).to_numpy()
            # Phần cũ hơn cửa sổ chỉ gồm URL CÒN online (URLhaus chỉ giữ URL cũ nếu còn hoạt động) -> lệch, bỏ.
            old = [r for r, k in zip(rows, keep) if not k]
            st.update(dump_time=str(t_dump), window_start=str(start), rows_in_window=int(keep.sum()),
                      rows_older_dropped=len(old),
                      older_online_share_pct=round(100 * sum((r["url_status"] or "") == "online" for r in old)
                                                   / max(len(old), 1), 2))
            rows = [r for r, k in zip(rows, keep) if k]
        for r in rows:
            r["source_file"], r["source_order"] = f.name, order
        recs.extend(rows)
        per_file.append(st)
    df = pd.DataFrame(recs)
    n_raw = len(df)
    df = df[df["url"].notna()].copy()
    n_missing_url = n_raw - len(df)
    # Loại trùng: ưu tiên bản ghi đủ thông tin, rồi bản tải muộn nhất (giữ nguyên quy tắc của bản giữa kỳ)
    df["has_info"] = df["url_status"].notna() & df["reporter"].notna()
    # last_online mới nhất của mỗi URL trên mọi file (RQ4 cần lần cuối thấy còn sống)
    lo_all = (pd.to_datetime(df["last_online"], errors="coerce", utc=True)
                .groupby(df["url"]).max().rename("last_online_ts"))
    n_before = len(df)
    df = (df.sort_values(["has_info", "source_order"], kind="stable")
            .drop_duplicates("url", keep="last").drop(columns=["has_info", "source_order"]))
    n_dups = n_before - len(df)
    df["host"] = df["url"].map(hostname)
    kinds = df["url"].map(classify_host)
    df["esld"] = kinds.map(lambda x: x[0])
    df["kind"] = kinds.map(lambda x: x[1])
    df["ts"] = pd.to_datetime(df["date_added"], errors="coerce", utc=True)
    df = df.merge(lo_all, left_on="url", right_index=True, how="left")
    df["is_online"] = df["url_status"].astype(str).str.lower().eq("online")
    df = df.sort_values(["ts", "url"], kind="stable").reset_index(drop=True)
    pf = pd.DataFrame(per_file)
    pf.attrs.update({"rows_raw": n_raw, "missing_url": n_missing_url, "duplicates_removed": n_dups, "mode": mode,
                     "window_days": window if mode == "full90" else None})
    return df, pf


# ---------------------------------------------------------------- chất lượng dữ liệu
def quality_report(urls: pd.DataFrame, per_file: pd.DataFrame) -> dict:
    """Thống kê chất lượng dữ liệu cho báo cáo (Bước 2)."""
    n = len(urls)
    t = urls["ts"].dropna()
    return {
        "data_mode": per_file.attrs.get("mode", "midterm"),
        "window_days": per_file.attrs.get("window_days"),
        "files": per_file.to_dict(orient="records"),
        "rows_raw_all_files": int(per_file.attrs.get("rows_raw", 0)),
        "rows_missing_url": int(per_file.attrs.get("missing_url", 0)),
        "duplicates_removed": int(per_file.attrs.get("duplicates_removed", 0)),
        "malformed_rows": int(per_file[["malformed_short", "malformed_long"]].sum().sum()),
        "unique_urls": n,
        "unique_eslds": int(urls["esld"].nunique()),
        "date_min": str(t.min()) if len(t) else None,
        "date_max": str(t.max()) if len(t) else None,
        "span_days": round((t.max() - t.min()).total_seconds() / 86400, 2) if len(t) else None,
        "unparseable_date": int(urls["ts"].isna().sum()),
        "null_share_%": {c: round(100 * urls[c].isna().mean(), 2)
                         for c in ["date_added", "url_status", "last_online", "threat", "reporter"]},
        "empty_tags_%": round(100 * (urls["tags"].map(len) == 0).mean(), 2) if n else None,
        "host_kind_%": (urls["kind"].value_counts(normalize=True) * 100).round(2).to_dict(),
        "url_status_%": (urls["url_status"].fillna("(trống)").value_counts(normalize=True) * 100).round(2).to_dict(),
        "threat_%": (urls["threat"].fillna("(trống)").value_counts(normalize=True) * 100).round(2).to_dict(),
    }
