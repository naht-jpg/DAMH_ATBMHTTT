"""
Script 1b: Tải file export CSV "recent" của URLhaus (toàn bộ URL thêm vào trong 30 ngày gần nhất,
cả online lẫn offline) rồi đổi sang định dạng snapshot JSON để script 02 dùng như cũ.

Đường dẫn export có dạng:
    https://urlhaus-api.abuse.ch/v2/files/exports/<AUTH-KEY>/recent.csv
Script tự ghép đường dẫn này từ URLHAUS_AUTH_KEY trong file .env, nên bạn không cần dán link.
(Muốn dùng link khác thì đặt URLHAUS_RECENT_CSV_URL trong .env, nó sẽ được ưu tiên.)

Lưu ý: link chứa Auth-Key nên script không in link ra màn hình; không đưa .env lên Git.
File này cập nhật theo chu kỳ, không cần tải dồn dập (vài lần mỗi ngày là đủ).
"""
import sys
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")

import csv
import io
import json
import os
import time
from urllib.parse import urlparse

import requests
from dotenv import load_dotenv

load_dotenv()

AUTH_KEY = os.getenv("URLHAUS_AUTH_KEY")
EXPORT_URL_TEMPLATE = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"
# Link tự đặt trong .env (nếu có) được ưu tiên; không thì ghép từ Auth-Key.
CSV_URL = os.getenv("URLHAUS_RECENT_CSV_URL") or (
    EXPORT_URL_TEMPLATE.format(key=AUTH_KEY) if AUTH_KEY else None
)
SNAPSHOT_DIR = "../data/urlhaus_snapshots"

DEFAULT_COLS = ["id", "dateadded", "url", "url_status", "last_online",
                "threat", "tags", "urlhaus_link", "reporter"]


def parse_csv(text):
    """Trả về list dict. Bỏ dòng chú thích '#', nhưng lấy tên cột từ dòng '# id,dateadded,...' nếu có."""
    cols = None
    data_lines = []
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("#"):
            body = s.lstrip("#").strip()
            if body.lower().startswith("id,") and "url" in body.lower():
                cols = [c.strip().strip('"') for c in body.split(",")]
            continue
        data_lines.append(line)
    cols = cols or DEFAULT_COLS
    rows = []
    for rec in csv.reader(io.StringIO("\n".join(data_lines)), skipinitialspace=True):
        if len(rec) < 3:
            continue
        rows.append(dict(zip(cols, rec)))
    return rows


def to_snapshot(rows):
    urls = []
    for r in rows:
        u = r.get("url")
        if not u:
            continue
        tags = [t.strip() for t in (r.get("tags") or "").split(",")
                if t.strip() and t.strip().lower() != "none"]
        urls.append({
            "url": u,
            "host": urlparse(u).hostname,
            "date_added": r.get("dateadded"),
            "url_status": r.get("url_status"),
            "last_online": r.get("last_online"),
            "threat": r.get("threat"),
            "tags": tags,
            "urlhaus_reference": r.get("urlhaus_link"),
            "reporter": r.get("reporter"),
        })
    return {"query_status": "ok", "source": "urlhaus_recent_csv", "urls": urls}


if __name__ == "__main__":
    if not CSV_URL:
        print("⚠️  Không tìm thấy URLHAUS_AUTH_KEY trong file .env.")
        sys.exit(1)

    print("Đang tải file CSV 30 ngày của URLhaus...")
    try:
        resp = requests.get(CSV_URL, timeout=120)
    except requests.RequestException as e:
        # Không in e vì thông báo lỗi của requests chứa nguyên URL (có key).
        print(f"❌ Lỗi mạng khi tải file ({type(e).__name__}).")
        sys.exit(1)
    if resp.status_code != 200:
        print(f"❌ Máy chủ trả về mã {resp.status_code}. Kiểm tra lại URLHAUS_AUTH_KEY trong .env.")
        sys.exit(1)

    rows = parse_csv(resp.text)
    if not rows:
        print("❌ Không đọc được dòng dữ liệu nào (file rỗng hoặc sai định dạng).")
        sys.exit(1)

    snap = to_snapshot(rows)
    os.makedirs(SNAPSHOT_DIR, exist_ok=True)
    out = f"{SNAPSHOT_DIR}/snapshot_csv_{time.strftime('%Y%m%d_%H%M%S')}.json"
    with open(out, "w", encoding="utf-8") as f:
        json.dump(snap, f, ensure_ascii=False)

    dates = [u["date_added"] for u in snap["urls"] if u.get("date_added")]
    print(f"✅ Đã lưu {len(snap['urls'])} URL vào {out}")
    if dates:
        print(f"   Khoảng thời gian: {min(dates)}  ->  {max(dates)}")
    print("   Giờ chạy lại 02_intersect_tranco.py rồi 03_query_virustotal.py.")