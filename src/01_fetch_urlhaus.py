"""
Script 1: Lấy dữ liệu URLhaus gần đây.
Thay thế cho nguồn CTA trong bài báo gốc.

Yêu cầu: điền URLHAUS_AUTH_KEY bên dưới (lấy từ auth.abuse.ch -> API Key)
Docs chính thức: https://urlhaus-api.abuse.ch/
"""
import sys
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")

import requests
import pandas as pd
import json
import time
import os
from dotenv import load_dotenv

load_dotenv()  # đọc file .env ở thư mục cha (dt087/.env)

URLHAUS_AUTH_KEY = os.getenv("URLHAUS_AUTH_KEY")
# Mỗi lần chạy lưu 1 file riêng theo mốc thời gian -> không ghi đè lần trước,
# script 2 sẽ tự gộp tất cả file trong thư mục snapshots lại.
SNAPSHOT_DIR = "../data/urlhaus_snapshots"
OUT_PATH = None  # gán động trong __main__

def fetch_recent_urls(limit=1000):
    """
    Lấy tối đa 1000 URL mới nhất được report lên URLhaus.
    Endpoint: GET /v1/urls/recent/limit/{limit}/
    Docs: https://urlhaus-api.abuse.ch/#urls-recent
    Lưu ý: endpoint này chỉ trả về batch mới nhất tại thời điểm gọi
    (không phải "3 ngày gần nhất" cố định) -> muốn có dữ liệu trải dài
    theo thời gian, cần chạy script này định kỳ (cron/Task Scheduler)
    và gộp dữ liệu lại (xem phần "Thu thập theo thời gian" bên dưới).
    """
    url = f"https://urlhaus-api.abuse.ch/v1/urls/recent/limit/{limit}/"
    headers = {"Auth-Key": URLHAUS_AUTH_KEY}
    resp = requests.get(url, headers=headers, timeout=30)
    resp.raise_for_status()
    data = resp.json()
    return data

if __name__ == "__main__":
    if not URLHAUS_AUTH_KEY:
        print("⚠️  Không tìm thấy URLHAUS_AUTH_KEY.")
        print("   Hãy tạo file .env (copy từ .env.example) và điền key vào.")
        exit(1)

    print("Đang lấy dữ liệu URLhaus...")
    data = fetch_recent_urls()

    os.makedirs(SNAPSHOT_DIR, exist_ok=True)
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    out_path = f"{SNAPSHOT_DIR}/snapshot_{timestamp}.json"
    with open(out_path, "w") as f:
        json.dump(data, f, indent=2)

    urls = data.get("urls", [])
    print(f"✅ Lấy được {len(urls)} URL. Đã lưu vào {out_path}")

    n_snapshots = len(os.listdir(SNAPSHOT_DIR))
    print(f"📦 Hiện có {n_snapshots} snapshot trong {SNAPSHOT_DIR}")
    print(f"   Chạy lại script này định kỳ (mỗi vài giờ/ngày) để tăng dữ liệu")
    print(f"   trước khi chạy script 2 (script 2 sẽ tự gộp tất cả snapshot).")