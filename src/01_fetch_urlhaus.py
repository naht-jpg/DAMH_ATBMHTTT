"""
Script 1: Lấy dữ liệu URLhaus gần đây.
Thay thế cho nguồn CTA trong bài báo gốc.

Yêu cầu: điền URLHAUS_AUTH_KEY bên dưới (lấy từ auth.abuse.ch -> API Key)
Docs chính thức: https://urlhaus-api.abuse.ch/
"""
import requests
import pandas as pd
import json
import time
import os

URLHAUS_AUTH_KEY = "DÁN_AUTH_KEY_CỦA_BẠN_VÀO_ĐÂY"
OUT_PATH = "../data/urlhaus_recent.json"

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
    if "DÁN_AUTH_KEY" in URLHAUS_AUTH_KEY:
        print("⚠️  Hãy điền URLHAUS_AUTH_KEY trước khi chạy!")
        exit(1)

    print("Đang lấy dữ liệu URLhaus...")
    data = fetch_recent_urls()

    os.makedirs("../data", exist_ok=True)
    with open(OUT_PATH, "w") as f:
        json.dump(data, f, indent=2)

    # In nhanh số lượng URL lấy được
    urls = data.get("urls", [])
    print(f"✅ Lấy được {len(urls)} URL. Đã lưu vào {OUT_PATH}")
    if urls:
        print("Ví dụ 1 record:")
        print(json.dumps(urls[0], indent=2))