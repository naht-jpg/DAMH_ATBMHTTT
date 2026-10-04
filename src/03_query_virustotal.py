"""
Script 3: Đưa từng eSLD qua VirusTotal để phân loại "bị lạm dụng" hay không,
đúng theo logic RQ1 của bài báo: domain phổ biến (Tranco) nhưng có ít/không
bị detect (<4 engine) -> coi là dịch vụ hợp pháp bị lạm dụng.

QUAN TRỌNG: VT Public API giới hạn 4 request/phút, 500 request/ngày.
Script này tự lưu tiến độ (resume) để bạn chạy nhiều ngày liên tiếp mà
không bị mất dữ liệu hay query trùng.

Chạy: python3 03_query_virustotal.py
Chạy lại ngày hôm sau: script tự biết domain nào đã xong, tiếp tục phần còn lại.
"""
import sys
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")

import requests
import pandas as pd
import time
import json
import os
from dotenv import load_dotenv

load_dotenv()  # đọc file .env ở thư mục cha (dt087/.env)

VT_API_KEY = os.getenv("VT_API_KEY")
IN_CSV = "../output/candidates_for_vt.csv"
PROGRESS_JSON = "../output/vt_progress.json"
OUT_CSV = "../output/vt_results.csv"

DAILY_LIMIT = 480      # để dư 20 so với mức 500/ngày, tránh sát ngưỡng
SECONDS_BETWEEN_CALLS = 16   # 4 req/phút -> ít nhất 15s/request, để dư 1s


def load_progress():
    if os.path.exists(PROGRESS_JSON):
        with open(PROGRESS_JSON) as f:
            return json.load(f)
    return {"done": {}}  # esld -> kết quả VT


def save_progress(progress):
    with open(PROGRESS_JSON, "w") as f:
        json.dump(progress, f, indent=2)


def query_vt_domain(domain: str) -> dict:
    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": VT_API_KEY}
    resp = requests.get(url, headers=headers, timeout=20)
    if resp.status_code == 404:
        return {"found": False}
    resp.raise_for_status()
    data = resp.json()
    stats = data["data"]["attributes"]["last_analysis_stats"]
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    return {
        "found": True,
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": stats.get("harmless", 0),
        "reputation": data["data"]["attributes"].get("reputation"),
        # Ngưỡng giống bài báo: 0 -> benign/bị lạm dụng. Họ dùng "ít nhất 4"
        # làm ngưỡng loại domain độc hại thật; ta áp dụng tương tự.
        "is_abused_candidate": (malicious + suspicious) < 4,
    }


if __name__ == "__main__":
    if not VT_API_KEY:
        print("⚠️  Không tìm thấy VT_API_KEY.")
        print("   Hãy tạo file .env (copy từ .env.example) và điền key vào.")
        exit(1)

    candidates = pd.read_csv(IN_CSV)
    progress = load_progress()
    done = progress["done"]

    todo = [e for e in candidates["esld"] if e not in done]
    print(f"Tổng: {len(candidates)} | Đã xong: {len(done)} | Còn lại: {len(todo)}")

    today_count = 0
    for esld in todo:
        if today_count >= DAILY_LIMIT:
            print(f"\n⏸  Đã đạt {DAILY_LIMIT} request hôm nay. Dừng lại.")
            print(f"   Chạy lại script này vào ngày mai để tiếp tục ({len(todo) - today_count} domain còn lại).")
            break
        try:
            result = query_vt_domain(esld)
            done[esld] = result
            today_count += 1
            tag = "⚠️ ABUSED-CANDIDATE" if result.get("is_abused_candidate") else "malicious/unknown"
            print(f"[{today_count}/{min(DAILY_LIMIT, len(todo))}] {esld} -> {tag}")
        except Exception as e:
            print(f"❌ Lỗi với {esld}: {e}")
            done[esld] = {"found": False, "error": str(e)}

        save_progress(progress)   # lưu sau mỗi request -> an toàn nếu bị ngắt giữa chừng
        time.sleep(SECONDS_BETWEEN_CALLS)

    # Xuất kết quả ra CSV để phân tích (chỉ xuất phần đã có dữ liệu)
    rows = []
    for esld, r in done.items():
        row = {"esld": esld, **r}
        rows.append(row)
    pd.DataFrame(rows).to_csv(OUT_CSV, index=False)
    print(f"\n✅ Đã lưu {len(rows)} kết quả vào {OUT_CSV}")