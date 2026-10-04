"""
Script tự động: chạy fetch URLhaus định kỳ, không cần ngồi gõ lại lệnh.
Để script chạy nền trong 1 cửa sổ terminal riêng, cứ để đó vài ngày.

Dừng bất cứ lúc nào bằng Ctrl+C — không ảnh hưởng dữ liệu đã lưu
(mỗi snapshot độc lập, dừng giữa chừng không mất dữ liệu cũ).
"""
import time
import datetime
import subprocess
import sys

# ----- CẤU HÌNH -----
INTERVAL_HOURS = 0.1        # cách nhau bao lâu giữa 2 lần fetch
TOTAL_ROUNDS = 20         # tổng số lần fetch muốn chạy (20 lần x 3h = 2.5 ngày)
# ---------------------


def run_fetch():
    print(f"\n{'='*50}")
    print(f"[{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Bắt đầu fetch...")
    result = subprocess.run(
        [sys.executable, "01_fetch_urlhaus.py"],
        capture_output=True, text=True,
        encoding="utf-8", errors="replace"
    )
    print(result.stdout)
    if result.returncode != 0:
        print("❌ Lỗi khi fetch:")
        print(result.stderr)


if __name__ == "__main__":
    print(f"🔁 Sẽ chạy fetch {TOTAL_ROUNDS} lần, cách nhau {INTERVAL_HOURS} giờ")
    print(f"   Tổng thời gian: ~{TOTAL_ROUNDS * INTERVAL_HOURS} giờ (~{TOTAL_ROUNDS * INTERVAL_HOURS / 24:.1f} ngày)")
    print(f"   Nhấn Ctrl+C để dừng bất cứ lúc nào (dữ liệu đã lưu không mất).\n")

    for i in range(1, TOTAL_ROUNDS + 1):
        print(f"\n### Lần {i}/{TOTAL_ROUNDS} ###")
        run_fetch()

        if i < TOTAL_ROUNDS:
            next_time = datetime.datetime.now() + datetime.timedelta(hours=INTERVAL_HOURS)
            print(f"💤 Chờ {INTERVAL_HOURS}h, lần kế tiếp lúc {next_time.strftime('%H:%M:%S %d/%m')}...")
            time.sleep(INTERVAL_HOURS * 3600)

    print("\n✅ Hoàn tất thu thập tự động. Giờ chạy 02_intersect_tranco.py để gộp dữ liệu.")