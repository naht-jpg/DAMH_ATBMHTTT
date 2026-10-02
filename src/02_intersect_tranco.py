"""
Script 2: Trích eSLD từ URL URLhaus, giao với Tranco Top 1M.
Tương đương bước "2.3 Abused services dataset" trong bài báo gốc
(lọc domain popular + bị báo cáo malware để đưa vào VirusTotal).
"""
import json
import tldextract
import pandas as pd

URLHAUS_JSON = "../data/urlhaus_recent.json"
TRANCO_CSV = "../data/tranco_09_2026.csv"   # đổi tên file đúng với bản bạn tải
OUT_CSV = "../output/candidates_for_vt.csv"


def extract_esld(url: str) -> str:
    """eSLD = effective second-level domain, giống cách bài báo dùng tldextract."""
    ext = tldextract.extract(url)
    if not ext.domain or not ext.suffix:
        return None
    return f"{ext.domain}.{ext.suffix}"


def load_urlhaus(path):
    with open(path) as f:
        data = json.load(f)
    urls = data.get("urls", [])
    rows = []
    for u in urls:
        esld = extract_esld(u.get("url", ""))
        if esld:
            rows.append({
                "url": u.get("url"),
                "esld": esld,
                "host": u.get("host"),
                "date_added": u.get("date_added"),
                "threat": u.get("threat"),
                "tags": ",".join(u.get("tags") or []),
                "urlhaus_reference": u.get("urlhaus_reference"),
            })
    return pd.DataFrame(rows)


def load_tranco(path):
    # Tranco CSV chuẩn: 2 cột không header -> rank, domain
    df = pd.read_csv(path, header=None, names=["tranco_rank", "domain"])
    return df


if __name__ == "__main__":
    print("Đang nạp dữ liệu URLhaus...")
    uh = load_urlhaus(URLHAUS_JSON)
    print(f"  -> {len(uh)} URL, {uh['esld'].nunique()} eSLD duy nhất")

    print("Đang nạp Tranco list...")
    tranco = load_tranco(TRANCO_CSV)
    print(f"  -> {len(tranco)} domain trong Tranco")

    # Giao hai tập theo eSLD (giống bài báo: domain phổ biến + bị báo cáo malware)
    merged = uh.merge(tranco, left_on="esld", right_on="domain", how="inner")

    # Gộp theo eSLD: đếm số report, giữ rank Tranco thấp nhất tìm được
    summary = (
        merged.groupby("esld")
        .agg(
            reports=("url", "count"),
            tranco_rank=("tranco_rank", "min"),
            tags=("tags", lambda x: ",".join(set(",".join(x).split(",")) - {""})),
        )
        .reset_index()
        .sort_values("tranco_rank")
    )

    summary.to_csv(OUT_CSV, index=False)
    print(f"\n✅ Tìm được {len(summary)} eSLD vừa phổ biến (trong Tranco) vừa bị URLhaus báo cáo.")
    print(f"   Đây là tập 'ứng viên bị lạm dụng' cần đưa qua VirusTotal để xác nhận (script 3).")
    print(f"   Đã lưu: {OUT_CSV}")
    if len(summary) > 500:
        print(f"\n⚠️  Lưu ý: {len(summary)} domain > 500 request/ngày của VT Public API.")
        print(f"   Script 3 sẽ tự động chia theo ngày (500 domain/ngày) — chạy nhiều ngày liên tiếp.")