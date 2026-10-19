# DT087 · Lập bản đồ dịch vụ Internet bị malware lạm dụng

Đồ án môn An toàn & Bảo mật Hệ thống thông tin. Thực hiện: **Trần Minh Nhật – 1150080068 – 11CNPM1**.

Nội dung:
- Tái lập có chọn lọc bài báo *Web of shadows: Investigating malware abuse of internet services* (Allegretta et al., Computers & Security 149, 2025, DOI [10.1016/j.cose.2024.104182](https://doi.org/10.1016/j.cose.2024.104182)) trên dữ liệu công khai: **URLhaus** thay cho CTA, **Tranco Top 1M** và **VirusTotal**.
- Lập bản đồ dịch vụ bị lạm dụng.
- Cải tiến: một **mô hình học máy** thay cho luật ngưỡng cố định của bài báo, đánh giá bằng kiểm định chéo theo nhóm và tập holdout.

> **An toàn:** dự án chỉ dùng metadata công khai. Không truy cập, tải hay phân giải DNS bất kỳ URL hoặc tên miền độc hại nào. Không chạy mẫu malware. Không quét hay tấn công mục tiêu thật.

## 1. Tám bước của đề tài nằm ở đâu

| Bước | Nội dung | Ở đâu |
|---|---|---|
| 1 | Phiếu tái lập: bài toán, giả thuyết, pipeline, dữ liệu, metric, kết quả mục tiêu, hạn chế | `docs/01_phieu_tai_lap.md` |
| 2 | Nguồn dữ liệu, giấy phép, phiên bản, checksum, schema, thống kê chất lượng | `docs/02_du_lieu_va_giay_phep.md`; mỗi lần chạy: `02_data/`, `run_manifest.json` |
| 3 | Môi trường: khóa phiên bản, cấu trúc thư mục, seed, cấu hình phần cứng | `requirements*.txt`, `config.yaml`; mỗi lần chạy: `run_manifest.json` (phiên bản thư viện, CPU, RAM) |
| 4 | EDA, threat model, leakage, mất cân bằng lớp, quyền riêng tư, ranh giới tin cậy, tiêu chí thành công | `docs/04_threat_model_va_tieu_chi.md` |
| 5 | Baseline, ingest, loại trùng, phân loại loại dịch vụ, phân tích thời gian; unit/integration/negative test | `src/dt087/`, `tests/` |
| 6 | Ma trận thí nghiệm, kết quả thô, thời gian, tài nguyên, tham số | `docs/06_ma_tran_thi_nghiem.md`; mỗi lần chạy: `timings.csv`, `config_used.yaml`, `06_model/cv_raw_results.csv` |
| 7 | Coverage, trends, graph centrality, reproducibility, so với bài báo, kiểm định/khoảng tin cậy, phân tích lỗi, ablation | `notebooks/DT087_pipeline.ipynb`; mỗi lần chạy: `03_` … `07_report/` |
| 8 | Đóng gói demo, mã nguồn, báo cáo, hướng dẫn tái lập; quét bí mật | README này, `scripts/check_secrets.py`, `scripts/package_submission.py` |

## 2. Cấu trúc thư mục

```
DT087/
├── config.yaml              # MỌI tham số của thí nghiệm
├── .env.example             # mẫu khai báo khóa API (chép thành .env)
├── requirements.txt         # khoảng phiên bản đã kiểm thử
├── requirements-lock.txt    # phiên bản chính xác đã chạy toàn bộ test
├── src/dt087/               # mã nguồn
│   ├── config.py  runlog.py         # cấu hình, log, đo thời gian/tài nguyên, manifest
│   ├── ingest.py  domains.py        # tải/đọc URLhaus, loại trùng, chất lượng dữ liệu, eSLD
│   ├── tranco.py  virustotal.py     # độ phổ biến, VirusTotal có cache
│   ├── analysis.py categories.py    # baseline bài báo, RQ1–RQ3, phân loại dịch vụ
│   ├── temporal.py graph.py geo.py  # xu hướng + RQ4, đồ thị + bản đồ, quốc gia của IP
│   ├── model.py   report.py plots.py
│   └── pipeline.py                  # điều phối các bước
├── notebooks/DT087_pipeline.ipynb   # notebook demo, trình bày theo 8 bước
├── scripts/                 # run_all.py, check_secrets.py, package_submission.py
├── tests/                   # pytest + bộ dữ liệu giả (tests/fixtures)
├── docs/                    # tài liệu các bước 1, 2, 4, 6
├── data/                    # dữ liệu gốc (KHÔNG nộp, trừ data/labels)
│   ├── urlhaus_snapshots/   # snapshot JSON cũ
│   ├── urlhaus_raw/         # file CSV gốc tải mới
│   ├── tranco_Q2K34-1m.csv/top-1m.csv
│   ├── labels/              # labels_dev.csv, labels_holdout.csv
│   └── geo/                 # (tùy chọn) dbip-country-lite.csv
└── output/
    ├── cache/vt_cache.json  # cache VirusTotal hợp nhất
    └── runs/<run_id>/       # MỖI lần chạy một thư mục: kết quả, hình, log, timings, manifest
```

## 3. Cài đặt (Windows / macOS / Linux, Python ≥ 3.11)

```bash
cd DT087
python -m venv .venv
.venv\Scripts\activate             # Windows   (macOS/Linux: source .venv/bin/activate)
pip install -r requirements.txt     # hoặc: pip install -r requirements-lock.txt
pip freeze > requirements-lock.txt  # khóa lại đúng môi trường của máy bạn
```

Chép `.env.example` thành `.env` rồi điền `URLHAUS_AUTH_KEY` (đăng ký tại auth.abuse.ch) và `VT_API_KEY` (tài khoản VirusTotal). Chỉ cần khóa khi muốn tải dữ liệu mới.

### Dùng lại dữ liệu đã có từ bản giữa kỳ (không phải gọi lại API)

Chép từ thư mục dự án cũ sang dự án mới, **giữ nguyên tên**:

| File cũ | Chép vào |
|---|---|
| `data/urlhaus_snapshots/snapshot_*.json` | `data/urlhaus_snapshots/` |
| `data/tranco_Q2K34-1m.csv/top-1m.csv` | cùng đường dẫn |
| `output/vt_full.json`, `output/vt_progress.json` | `output/` (lần chạy đầu tự gộp vào `output/cache/vt_cache.json`) |
| `output/analysis/labels.csv` | `data/labels/labels_dev.csv` (hoặc để ở chỗ cũ, pipeline tự chép) |

## 4. Chạy

- **Notebook (dùng khi demo):** mở `notebooks/DT087_pipeline.ipynb` rồi chọn *Run All*. Hai cờ `fetch_urlhaus` và `query_vt` trong `config.yaml` để `false` thì notebook không gọi API.
- **Dòng lệnh:** `python scripts/run_all.py` (thêm `--tag ten` để đặt tên cho lần chạy).
- **Test:** `python -m pytest -m "not slow"` (vài giây, các unit/negative test) hoặc `python -m pytest` (thêm 3 test tích hợp chạy toàn bộ pipeline, vài phút). Không cần mạng, dùng dữ liệu giả.
- **Tải dữ liệu mới:** đặt `flags.fetch_urlhaus: true` (và `flags.query_vt: true` nếu cần tra tên miền mới), chạy một lần, rồi đặt lại `false`.

Kết quả của mỗi lần chạy nằm ở `output/runs/<run_id>/`:

| Thư mục | Nội dung |
|---|---|
| `02_data/` | Thống kê chất lượng dữ liệu, schema |
| `03_baseline/` | Bảng tên miền, RQ1, độ nhạy ngưỡng, RQ2 (kiểm định, bootstrap), RQ3, độ trôi VirusTotal |
| `04_temporal/` | URL theo ngày, kiểm định xu hướng, RQ4 Kaplan–Meier + log-rank |
| `05_graph/` | Độ trung tâm (degree, betweenness), bản đồ `.graphml`, quốc gia của IP |
| `06_model/` | Đặc trưng, kết quả thô từng phần kiểm định chéo, tóm tắt, kiểm định cặp, ablation, phân tích lỗi, holdout |
| `07_report/` | Bảng đối chiếu với bài báo, coverage, tiêu chí thành công |
| `figures/` | Toàn bộ hình, bản đồ tương tác `.html` |
| (gốc) | `config_used.yaml`, `run.log`, `timings.csv`, `run_manifest.json` |

## 5. Quy trình holdout (bắt buộc làm đúng thứ tự)

1. Lần chạy đầu tạo `data/labels/labels_holdout_TEMPLATE.csv`: 40 tên miền chọn ngẫu nhiên (seed 2026), **chưa có trong tập phát triển**.
2. Gán nhãn **trước khi** xem dự đoán của mô hình cho các tên miền này: chỉ dùng link tra cứu, không mở tên miền. Lưu thành `labels_holdout.csv`.
3. Chạy lại pipeline **một lần**. Kết quả ở `06_model/holdout_result.json`, nhật ký ở `data/labels/holdout_evaluation_log.json`.
4. Không chỉnh mô hình sau khi xem holdout. Nếu có chỉnh, pipeline sẽ cảnh báo và báo cáo phải ghi rõ.

## 6. Khác với bản giữa kỳ

- Luật bài báo kiểm tra **Tranco một cách tường minh**. VirusTotal dùng lần tra đầy đủ (mới hơn), nên RQ1 có thể lệch vài tên miền so với slide giữa kỳ (ví dụ 49 so với 47). Chênh lệch giữa hai lần tra nằm ở `vt_drift.csv`.
- Tuổi tên miền tính tới **thời điểm cuối của dữ liệu**, không phải lúc chạy, nên chạy lại ngày nào cũng ra cùng kết quả.
- Mô hình được đánh giá bằng **kiểm định chéo theo nhóm** (chống rò rỉ giữa các tên miền gần giống nhau), so với 3 mô hình, dùng corrected t-test và có holdout.
- Thêm: kiểm định xu hướng (hồi quy và Mann–Kendall), betweenness, geolocation offline, test tự động, đo thời gian và tài nguyên, quét bí mật.

## 7. Trước khi nộp

```bash
python -m pytest
python scripts/check_secrets.py
python scripts/package_submission.py     # tạo dist/DT087_TranMinhNhat_1150080068.zip
```

## 8. Trích dẫn nguồn dữ liệu

- abuse.ch URLhaus – https://urlhaus.abuse.ch (điều khoản: https://abuse.ch/terms-of-use/)
- V. Le Pochat et al., *Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation*, NDSS 2019. Danh sách ID `Q2K34`, https://tranco-list.eu
- VirusTotal API v3 (Public API, mục đích phi thương mại) – https://docs.virustotal.com
- (Nếu dùng) IP Geolocation by DB-IP – https://db-ip.com (CC BY 4.0)
