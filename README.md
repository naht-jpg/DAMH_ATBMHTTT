# DT087 · Lập bản đồ dịch vụ Internet bị malware lạm dụng

Đồ án môn An toàn & Bảo mật Hệ thống thông tin. Thực hiện: **Trần Minh Nhật – 1150080068 – 11CNPM1**.

Nội dung:
- **Bài toán:** phân loại một tên miền chính (eSLD) trên URLhaus là *dịch vụ hợp pháp bị malware lạm dụng* (lớp 1) hay *tên miền do kẻ tấn công lập* (lớp 0), trên dữ liệu công khai **URLhaus + Tranco Top 1M + VirusTotal**.
- **Mô hình:** hồi quy logistic 12 đặc trưng, so với luật gốc của bài báo *Web of shadows* (Allegretta et al., Computers & Security 149, 2025, DOI [10.1016/j.cose.2024.104182](https://doi.org/10.1016/j.cose.2024.104182)), Random Forest và Gradient Boosting.
- **Đánh giá:** CV 5 phần × 20 lần chia theo nhóm, corrected t-test, hiệu chuẩn (ECE/Brier), DCA, tập test giữ riêng theo thời gian chấm một lần, giải thích bằng SHAP.
- **Ứng dụng:** bản đồ dịch vụ bị lạm dụng – họ malware (tĩnh + tương tác).

Repo chứa đủ mã nguồn, dữ liệu, nhãn, cache VirusTotal và kết quả của lần chạy dùng cho báo cáo (`20261204_224509_full90`), nên có thể **xem lại hoặc chạy lại toàn bộ đề tài mà không cần khóa API**. Notebook tổng và demo: `notebooks/DT087_final.ipynb`. Hình, sơ đồ và bảng của báo cáo nằm trong `docs/figures/` và `docs/tables/`, đặt tên theo đúng số trong báo cáo (xem mục 7). Tài liệu tái lập bài báo (phiếu tái lập, dữ liệu và giấy phép, threat model, ma trận thí nghiệm) nằm trong `docs/tai_lap/`; notebook cũ trong `notebooks/archive/` giữ lại để tham khảo.

> **An toàn:** dự án chỉ dùng metadata công khai. Không truy cập, tải hay phân giải DNS bất kỳ URL hoặc tên miền độc hại nào. Không chạy mẫu malware. Không quét hay tấn công mục tiêu thật.

## 1. Cấu trúc thư mục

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
├── notebooks/DT087_final.ipynb      # notebook tổng; Phần D là demo chạy mô hình
├── scripts/                 # run_all.py, extra_figures.py, slide_figures.py, final_figures.py,
│                            # demo_predict.py, check_secrets.py, package_submission.py
├── tests/                   # pytest + bộ dữ liệu giả (tests/fixtures)
├── docs/
│   ├── figures/             # hình, sơ đồ của báo cáo (Hinh_x.y_*.png, SoDo_x.y_*.png)
│   ├── tables/              # bảng của báo cáo dạng CSV (Bang_x.y.csv)
│   └── tai_lap/             # phiếu tái lập, dữ liệu và giấy phép, threat model, ma trận thí nghiệm
├── data/
│   ├── urlhaus_full/full.csv/csv.txt   # bản dump URLhaus (tải ngày 01/12/2026), dữ liệu đầu vào chính
│   ├── tranco_Q2K34-1m.csv.zip         # danh sách Tranco Top 1M (ID Q2K34), cần giải nén trước khi chạy
│   ├── labels/              # labels_dev.csv (124 tên miền), labels_holdout.csv (60 tên miền)
│   └── geo/                 # (tùy chọn, không kèm) dbip-country-lite.csv
└── output/
    ├── cache/vt_cache.json  # kết quả tra VirusTotal của 1.454 tên miền (dùng thay cho gọi API)
    └── runs/
        └── 20261204_224509_full90/   # lần chạy dùng cho báo cáo: kết quả, hình, log, manifest
```

## 2. Cài đặt (Windows / macOS / Linux, Python ≥ 3.11)

```bash
cd DT087
python -m venv .venv
.venv\Scripts\activate             # Windows   (macOS/Linux: source .venv/bin/activate)
pip install -r requirements.txt     # hoặc: pip install -r requirements-lock.txt
pip freeze > requirements-lock.txt  # khóa lại đúng môi trường của máy bạn
```

Giải nén danh sách Tranco vào đúng đường dẫn mà `config.yaml` đọc:

```bash
# Windows (PowerShell)
Expand-Archive data/tranco_Q2K34-1m.csv.zip -DestinationPath data/tranco_Q2K34-1m.csv
# macOS/Linux
unzip data/tranco_Q2K34-1m.csv.zip -d data/tranco_Q2K34-1m.csv
```

Sau bước này có `data/tranco_Q2K34-1m.csv/top-1m.csv`. **Không cần khóa API**: dữ liệu URLhaus và kết quả VirusTotal đã có sẵn trong repo, và mặc định `config.yaml` không gọi API (`flags.fetch_urlhaus` và `flags.query_vt` đều là `false`). Chỉ khi muốn tải dữ liệu mới mới cần chép `.env.example` thành `.env` và điền `URLHAUS_AUTH_KEY`, `VT_API_KEY`.

## 3. Chạy

Có hai cách, tùy mục đích:

1. **Xem lại kết quả trong báo cáo** (nhanh, vài phút): mở `notebooks/DT087_final.ipynb`, giữ `RUN_ID = "20261204_224509_full90"` rồi chọn *Run All*. Notebook đọc kết quả của lần chạy dùng cho báo cáo có sẵn trong `output/runs/`, vẽ lại bảng, hình, bản đồ và chạy demo.
2. **Chạy lại toàn bộ từ dữ liệu gốc:** `python scripts/run_all.py`. Pipeline đọc dữ liệu trong `data/` và cache VirusTotal, tạo một thư mục kết quả mới `output/runs/<run_id>/` để đối chiếu với `20261204_224509_full90` (các file CSV trong `03_baseline/`, `06_model/`, `07_report/`). Đã thử chạy lại trên máy sạch chỉ với nội dung repo (khoảng 2 phút): dữ liệu và các bảng phân tích (1.454 eSLD, 115 dịch vụ bị lạm dụng, hệ số mô hình, kết quả trên tập giữ riêng) trùng khớp; trung bình kiểm định chéo có thể lệch khoảng 0,01 F1 nếu phiên bản thư viện khác (trên Windows có thể dùng `requirements-lock.txt` để có đúng phiên bản đã chạy). Khi chạy lại, pipeline sẽ cảnh báo tập giữ riêng *đã từng được đánh giá*: đây là cơ chế chống "chấm nhiều lần", vì tập này đã được đánh giá một lần cho báo cáo.

Chi tiết:

- **Dòng lệnh:** `python scripts/run_all.py` (thêm `--tag ten` để đặt tên cho lần chạy). Sau bước mô hình, script **tự chạy** ba script vẽ hình bổ sung bên dưới (tắt bằng `--no-figures`); muốn chạy riêng cho một lần chạy có sẵn:
  ```bash
  python scripts/extra_figures.py output/runs/<run_id>    # SHAP, kiểm tra rò rỉ
  python scripts/slide_figures.py output/runs/<run_id>    # phân bố dữ liệu, ROC/PR
  python scripts/final_figures.py output/runs/<run_id>    # hiệu chuẩn, DCA, ổn định, theo nhóm, permutation, SHAP cục bộ
  ```
- **Notebook (dùng khi demo):** mở `notebooks/DT087_final.ipynb`, kiểm tra `RUN_ID` rồi chọn *Run All*. Phần A–C đọc kết quả lần chạy chính thức (`20261204_224509_full90`); **Phần D** huấn luyện lại mô hình và phân loại tên miền trong `TEN_MIEN`. Không gọi API.
- **Demo dòng lệnh (dự phòng):** `python scripts/demo_predict.py output/runs/<run_id> bore.pub file.garden` (thêm `--holdout` hoặc `--top 10`).
- **Test:** `python -m pytest -m "not slow"` (vài giây, các unit/negative test) hoặc `python -m pytest` (thêm các test tích hợp chạy toàn bộ pipeline và các script demo/vẽ hình, vài phút). Không cần mạng, dùng dữ liệu giả.
- **Tải dữ liệu mới (không cần khi chấm):** đặt `flags.fetch_urlhaus: true` (và `flags.query_vt: true` nếu cần tra tên miền mới), chạy một lần, rồi đặt lại `false`.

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

## 4. Quy trình holdout (bắt buộc làm đúng thứ tự)

1. Lần chạy đầu tạo `data/labels/labels_holdout_TEMPLATE_full90.csv`: 60 tên miền chọn ngẫu nhiên (seed 2026) trong số tên miền xuất hiện lần đầu **sau** 02/10/2026, **chưa có trong tập phát triển**.
2. Gán nhãn **trước khi** xem dự đoán của mô hình cho các tên miền này: chỉ dùng link tra cứu, không mở tên miền. Lưu thành `labels_holdout.csv`.
3. Chạy lại pipeline **một lần**. Kết quả ở `06_model/holdout_result.json`, nhật ký ở `data/labels/holdout_evaluation_log.json`.
4. Không chỉnh mô hình sau khi xem holdout. Nếu có chỉnh, pipeline sẽ cảnh báo và báo cáo phải ghi rõ.

## 5. Kiểm tra trước khi đưa lên GitHub

```bash
python -m pytest
python scripts/check_secrets.py    # quét khóa API, token trong các tệp sắp đưa lên
```

## 6. Trích dẫn nguồn dữ liệu

- abuse.ch URLhaus – https://urlhaus.abuse.ch (điều khoản: https://abuse.ch/terms-of-use/)
- V. Le Pochat et al., *Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation*, NDSS 2019. Danh sách ID `Q2K34`, https://tranco-list.eu
- VirusTotal API v3 (Public API, mục đích phi thương mại) – https://docs.virustotal.com
- (Nếu dùng) IP Geolocation by DB-IP – https://db-ip.com (CC BY 4.0)

## 7. Hình và bảng của báo cáo (`docs/`)

Các hình được vẽ từ lần chạy chính thức `20261204_224509_full90` (script trong `scripts/` và `src/dt087/plots.py`); sơ đồ kiến trúc vẽ riêng. Bảng được xuất từ báo cáo sang CSV (UTF-8, mở được bằng Excel).

| Hình / sơ đồ trong báo cáo | Tệp |
|---|---|
| Sơ đồ 2.1. Kiến trúc tổng thể của mô hình đề xuất | `docs/figures/SoDo_2.1_kien_truc_v2.png` |
| Hình 2.1. Số URL mới mỗi ngày trên URLhaus theo nhóm tên miền (02/09 – 01/12/2026) | `docs/figures/Hinh_2.1_daily_trend.png` |
| Hình 2.2. Phân bố dữ liệu nhãn và ba đặc trưng chính theo lớp | `docs/figures/Hinh_2.2_data_distribution.png` |
| Hình 2.3. Ba kiểm tra rò rỉ: (a) cách chia CV, (b) độ giống giữa holdout và tập phát triển, (c) thời điểm xuất hiện | `docs/figures/Hinh_2.3_leakage_checks.png` |
| Hình 2.4. Hệ số hồi quy logistic trên đặc trưng đã chuẩn hóa | `docs/figures/Hinh_2.4_model_coefficients.png` |
| Hình 3.1. Phân bố precision, recall và F1 qua 100 lần đánh giá (chia theo nhóm) | `docs/figures/Hinh_3.1_model_comparison_group.png` |
| Hình 3.2. Ma trận nhầm lẫn của hồi quy logistic trên dự đoán ngoài phần (CV theo nhóm, một lần lặp) | `docs/figures/Hinh_3.2_confusion_matrix.png` |
| Hình 3.3. Đường ROC (trái) và Precision–Recall (phải) của ba mô hình; điểm là luật gốc | `docs/figures/Hinh_3.3_roc_pr_curves.png` |
| Hình 3.4. Chênh lệch F1, precision và recall so với luật gốc (trung bình và khoảng tin cậy 95%, kiểm định t hiệu chỉnh) | `docs/figures/Hinh_3.4_paired_forest.png` |
| Hình 3.5. (a) Permutation importance của hồi quy logistic; (b) mức giảm F1 khi bỏ từng nhóm đặc trưng | `docs/figures/Hinh_3.5_importance.png` |
| Hình 3.6. Biểu đồ độ tin cậy (trái) và phân bố xác suất dự đoán (phải) | `docs/figures/Hinh_3.6_calibration.png` |
| Hình 3.7. Decision Curve Analysis của ba mô hình và luật gốc | `docs/figures/Hinh_3.7_dca.png` |
| Hình 3.8. F1 qua 20 lần lặp kiểm định chéo chia theo nhóm | `docs/figures/Hinh_3.8_stability.png` |
| Hình 3.9. Recall theo nhóm tên miền (trung bình 20 lần lặp) | `docs/figures/Hinh_3.9_subgroup.png` |
| Hình 3.10. Ma trận nhầm lẫn trên tập giữ riêng: luật gốc (trái) và hồi quy logistic (phải) | `docs/figures/Hinh_3.10_confusion_holdout.png` |
| Hình 3.11. Giá trị SHAP của mô hình hồi quy logistic (màu: giá trị đặc trưng, đỏ là cao) | `docs/figures/Hinh_3.11_shap_logreg_beeswarm.png` |
| Hình 3.12. Đóng góp SHAP cục bộ cho bore.pub và c1s[.]su | `docs/figures/Hinh_3.12_shap_local.png` |
| Hình 3.13. Bản đồ dịch vụ Internet bị mã độc lạm dụng: nút màu là dịch vụ theo loại, nút xám là họ mã độc | `docs/figures/Hinh_3.13_map_network.png` |
| Hình 3.14. Hàm phân phối tích lũy của thời gian được báo cáo | `docs/figures/Hinh_3.14_paper_fig3_cdf_period.png` |
| Hình 3.15. Tỷ lệ dịch vụ bị lạm dụng theo số báo cáo và số bên báo cáo | `docs/figures/Hinh_3.15_paper_fig4_heatmap.png` |
| Hình 3.16. Tỷ lệ URL còn hoạt động theo số ngày kể từ khi được báo cáo (Kaplan–Meier) | `docs/figures/Hinh_3.16_rq4_survival.png` |

| Bảng trong báo cáo | Tệp |
|---|---|
| Bảng 1.1. Tổng hợp các công trình liên quan (mới nhất trước) | `docs/tables/Bang_1.1.csv` |
| Bảng 1.2. Các nguồn dữ liệu đã xem xét | `docs/tables/Bang_1.2.csv` |
| Bảng 1.3. Câu hỏi nghiên cứu, giả thuyết và đối tượng đánh giá | `docs/tables/Bang_1.3.csv` |
| Bảng 1.4. Hai loại tên miền xuất hiện trong nguồn tình báo mã độc | `docs/tables/Bang_1.4.csv` |
| Bảng 1.5. Các dạng rò rỉ dữ liệu và cách xử lý trong đồ án | `docs/tables/Bang_1.5.csv` |
| Bảng 1.6. Công cụ và thư viện sử dụng | `docs/tables/Bang_1.6.csv` |
| Bảng 2.1. Nguồn dữ liệu, phiên bản, điều khoản và checksum | `docs/tables/Bang_2.1.csv` |
| Bảng 2.2. Thống kê dữ liệu sau làm sạch (lần chạy 20261204_224509_full90) | `docs/tables/Bang_2.2.csv` |
| Bảng 2.3. Quy tắc gán nhãn | `docs/tables/Bang_2.3.csv` |
| Bảng 2.4. Số nhãn theo lớp và mức tin cậy | `docs/tables/Bang_2.4.csv` |
| Bảng 2.5. Mười hai đặc trưng của mô hình | `docs/tables/Bang_2.5.csv` |
| Bảng 2.6. Cấu hình các phương pháp được so sánh | `docs/tables/Bang_2.6.csv` |
| Bảng 3.1. Chi phí tính toán của lần chạy chính thức (Intel 12 luồng, RAM 15,6 GB, Windows 11, Python 3.13) | `docs/tables/Bang_3.1.csv` |
| Bảng 3.2. Kết quả kiểm định chéo chia theo nhóm (trung bình ± độ lệch chuẩn, 100 lần) | `docs/tables/Bang_3.2.csv` |
| Bảng 3.3. F1 và recall theo hai cách chia (trung bình ± độ lệch chuẩn, 100 lần) | `docs/tables/Bang_3.3.csv` |
| Bảng 3.4. Diện tích dưới đường cong (dự đoán ngoài phần, tập phát triển) | `docs/tables/Bang_3.4.csv` |
| Bảng 3.5. So sánh cặp F1 với luật gốc bằng corrected resampled t-test (chia theo nhóm) | `docs/tables/Bang_3.5.csv` |
| Bảng 3.6. F1 (CV theo nhóm) khi bỏ từng nhóm đặc trưng | `docs/tables/Bang_3.6.csv` |
| Bảng 3.7. Kết quả trên holdout (n = 49, 28 lớp 1) | `docs/tables/Bang_3.7.csv` |
| Bảng 3.8. Các tên miền holdout bị đoán sai (tên do kẻ tấn công lập đã che) | `docs/tables/Bang_3.8.csv` |
| Bảng 3.9. Mười eSLD có độ trung gian cao nhất trên bản đồ | `docs/tables/Bang_3.9.csv` |
| Bảng 3.10. So sánh với kết quả của nhóm Allegretta [2] | `docs/tables/Bang_3.10.csv` |
| Bảng 3.11. Hai mươi eSLD có nhiều báo cáo nhất (tương ứng Bảng 2 của bài báo) | `docs/tables/Bang_3.11.csv` |
| Bảng 3.12. So sánh nhóm bị lạm dụng với các tên miền khác (kiểm định Mann-Whitney U) | `docs/tables/Bang_3.12.csv` |
| Bảng 3.13. Số eSLD bị luật gốc đánh dấu theo ngưỡng VirusTotal | `docs/tables/Bang_3.13.csv` |
| Bảng 3.14. Thời gian tồn tại của URL theo nhóm (Kaplan-Meier; “Online” tính lúc xuất file) | `docs/tables/Bang_3.14.csv` |
| Bảng 3.15. Dịch vụ bị lạm dụng theo loại (115 eSLD theo luật gốc) | `docs/tables/Bang_3.15.csv` |
| Bảng 3.16. Các tiêu chí đặt trước và kết quả | `docs/tables/Bang_3.16.csv` |
| Bảng 3.17. Kết quả kiểm định giả thuyết | `docs/tables/Bang_3.17.csv` |
| Bảng PL.1. Tập kiểm tra giữ riêng: nhãn, quyết định của luật gốc và của mô hình | `docs/tables/Bang_PL.1.csv` |
