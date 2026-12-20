# Ma trận thí nghiệm (Bước 6)

Mọi tham số nằm trong `config.yaml`; bản sao được lưu ở `output/runs/<run_id>/config_used.yaml`. Thời gian, CPU và bộ nhớ của từng bước ghi ở `timings.csv`, số lần gọi API ở `run_manifest.json → counters`. Kết quả thô (từng phần kiểm định chéo) được lưu nguyên, không lọc.

| Mã | Thí nghiệm | Biến thay đổi | Cố định | Lặp / seed | File kết quả |
|---|---|---|---|---|---|
| E1 | Baseline bài báo (RQ1) | — | Ngưỡng VT < 4, Tranco Q2K34 | Tất định | `03_baseline/rq1_summary.json`, `domains_table.csv` |
| E2 | Độ nhạy ngưỡng | Ngưỡng VT ∈ {1, 2, 4, 6, 10} | Tranco | Tất định | `rq1_threshold_sensitivity.csv` |
| E3 | Kiểm định RQ2 | Chỉ số: số báo cáo, thời gian, số người báo cáo | Nhóm theo E1 | Tất định | `rq2_mannwhitney.csv` |
| E4 | Bootstrap khoảng tin cậy | Seed ∈ {0, 1, 2} | 2000 lần lấy mẫu | 3 seed | `rq2_bootstrap_ci.csv` |
| E5 | RQ3 loại dịch vụ | Bộ luật v1 (giữa kỳ) / v2 (mở rộng) | Nhóm theo E1 | Tất định | `rq3_service_categories.csv`, `rq3_coverage.json` |
| E6 | Xu hướng và RQ4 | Nhóm URL | Bỏ ngày đầu/cuối | Tất định | `04_temporal/*` |
| E7 | Độ trung tâm đồ thị | — | Thẻ họ malware (lọc thẻ chung) | betweenness: seed 0 | `05_graph/*` |
| E8 | So sánh mô hình | Mô hình ∈ {baseline, logreg, random_forest, hist_gb} × cách chia ∈ {phân tầng, theo nhóm} | 12 đặc trưng, tập nhãn phát triển | 5 phần × 20 lần, seed 42 + lần lặp | `06_model/cv_raw_results.csv`, `cv_summary.csv`, `cv_paired_tests.csv`, `cv_pooled_*.csv` |
| E9 | Ablation | Bỏ từng nhóm đặc trưng (4 nhóm) | logreg, chia theo nhóm | 5 phần × 10 lần | `06_model/ablation.csv` |
| E10 | Phân tích lỗi | — | logreg, chia theo nhóm, lần lặp đầu | seed 42 | `06_model/error_analysis.csv` |
| E11 | Holdout | — | logreg huấn luyện trên toàn bộ tập phát triển | Một lần (có nhật ký) | `06_model/holdout_result.json` |
| E12 | Độ trôi VirusTotal | Lần tra đầu và lần tra đầy đủ | Ngưỡng 4 | — | `03_baseline/vt_drift.csv` |

**Tài nguyên:** máy cá nhân, không cần GPU. Toàn bộ pipeline khi không gọi API chạy trong vài phút (con số thật lấy từ `timings.csv`). Chi phí lớn nhất là VirusTotal: khoảng 16 giây mỗi tên miền, tức khoảng 2 giờ cho 420 tên miền, bị giới hạn 500 yêu cầu/ngày.
