# Dữ liệu, phiên bản và giấy phép (Bước 2)

Mọi lần chạy ghi checksum SHA256 của từng file đầu vào vào `output/runs/<run_id>/run_manifest.json`. Thống kê chất lượng và schema nằm ở `02_data/quality_report.json` và `02_data/schema.json` của lần chạy đó.

## 1. Nguồn dữ liệu

| Nguồn | Vai trò | Cách lấy | Phiên bản cần ghi | Điều khoản chính |
|---|---|---|---|---|
| **URLhaus** (abuse.ch) | URL phát tán malware (thay CTA) | Export `recent.csv` (URL thêm trong 30 ngày), cần Auth-Key | Thời điểm tải (tên file `recent_YYYYMMDD_HHMMSS.csv`), khoảng ngày trong dữ liệu | Truy cập miễn phí theo nguyên tắc sử dụng hợp lý cho mục đích **phi lợi nhuận**; cần tài khoản (Auth-Key); không thu thập tự động khối lượng lớn; file export không tải quá 5 phút/lần. Xem [abuse.ch Terms of Use](https://abuse.ch/terms-of-use/) và [URLhaus API](https://urlhaus.abuse.ch/api/) |
| **Tranco Top 1M** | Độ phổ biến tên miền | Tải danh sách, lưu ID cố định | ID danh sách (`Q2K34`) | Trang Tranco cung cấp ID cố định để trích dẫn; dữ liệu gộp từ các nguồn có giấy phép riêng (Majestic CC BY 3.0, CrUX CC BY-SA 4.0, Cloudflare Radar CC BY-NC 4.0...). Trích dẫn: Le Pochat và cộng sự, *Tranco*, NDSS 2019. Xem [tranco-list.eu](https://tranco-list.eu/) |
| **VirusTotal** API v3 | Số phát hiện, danh tiếng, tuổi tên miền | Endpoint `/domains/{domain}`, khóa Public API | Thời điểm tra từng tên miền (`queried_at` trong cache) | Public API: 500 yêu cầu/ngày, 4/phút; **không dùng cho sản phẩm hay dịch vụ thương mại**; không lập nhiều tài khoản để vượt giới hạn. Xem [Public vs Premium API](https://docs.virustotal.com/docs/public-vs-premium-api) |
| **DB-IP Country Lite** (tùy chọn) | Quốc gia của URL dùng địa chỉ IP | Tải file CSV hằng tháng | Tháng phiên bản | CC BY 4.0, cần ghi nguồn "IP Geolocation by DB-IP". Xem [db-ip.com](https://db-ip.com/db/download/ip-to-country-lite) |

Lưu ý: số phát hiện trên VirusTotal **thay đổi theo thời gian**. Bản giữa kỳ tra 64 tên miền một lần, sau đó tra đủ 420 tên miền một lần nữa. Pipeline dùng lần tra đầy đủ (mới hơn) cho mọi phân tích, và lưu bảng chênh lệch giữa hai lần ở `03_baseline/vt_drift.csv`. Vì vậy số tên miền bị lạm dụng ở RQ1 có thể khác bản giữa kỳ một chút (ví dụ 49 so với 47).

## 2. Schema sau ingest (bảng URL)

| Cột | Ý nghĩa |
|---|---|
| `url` | URL độc hại do URLhaus công bố (khóa chính sau loại trùng) |
| `date_added` / `ts` | Thời điểm URLhaus ghi nhận (UTC) |
| `url_status` / `is_online` | online / offline lúc xuất file |
| `last_online_ts` | Lần cuối URLhaus thấy URL còn sống (mới nhất trên mọi file) |
| `threat` | Loại mối đe dọa (thực tế gần như toàn `malware_download`) |
| `tags` | Danh sách thẻ: họ malware, định dạng tệp... |
| `reporter` | Tài khoản báo cáo |
| `host`, `esld`, `kind` | Hostname, eSLD, loại host (domain / ip / other) |
| `source_file` | File nguồn chứa bản ghi được giữ |

## 3. Làm sạch và loại trùng

- Bỏ dòng chú thích `#`, đọc tên cột từ dòng tiêu đề `# id,dateadded,...`. File thiếu cột `url` bị từ chối.
- Dòng thiếu hoặc thừa cột bị **đếm và loại** (`malformed_rows`).
- Giá trị `None`, `null`, rỗng chuẩn hóa thành giá trị trống.
- Gộp mọi snapshot JSON cũ và file CSV gốc mới. **Loại trùng theo URL**, giữ bản ghi đủ thông tin (có `url_status` và `reporter`), nếu bằng nhau thì giữ bản tải muộn hơn.
- Ở mức tên miền: mỗi eSLD là một dòng duy nhất, nên tập nhãn không thể chứa trùng. Các tên miền **gần giống nhau** (typosquat, cùng tên khác đuôi) được gom nhóm và luôn nằm cùng một phía train/test (xem `docs/04_threat_model_va_tieu_chi.md`).

## 4. Dữ liệu nào được nộp kèm

- **Không nộp:** file `.env`, file CSV/JSON gốc của URLhaus (danh sách URL độc hại còn sống; người chấm tự tải bằng Auth-Key riêng theo README), cache VirusTotal thô.
- **Được nộp (dữ liệu dẫn xuất):** bảng tổng hợp theo eSLD, kết quả thống kê, hình, `labels_dev.csv`, manifest checksum.
- Không có dữ liệu cá nhân nào: cột `reporter` là tên tài khoản công khai trên URLhaus và chỉ dùng để đếm số người báo cáo.
