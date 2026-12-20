# Phiếu tái lập bài báo

**Bài báo:** D. Allegretta và cộng sự, *Web of shadows: Investigating malware abuse of internet services*, Computers & Security 149 (2025) 104182. DOI [10.1016/j.cose.2024.104182](https://doi.org/10.1016/j.cose.2024.104182). Giấy phép bài báo: CC BY-NC 4.0.

**Đề tài:** DT087 – Lập bản đồ dịch vụ Internet bị malware lạm dụng. Thực hiện: Trần Minh Nhật (1150080068, 11CNPM1), làm một mình.

## 1. Bài toán

Kẻ tấn công thường không tự dựng máy chủ mà tải malware lên **dịch vụ Internet hợp pháp** (lưu trữ đám mây, chia sẻ tệp, kho mã nguồn, DNS động...). Không thể chặn cả tên miền của các dịch vụ này vì sẽ chặn luôn người dùng bình thường. Bài báo đo quy mô, đặc điểm, mục đích và thời gian tồn tại của hiện tượng này.

**Đơn vị phân tích:** eSLD (tên miền cấp hai hiệu dụng, ví dụ `raw.githubusercontent.com` → `githubusercontent.com`). RQ4 dùng đơn vị URL.

## 2. Câu hỏi nghiên cứu và giả thuyết

| RQ | Câu hỏi (bài báo) | Giả thuyết của đồ án | Đối tượng đánh giá |
|---|---|---|---|
| RQ1 | Bao nhiêu dịch vụ Internet bị malware lạm dụng? | **H1:** một phần nhỏ eSLD (dịch vụ bị lạm dụng) chiếm phần số báo cáo lớn không cân xứng | Tỷ lệ eSLD, tỷ lệ báo cáo, khoảng tin cậy bootstrap |
| RQ2 | Tên miền bị lạm dụng khác tên miền độc hại thế nào? | **H2:** nhóm bị lạm dụng có nhiều báo cáo hơn và được báo cáo trong thời gian dài hơn | Trung vị, Mann-Whitney U, rank-biserial |
| RQ3 | Dịch vụ bị lạm dụng để làm gì? | **H3:** lạm dụng tập trung vào vài loại dịch vụ (cloud/CDN, chia sẻ tệp, kho mã nguồn) | Phân bố theo loại dịch vụ, độ bao phủ bộ luật |
| RQ4 | Nội dung độc hại tồn tại bao lâu? | **H4:** URL trên dịch vụ bị lạm dụng còn online lâu hơn URL trên tên miền khác | Kaplan–Meier, log-rank |
| Cải tiến | (không có trong bài báo) | **H5:** mô hình kết hợp nhiều tín hiệu nhận diện dịch vụ bị lạm dụng tốt hơn luật ngưỡng cố định (F1 cao hơn) mà vẫn giữ precision ≥ 0,90 | Precision, recall, F1 trên tập nhãn; kiểm định cặp |

## 3. Pipeline của bài báo

1. Thu IOC từ sàn chia sẻ **Cyber Threat Alliance (CTA)**: 36 nhà cung cấp bảo mật, 01/2020–12/2023, hơn 1 tỷ đối tượng STIX → 7,7 triệu URL và 1,8 triệu tên miền liên quan malware sau khi lọc.
2. Trích eSLD bằng `tldextract`.
3. Giữ tên miền nằm trong **Tranco Top 1M** (bản ngày 22/3/2023): 27.028 tên miền.
4. Tra **VirusTotal**: tên miền có **dưới 4** lượt phát hiện được coi là dịch vụ hợp pháp bị lạm dụng → **22.480** tên miền.
5. RQ3: phân loại mục đích theo nhãn mẫu tấn công trong CTA (C&C, tải malware...).
6. RQ4: tự thu thập lại 33.876 URL (5–7/2023), tải lại vào 10/2023.

## 4. Metric và kết quả mục tiêu

| RQ | Kết quả bài báo |
|---|---|
| RQ1 | 2,2% số tên miền (nhóm bị lạm dụng) chiếm 33,1% tổng số báo cáo |
| RQ2 | Báo cáo trung vị 3 so với 1; chỉ báo cáo 1 lần 39,7% so với 74,1%; thời gian báo cáo trung vị 27 so với 1 ngày |
| RQ3 | 58,2% gắn với C&C, 25,7% tải malware (trên tất cả: 84,6% và 7,2%) |
| RQ4 | 14,7% URL còn hoạt động khi được báo cáo; 19,9% so với 7,0% (bị lạm dụng so với khác); sau gần 3 tháng còn 91,9% so với 60,1% |

## 5. Hạn chế của bài báo (6 điểm, đồ án cần lưu ý khi tái lập)

1. **Thiên lệch lựa chọn:** chỉ một nguồn (CTA), đa số thành viên ở các nước phương Tây.
2. **Chỉ xét Tranco Top 1M:** 32% mẫu tên miền ngoài Tranco có 0 lượt phát hiện, nên số dịch vụ bị lạm dụng bị đánh giá thấp.
3. **Né tránh khi thu thập:** trình thu thập dùng một mạng con, có thể bị cloaking theo IP hoặc Referer.
4. **Nhận diện loại nội dung:** dựa vào phần mở rộng và MIME, có thể bị giả mạo; 17,9% URL không có phần mở rộng.
5. **Dữ liệu không công khai:** CTA chỉ dành cho thành viên, khó tái lập; 97% tên miền chỉ có một nhà cung cấp báo cáo.
6. **Độ trễ dữ liệu:** hơn 85% URL đã không còn hoạt động lúc được báo cáo.

Thêm một điểm đồ án tự nhận ra: **ngưỡng VirusTotal cố định và không có nhãn chuẩn**, nên không đo được luật nhận diện đúng đến đâu. Đây là cơ sở của phần cải tiến.

## 6. Phạm vi tái lập của đồ án

| Thành phần | Bài báo | Đồ án | Loại |
|---|---|---|---|
| Nguồn IOC | CTA (riêng tư) | URLhaus (công khai): export CSV 30 ngày ở lần phân tích đầu, bản dump 90 ngày ở lần chạy chính thức | **Thay thế** (bắt buộc vì CTA không công khai) |
| Trích eSLD | tldextract | tldextract, PSL đóng gói sẵn (cố định) | Giữ nguyên |
| Độ phổ biến | Tranco 22/3/2023 | Tranco Top 1M, ID cố định `Q2K34` (9/2026) | Giữ phương pháp, khác phiên bản |
| Xác minh | VirusTotal < 4 phát hiện | VirusTotal < 4 phát hiện + phân tích độ nhạy ngưỡng 1–10 | Giữ nguyên + mở rộng |
| RQ3 | Nhãn mục đích của CTA | Phân loại **loại dịch vụ** bằng bộ luật (URLhaus không ghi C&C) | **Điều chỉnh** |
| RQ4 | Tự thu thập lại URL | Thụ động: `last_online` của URLhaus, Kaplan–Meier | **Điều chỉnh** (không truy cập URL độc hại) |
| Bản đồ | — | Đồ thị hai phía dịch vụ – họ malware, độ trung tâm | Bổ sung |
| Cải tiến | — | Mô hình học máy thay luật ngưỡng, đánh giá bằng nhãn | Bổ sung |

**Không tuyên bố vượt bài báo.** Phần cải tiến chỉ so với *luật baseline của bài báo áp dụng trên dữ liệu đồ án*, không so với kết quả gốc trên CTA.
