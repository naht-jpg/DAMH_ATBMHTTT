# EDA, threat model và tiêu chí thành công

> **Ghi chú trung thực về thời điểm.** Trước khi viết tài liệu này, mô hình đã được huấn luyện thử (kiểm định chéo phân tầng thường). Các tiêu chí dưới đây được đặt ngày **18/10/2026**, sau khi đã thấy kết quả sơ bộ đó. Vì vậy, chỉ những đánh giá sau đây mới được coi là kiểm định theo tiêu chí đặt trước:
> (a) kiểm định chéo **theo nhóm** (StratifiedGroupKFold), và
> (b) tập **holdout** gán nhãn mới, chỉ đánh giá một lần.
> Kết quả của kiểm định chéo phân tầng thường được giữ lại để đối chiếu.

## 1. EDA: những đặc điểm dữ liệu ảnh hưởng tới thiết kế

Các số liệu được tính lại ở mỗi lần chạy (`02_data/quality_report.json`, `07_report/coverage.json`). Những điểm chính của dữ liệu thật ở lần phân tích đầu:

| Quan sát | Hệ quả cho thiết kế |
|---|---|
| Khoảng 90% URL dùng **địa chỉ IP** trực tiếp (chủ yếu botnet IoT) | Phân tích theo tên miền chỉ áp dụng cho khoảng 10% URL. Báo coverage riêng. Nhóm IP được phân tích riêng ở RQ4 và geolocation |
| Cột `threat` gần như toàn `malware_download` | Không trả lời được RQ3 theo mục đích C&C như bài báo → phân loại theo loại dịch vụ |
| Cửa sổ dữ liệu ngắn (30 ngày ở lần phân tích đầu, 90 ngày ở lần chạy chính thức) | Thời gian báo cáo bị cắt ngắn; RQ4 dùng phân tích sống còn có kiểm duyệt phải (Kaplan–Meier) |
| **Mất cân bằng mạnh ở mức tên miền**: chỉ khoảng 12% eSLD rơi vào nhóm bị lạm dụng theo luật bài báo | Dùng kiểm định phi tham số; trong tập nhãn, dùng `class_weight="balanced"` và metric theo lớp dương (precision, recall, F1), **không dùng accuracy** |
| Kết quả nhạy với ngưỡng VirusTotal (35–56 tên miền khi đổi ngưỡng 1–10) | Báo phân tích độ nhạy; đây là động lực của phần cải tiến |
| Nhiều **tên miền gần giống nhau** (ví dụ khoảng 11 biến thể typosquat của `activated.win`) | Nguy cơ rò rỉ train/test → chia theo nhóm tương tự |

## 2. Threat model

**Tài sản cần bảo vệ:** khóa API (URLhaus Auth-Key, VirusTotal), máy của người thực hiện, tính đúng đắn của kết luận.

**Đối thủ và rủi ro:**

| Rủi ro | Biện pháp |
|---|---|
| Lộ khóa API (link export của URLhaus **chứa** Auth-Key) | Khóa chỉ nằm trong `.env` (có trong `.gitignore`); không in URL; thông báo lỗi bị lọc; bộ lọc log xóa mọi giá trị bí mật; có test âm kiểm tra file kết quả không chứa khóa |
| Tiếp xúc hạ tầng độc hại | **Không** truy cập, tải hay phân giải DNS bất kỳ URL hoặc tên miền độc hại nào. Chỉ dùng metadata công khai (URLhaus, Tranco, VirusTotal). Gán nhãn chỉ qua tra cứu công cụ tìm kiếm. Geolocation tra offline, chỉ cho host là IP |
| Dữ liệu đầu vào bị đầu độc hoặc sai (báo cáo nhầm trên URLhaus, phát hiện sai của VirusTotal) | Coi đây là nhiễu đã biết; báo cáo độ nhạy ngưỡng và độ trôi của VirusTotal theo thời gian (`vt_drift.csv`) |
| Vi phạm điều khoản nguồn dữ liệu | Không tải export quá 5 phút/lần; VirusTotal 4 yêu cầu/phút và tối đa 480/ngày; mục đích phi thương mại |

**Ranh giới tin cậy (trust boundary):**
1. Internet → `data/` (dữ liệu bên ngoài, không tin cậy: phân tích cú pháp phòng thủ, đếm dòng lỗi, kiểm tra schema).
2. `.env` → bộ nhớ tiến trình (bí mật không bao giờ ghi ra đĩa ngoài `.env`).
3. `output/` → kho mã nguồn (chỉ cache VirusTotal và kết quả lần chạy dùng cho báo cáo, xem `docs/tai_lap/02_du_lieu_va_giay_phep.md`).

**Quyền riêng tư:** dữ liệu không chứa thông tin cá nhân. Tên tài khoản báo cáo của URLhaus là công khai và chỉ được đếm.

## 3. Rủi ro đối với tính đúng đắn của phần cải tiến

| Rủi ro | Biện pháp |
|---|---|
| **Rò rỉ train/test** do tên miền gần giống nhau | StratifiedGroupKFold với nhóm tương tự (cùng tên khác đuôi, hoặc giống ≥ 80%); có assert kiểm tra không nhóm nào nằm ở cả hai phía |
| **Nhãn suy ra từ đặc trưng** (mô hình chỉ học lại cách gán nhãn) | Nhãn dựa trên **bản chất dịch vụ** (dịch vụ thật hay tên miền do kẻ tấn công lập), **không** dùng số phát hiện VirusTotal hay hạng Tranco |
| **Thiên lệch nhãn**: nhãn do AI gợi ý, tập nhỏ (124) | Ghi rõ trong báo cáo; người thực hiện kiểm tra lại các nhãn độ tin cậy trung bình; đánh giá trên holdout gán nhãn mới |
| **Chọn kết quả tốt nhất một cách tùy tiện** | Mô hình chính (`logreg`) chọn **trước** khi đánh giá vì dễ giải thích. Random Forest và Gradient Boosting chỉ là đối chứng. Mọi kết quả thô được lưu. Không đổi tiêu chí sau khi xem holdout |
| Kiểm định chéo lặp làm p-value quá lạc quan | Corrected resampled t-test (Nadeau & Bengio, 2003) |
| Nhìn holdout nhiều lần | Nhật ký `data/labels/holdout_evaluation_log.json`; cảnh báo nếu đánh giá lại với cấu hình hoặc nhãn khác |

## 4. Tiêu chí thành công (đặt ngày 18/10/2026)

| Mã | Tiêu chí | Đạt khi |
|---|---|---|
| **TC1** – tái lập | H2 cùng chiều bài báo | Nhóm bị lạm dụng có nhiều báo cáo hơn: Mann-Whitney p < 0,05 và rank-biserial > 0 |
| **TC2a** – cải tiến | H5 trên kiểm định chéo theo nhóm (5 phần × 20 lần) | F1(logreg) − F1(baseline): khoảng tin cậy 95% của corrected t-test nằm hoàn toàn trên 0 |
| **TC2b** – an toàn | Không đánh đổi quá nhiều báo nhầm | Precision trung bình của logreg ≥ 0,90. Báo nhầm nghĩa là coi tên miền của kẻ tấn công là dịch vụ hợp pháp, dẫn tới **không chặn** nó |
| **TC3** – holdout | Kết quả giữ được trên dữ liệu chưa từng dùng | F1 mô hình ≥ F1 baseline trên tập holdout (đánh giá một lần) |

**Quy tắc kết luận:**
- Đạt cả TC2a, TC2b và TC3: nói "mô hình cải tiến tốt hơn luật baseline trên dữ liệu của đồ án".
- Chỉ đạt TC2a: nói "có cải thiện trên kiểm định chéo, chưa xác nhận trên holdout".
- Không đạt TC2a: báo cáo đúng kết quả, phân tích lỗi, không tuyên bố cải tiến.
