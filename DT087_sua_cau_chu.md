# DT087 – Danh sách sửa câu chữ tiếng Việt (notebook + hình)

## Hướng dẫn cho người/AI thực hiện

- Mục tiêu: **chỉ sửa câu chữ hiển thị** (markdown, chuỗi trong `print`, tiêu đề hình, nhãn bảng). **Không đổi logic, tên biến, khóa dict, tên cột trong dữ liệu, tên file.**
- Giữ nguyên thuật ngữ tiếng Anh: eSLD, F1, precision, recall, bootstrap, ablation, betweenness, corrected t-test, out-of-fold, holdout, seed.
- Mỗi mục ghi **CŨ** (chuỗi cần tìm, có thể khác chút do đã chỉnh tay) và **MỚI** (chuỗi thay vào). Nếu không tìm thấy chính xác chuỗi CŨ, tìm câu gần giống nhất trong cùng cell/hàm rồi sửa theo ý của MỚI.
- Notebook: `notebooks/DT087_pipeline.ipynb`. Các cell được nhận diện theo nội dung (tiêu đề hoặc dòng code đặc trưng), không theo số thứ tự.
- Sửa xong: mở notebook, **Restart Kernel & Run All**, kiểm tra không có lỗi.

---

## A. Notebook `notebooks/DT087_pipeline.ipynb`

### A1. Cell markdown đầu tiên (`# DT087 · Lập bản đồ…`)

CŨ:
```
Tái lập có chọn lọc bài báo *Web of shadows: Investigating malware abuse of internet services* (Allegretta et al., *Computers & Security* 149, 2025, DOI 10.1016/j.cose.2024.104182) trên dữ liệu công khai **URLhaus + Tranco + VirusTotal**, lập **bản đồ** dịch vụ bị lạm dụng, và **cải tiến** luật nhận diện của bài báo bằng một mô hình học máy.
```
MỚI:
```
Đồ án tái lập có chọn lọc bài báo *Web of shadows: Investigating malware abuse of internet services* (Allegretta et al., *Computers & Security* 149, 2025, DOI 10.1016/j.cose.2024.104182) trên dữ liệu công khai **URLhaus**, **Tranco** và **VirusTotal**. Từ đó lập **bản đồ** các dịch vụ bị lạm dụng. Phần **cải tiến** thay luật nhận diện của bài báo bằng một mô hình học máy.
```

CŨ:
```
Notebook trình bày theo **8 bước** của đề. Toàn bộ logic nằm trong gói `src/dt087`, notebook chỉ gọi và hiển thị, nên `python scripts/run_all.py` cho ra đúng cùng kết quả.
```
MỚI:
```
Notebook đi theo **8 bước** của đề tài. Mã xử lý nằm trong gói `src/dt087`, notebook chỉ gọi hàm và hiển thị kết quả, nên chạy `python scripts/run_all.py` cũng ra kết quả giống hệt.
```

Trong bảng của cell này, dòng bước 5: `Baseline bài báo, RQ1–RQ4` → `Phương pháp gốc, RQ1–RQ4`.

### A2. Cell code import (có `p = Pipeline(cfg, tag="notebook", show=True)`)

CŨ:
```python
print("Gọi API: tải URLhaus =", cfg["flags"]["fetch_urlhaus"], "| tra VirusTotal =", cfg["flags"]["query_vt"])
```
MỚI:
```python
yn = lambda b: "Có" if b else "Không"
print("Tải dữ liệu URLhaus mới:", yn(cfg["flags"]["fetch_urlhaus"]), "| Tra VirusTotal:", yn(cfg["flags"]["query_vt"]))
```
(Hàm `yn` dùng lại ở A10.)

### A3. Cell markdown `## Bước 1 · Phiếu tái lập (tóm tắt)`

| CŨ | MỚI |
|---|---|
| `Không thể chặn cả tên miền của các dịch vụ này.` | `Không thể chặn toàn bộ tên miền của các dịch vụ này, vì làm vậy sẽ chặn luôn người dùng hợp pháp.` |
| `**Đơn vị phân tích:** eSLD.` | `**Đơn vị phân tích:** eSLD (tên miền đăng ký được, ví dụ `dropbox.com`, `github.io`).` |
| `→ VirusTotal **< 4** phát hiện ⇒ "dịch vụ bị lạm dụng" (22.480 tên miền).` | `→ có **dưới 4** lượt phát hiện trên VirusTotal ⇒ coi là "dịch vụ bị lạm dụng" (22.480 tên miền).` |
| `H1: ít eSLD nhưng chiếm phần báo cáo lớn` | `H1: nhóm bị lạm dụng chiếm ít tên miền nhưng chiếm phần lớn báo cáo` |
| `H2: nhóm bị lạm dụng nhiều báo cáo hơn, báo cáo lâu hơn` | `H2: nhóm bị lạm dụng bị báo cáo nhiều lần hơn và trong thời gian dài hơn` |
| `H4: URL trên dịch vụ bị lạm dụng sống lâu hơn` | `H4: URL trên dịch vụ bị lạm dụng tồn tại lâu hơn` |
| `H5: mô hình tốt hơn luật ngưỡng (F1), precision ≥ 0,90` | `H5: mô hình có F1 cao hơn phương pháp gốc, trong khi precision vẫn ≥ 0,90` |
| `CTA → URLhaus (bắt buộc vì CTA không công khai)` | `CTA → URLhaus (vì CTA không công khai)` |
| `RQ4 đo thụ động bằng `last_online`, không truy cập URL độc hại.` | `RQ4 dùng trường `last_online` có sẵn của URLhaus, không tự truy cập URL độc hại.` |

### A4. Cell markdown `## Bước 2 · Dữ liệu…`

CŨ:
```
Ô dưới đây đọc mọi snapshot JSON cũ và file CSV gốc, chuẩn hóa, loại trùng theo URL, rồi thống kê chất lượng.
```
MỚI:
```
Ô dưới đây đọc các snapshot JSON và file CSV đã tải, chuẩn hóa định dạng, loại URL trùng, rồi thống kê chất lượng dữ liệu.
```

### A5. Cell code `p.ingest()` – chỉ đổi nhãn hiển thị (giữ nguyên `q[...]`)

| CŨ | MỚI |
|---|---|
| `"Số dòng (mọi file)"` | `"Tổng số dòng đã đọc"` |
| `"Dòng lỗi cấu trúc (bị loại)"` | `"Dòng sai định dạng (đã loại)"` |
| `"Bản ghi trùng URL (bị loại)"` | `"URL trùng (đã loại)"` |
| `"Từ"` | `"Ngày đầu"` |
| `"Đến"` | `"Ngày cuối"` |
| `"Ngày không đọc được"` | `"Dòng có ngày không hợp lệ"` |
| `print("Loại host (%):"` | `print("Tỷ lệ theo loại host (%):"` |
| `print("url_status (%):"` | `print("Trạng thái URL – url_status (%):"` |
| `print("threat (%):"` | `print("Loại đe dọa – threat (%):"` |

### A6. Cell markdown `## Bước 3 · Môi trường tái lập`

| CŨ | MỚI |
|---|---|
| `kiểm định chéo `42 + lần lặp`` | `kiểm định chéo: 42 cộng số thứ tự lần lặp` |
| `dùng danh sách hậu tố **đóng gói sẵn** (không tải bản mới)` | `dùng danh sách hậu tố tên miền (PSL) **có sẵn trong thư viện**, không tải bản mới` |

### A7. Cell markdown `## Bước 4 · EDA và threat model`

| CŨ | MỚI |
|---|---|
| `Ô dưới đây tra Tranco/VirusTotal (đọc từ cache) rồi xem những đặc điểm dữ liệu ảnh hưởng tới thiết kế:` | `Ô dưới đây lấy thứ hạng Tranco và kết quả VirusTotal (từ cache), rồi xem các đặc điểm của dữ liệu ảnh hưởng đến cách thiết kế:` |
| `- mức mất cân bằng;` | `- mức chênh lệch số mẫu giữa các nhóm;` |

### A8. Cell code `p.tranco_vt()` (vẽ 2 hình EDA)

CŨ: `ax[1].set_title("Số báo cáo mỗi eSLD (log10): đuôi dài")`
MỚI: `ax[1].set_title("Phân bố số báo cáo của mỗi eSLD (log10)")`

CŨ (dòng print cuối):
```python
print(f"{(rep == 1).mean():.1%} eSLD chỉ có 1 báo cáo; top 1% eSLD chiếm {rep.sort_values(ascending=False).head(max(1, len(rep) // 100)).sum() / rep.sum():.1%} báo cáo")
```
MỚI:
```python
print(f"{(rep == 1).mean():.1%} eSLD chỉ bị báo cáo 1 lần; 1% eSLD nhiều báo cáo nhất chiếm {rep.sort_values(ascending=False).head(max(1, len(rep) // 100)).sum() / rep.sum():.1%} tổng số báo cáo")
```

### A9. Cell markdown `**Threat model (tóm tắt).**`

| CŨ | MỚI |
|---|---|
| `lọc log; test âm` | `lọc log; negative test` |
| `Nhãn suy ra từ đặc trưng` | `Rò rỉ nhãn (nhãn suy ra từ chính đặc trưng)` |
| `Chọn kết quả tùy tiện` | `Chọn kết quả có lợi sau khi xem` |
| `Mô hình chính chọn trước, lưu mọi kết quả thô, holdout một lần` | `Chọn mô hình chính trước khi đánh giá; lưu mọi kết quả thô; holdout chỉ chạy một lần` |
| `- **TC2a:** khoảng tin cậy 95% (corrected t) của F1(logreg) − F1(baseline) nằm trên 0, khi chia theo nhóm.` | `- **TC2a:** khi chia theo nhóm, khoảng tin cậy 95% (corrected t-test) của chênh lệch F1 giữa logreg và phương pháp gốc nằm hoàn toàn trên 0.` |
| `- **TC3:** F1 mô hình ≥ baseline trên holdout.` | `- **TC3:** trên holdout, F1 của mô hình không thấp hơn phương pháp gốc.` |

### A10. Bước 5 – markdown và các cell code RQ1–RQ4

Markdown:

| CŨ | MỚI |
|---|---|
| `## Bước 5 · Baseline của bài báo và tái lập RQ1–RQ4` | `## Bước 5 · Phương pháp gốc và tái lập RQ1–RQ4` |
| `**Luật baseline (bài báo, Mục 2.3):**` | `**Phương pháp gốc (Mục 2.3 của bài báo):**` |

Cell `p.baseline_rq()`:

| CŨ | MỚI |
|---|---|
| `print("Phân nhóm eSLD:"` | `print("Số eSLD theo nhóm:"` |
| `print("\nĐộ nhạy theo ngưỡng VirusTotal:")` | `print("\nSố dịch vụ bị lạm dụng khi đổi ngưỡng VirusTotal:")` |

Cell RQ2 (`print("RQ2 · so sánh nhóm")`):

| CŨ | MỚI |
|---|---|
| `"RQ2 · so sánh nhóm"` | `"RQ2 · so sánh hai nhóm"` |
| `"Bootstrap khoảng tin cậy 95%, 3 seed:"` | `"Khoảng tin cậy 95% bằng bootstrap (3 seed):"` |

CŨ (độ trôi VT):
```python
    print(f"Độ trôi VirusTotal giữa hai lần tra: {len(d)} tên miền, {int(d['doi_nhom'].sum())} đổi nhóm theo ngưỡng 4, "
          f"chênh trung bình {d['chenh'].mean():+.2f} phát hiện")
```
MỚI:
```python
    print(f"VirusTotal thay đổi giữa hai lần tra: {len(d)} tên miền có số phát hiện khác, {int(d['doi_nhom'].sum())} tên miền đổi nhóm ở ngưỡng 4, "
          f"trung bình lệch {d['chenh'].mean():+.2f} phát hiện")
```

Cell RQ3 (`rq3 = R["rq3"]`):

| CŨ | MỚI |
|---|---|
| `"RQ3 · loại dịch vụ của nhóm bị lạm dụng (bộ luật v2)"` | `"RQ3 · loại dịch vụ của nhóm bị lạm dụng (bộ quy tắc phân loại v2)"` |
| `print("Độ bao phủ bộ luật: v1 (giữa kỳ)", rq3["coverage_v1"], "\| v2", rq3["coverage_v2"])` | `print("Tỷ lệ tên miền phân loại được: bản v1", rq3["coverage_v1"], "\| bản v2", rq3["coverage_v2"])` |
| `print("Có dịch vụ rút gọn URL bị lạm dụng không:", rq3["has_shortener"])` | `print("Có dịch vụ rút gọn URL bị lạm dụng:", yn(rq3["has_shortener"]))` |
| `print("Chưa phân loại (nhiều báo cáo nhất):")` | `print("10 tên miền chưa phân loại được, xếp theo số báo cáo:")` |

Cell `p.temporal()`:

CŨ: `"RQ4 · thời gian sống (Kaplan–Meier, theo last_online của URLhaus):"`
MỚI: `"RQ4 · thời gian tồn tại của URL (Kaplan–Meier, theo last_online của URLhaus):"`

### A11. Bước 7a – bản đồ

Markdown:

CŨ: `(thẻ URLhaus, đã lọc thẻ chung như `exe`, `elf`)`
MỚI: `(thẻ URLhaus, đã bỏ các thẻ chung chung như `exe`, `elf` vì không phải tên họ malware)`

Cell `p.graph(); p.geo()`:

CŨ: `print("Top 10 họ malware theo số dịch vụ nối tới:")`
MỚI: `print("10 họ malware dùng nhiều dịch vụ nhất:")`

CŨ:
```python
    print(f"{len(R['map_left_out'])} dịch vụ không nối với phần chính (không vẽ):", ", ".join(R["map_left_out"]))
```
MỚI:
```python
    print(f"{len(R['map_left_out'])} dịch vụ bị lạm dụng không chung họ malware nào với cụm chính nên không vẽ trên bản đồ:", ", ".join(R["map_left_out"]))
```

CŨ:
```python
    print("Quốc gia của URL dùng địa chỉ IP (DB-IP Lite):"); display(R["geo"].head(10))
```
MỚI:
```python
    print("Nơi đặt máy chủ của các URL dùng thẳng địa chỉ IP (DB-IP Lite, 10 quốc gia nhiều nhất):")
    display(R["geo"].head(10).rename(columns={"country": "Quốc gia", "so_url": "Số URL", "ty_le_%": "Tỷ lệ (%)"}))
```

### A12. Bước 6–7b – mô hình

Markdown `## Bước 6–7b · Cải tiến…`:

CŨ:
```
**Vấn đề của luật baseline:** ngưỡng cố định, phụ thuộc Tranco (bỏ sót dịch vụ ngoài Top 1M), và chưa từng được đo bằng nhãn.
```
MỚI:
```
**Hạn chế của phương pháp gốc:** ngưỡng cố định; phụ thuộc Tranco nên bỏ sót dịch vụ ngoài Top 1M; chưa từng được kiểm chứng bằng nhãn.
```

CŨ:
```
- **Đánh giá:** 5 phần × 20 lần, cho cả chia phân tầng (như bản giữa kỳ) và **chia theo nhóm** (chống rò rỉ). Baseline và mô hình được chấm trên cùng phần kiểm tra. So sánh cặp bằng corrected resampled t-test.
```
MỚI:
```
- **Đánh giá:** kiểm định chéo 5 phần, lặp 20 lần, theo hai cách chia: phân tầng (như notebook cũ) và **theo nhóm** (chống rò rỉ). Phương pháp gốc và mô hình được chấm trên cùng các phần kiểm tra, rồi so sánh cặp bằng corrected resampled t-test.
```

Cell `p.model()`:

| CŨ | MỚI |
|---|---|
| `{"baseline": "Luật bài báo"}` | `{"baseline": "Phương pháp gốc"}` |
| `"Trung bình ± độ lệch chuẩn trên từng phần kiểm tra:"` | `"Trung bình và độ lệch chuẩn qua 100 phần kiểm tra:"` |
| `"Gộp dự đoán ngoài phần theo từng lần lặp (cách tính của bản giữa kỳ):"` | `"Cách tính của notebook cũ: gộp dự đoán của 5 phần trong mỗi lần lặp rồi mới tính chỉ số:"` |

Cell `if "cv_tests" in R:`:

| CŨ | MỚI |
|---|---|
| `"So sánh cặp với luật bài báo (corrected resampled t-test, khoảng tin cậy 95%):"` | `"So sánh với phương pháp gốc (corrected resampled t-test, khoảng tin cậy 95%):"` |
| `"Ablation (logreg, chia theo nhóm): F1 giảm bao nhiêu khi bỏ từng nhóm đặc trưng"` | `"Ablation: F1 của logreg giảm bao nhiêu khi bỏ từng nhóm đặc trưng (chia theo nhóm):"` |

Cell `if "errors" in R:`:

| CŨ | MỚI |
|---|---|
| `"Ma trận nhầm lẫn ngoài phần (chia theo nhóm; hàng = nhãn thật 0/1, cột = dự đoán 0/1):"` | `"Ma trận nhầm lẫn của dự đoán out-of-fold (chia theo nhóm; hàng = nhãn thật 0/1, cột = dự đoán 0/1):"` |
| `"Áp dụng cho mọi eSLD có dữ liệu VirusTotal:"` | `"Kết quả khi áp dụng mô hình cho toàn bộ eSLD có dữ liệu VirusTotal:"` |

### A13. Bước 7c–8 – tổng hợp

| CŨ | MỚI |
|---|---|
| `## Bước 7c–8 · Tổng hợp: đối chiếu bài báo, coverage, tiêu chí thành công, manifest` | `## Bước 7c–8 · Tổng hợp: đối chiếu với bài báo, độ bao phủ, tiêu chí thành công, manifest` |
| `print("Coverage:")` | `print("Độ bao phủ (coverage):")` |

---

## B. Tiêu đề hình – `src/dt087/plots.py`

| Vị trí | CŨ | MỚI |
|---|---|---|
| `MODEL_NAMES` | `"baseline": "Luật bài báo"` | `"baseline": "Phương pháp gốc"` |
| `overview` | `"RQ1: phần của nhóm bị lạm dụng"` | `"RQ1: tỷ trọng của nhóm bị lạm dụng"` |
| `overview` | `"RQ2: thời gian báo cáo"` | `"RQ2: khoảng thời gian tên miền bị báo cáo"` |
| `overview` | `"Độ nhạy ngưỡng VirusTotal (cam = ngưỡng bài báo)"` | `"Số dịch vụ bị lạm dụng theo ngưỡng VirusTotal (cột cam: ngưỡng của bài báo)"` |
| `survival` | `"% URL còn sống (Kaplan–Meier)"` | `"% URL còn hoạt động (Kaplan–Meier)"` |
| `survival` | `"RQ4: thời gian sống của URL độc hại (last_online của URLhaus)"` | `"RQ4: thời gian tồn tại của URL độc hại (last_online của URLhaus)"` |
| `model_comparison` | `f"So sánh trên {n} lần đánh giá ({...}); số = trung bình"` | `f"Precision, recall và F1 qua {n} lần đánh giá ({...}); số ghi trên hộp là trung bình"` (giữ nguyên biểu thức trong `{...}`) |
| `coef_plot` | `"Hệ số hồi quy logistic (đã chuẩn hóa; dương = nghiêng về dịch vụ hợp pháp bị lạm dụng)"` | `"Hệ số hồi quy logistic (đặc trưng đã chuẩn hóa)\nHệ số dương: nghiêng về dịch vụ hợp pháp bị lạm dụng"` |

## C. `src/dt087/graph.py` (tùy chọn, làm cẩn thận)

`CAT_COLORS` có khóa `"Công cụ dành cho nhà phát triển / truy cập từ xa"`, có thể rút gọn thành `"Công cụ lập trình / truy cập từ xa"`. **Chỉ đổi nếu đổi đúng cùng chuỗi đó trong `src/dt087/categories.py`** (màu được tra theo tên). Sau khi đổi, chạy `python -m pytest -m "not slow"`. Nếu không chắc chắn, bỏ qua mục này.

## D. Tên cột không dấu trong bảng (tùy chọn)

Các bảng hiển thị như RQ2 (`R["rq2_comp"]`), RQ4 (`R["rq4"]`), kiểm định đồ thị (`cen["tests"]`) còn tên cột/giá trị không dấu (`nhom`, `bi_lam_dung`, `chi_so`, `trung_vi_bi_lam_dung`…). **Không sửa trong `src/`**. Nếu muốn, chỉ thêm `.rename(columns={...})` ngay trong lời gọi `display(...)` của notebook, ví dụ:

```python
display(cen["tests"].rename(columns={"chi_so": "Chỉ số", "trung_vi_bi_lam_dung": "Trung vị (bị lạm dụng)",
                                     "trung_vi_khac": "Trung vị (tên miền khác)"}))
```

## E. Kiểm tra sau khi sửa

1. `python -m pytest -m "not slow"` → tất cả pass.
2. Notebook: Restart Kernel & Run All, không lỗi.
3. Hình `figures/model_bars_group.png` và boxplot hiện chữ "Phương pháp gốc".
