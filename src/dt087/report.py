"""Bảng ánh xạ kết quả đồ án với bài báo, kiểm tra tiêu chí thành công và các hình."""
from __future__ import annotations

import numpy as np
import pandas as pd

# Số liệu của bài báo (Allegretta et al., 2025), dùng để đối chiếu. Hướng so sánh: (bị lạm dụng, nhóm so sánh).
PAPER = {
    "rq1_abused_share_eslds_%": 2.2,
    "rq1_abused_share_reports_%": 33.1,
    "rq2_median_reports": (3, 1),
    "rq2_once_%": (39.7, 74.1),
    "rq2_median_period_days": (27, 1),
    "rq3_cc_download_%": (58.2, 25.7),
    "rq4_online_%": (19.9, 7.0),
    "rq4_alive_3m_%": (91.9, 60.1),
}


def _dir(a, b):
    return "lớn hơn" if a > b else ("nhỏ hơn" if a < b else "bằng")


def paper_mapping(rq1: dict, rq2_comp: pd.DataFrame, rq2_tests: pd.DataFrame, boot: pd.DataFrame,
                  rq3: dict, rq4: pd.DataFrame) -> pd.DataFrame:
    ab, al = rq2_comp.loc["Bị lạm dụng"], rq2_comp.loc["Tất cả"]
    share_ci = boot[boot["chi_so"] == "ty_le_bao_cao_nhom_bi_lam_dung_%"]
    ci = f" (bootstrap 95%: {share_ci['CI95_thap'].min():.1f}–{share_ci['CI95_cao'].max():.1f}%)" if len(share_ci) else ""
    p_rep = rq2_tests.set_index("chi_so")["p_value"].get("Số báo cáo", np.nan) if len(rq2_tests) else np.nan
    r4 = rq4.set_index("nhom") if len(rq4) else pd.DataFrame()
    on_a = r4["online_luc_xuat_file_%"].get("bi_lam_dung", np.nan) if len(r4) else np.nan
    on_o = r4["online_luc_xuat_file_%"].get("ten_mien_khac", np.nan) if len(r4) else np.nan
    s14_a = r4["con_song_sau_14_ngay_%"].get("bi_lam_dung", np.nan) if len(r4) else np.nan
    s14_o = r4["con_song_sau_14_ngay_%"].get("ten_mien_khac", np.nan) if len(r4) else np.nan
    pm, po = PAPER["rq2_median_reports"]
    rows = [
        ["RQ1", "Tỷ lệ eSLD bị lạm dụng", f"{PAPER['rq1_abused_share_eslds_%']}%",
         f"{rq1['abused_share_eslds_%']:.1f}% ({rq1['n_abused']}/{rq1['n_eslds']})",
         "Không so trực tiếp số tuyệt đối (nguồn và quy mô khác)"],
        ["RQ1", "Phần số báo cáo của nhóm bị lạm dụng", f"{PAPER['rq1_abused_share_reports_%']}%",
         f"{rq1['abused_share_reports_%']:.1f}%{ci}",
         "Khoảng tin cậy chứa số của bài báo" if len(share_ci) and share_ci["CI95_thap"].min() <= 33.1 <= share_ci["CI95_cao"].max()
         else "Khác bài báo"],
        ["RQ2", "Báo cáo trung vị: bị lạm dụng so với tất cả", f"{pm} so với {po}",
         f"{ab['bao_cao_trung_vi']:.0f} so với {al['bao_cao_trung_vi']:.0f} (Mann-Whitney p = {p_rep:.2g})",
         "Cùng chiều" if _dir(ab["bao_cao_trung_vi"], al["bao_cao_trung_vi"]) == _dir(pm, po) else "Khác chiều"],
        ["RQ2", "Chỉ được báo cáo 1 lần", f"{PAPER['rq2_once_%'][0]}% so với {PAPER['rq2_once_%'][1]}%",
         f"{ab['ty_le_chi_1_bao_cao_%']}% so với {al['ty_le_chi_1_bao_cao_%']}%",
         "Cùng chiều" if ab["ty_le_chi_1_bao_cao_%"] < al["ty_le_chi_1_bao_cao_%"] else "Khác chiều"],
        ["RQ2", "Thời gian báo cáo trung vị (ngày)", f"{PAPER['rq2_median_period_days'][0]} so với {PAPER['rq2_median_period_days'][1]}",
         f"{ab['thoi_gian_bao_cao_trung_vi_ngay']} so với {al['thoi_gian_bao_cao_trung_vi_ngay']}",
         "Cùng chiều, độ lớn bị cắt bởi cửa sổ 30 ngày"
         if ab["thoi_gian_bao_cao_trung_vi_ngay"] > al["thoi_gian_bao_cao_trung_vi_ngay"] else "Khác chiều"],
        ["RQ3", "Mục đích: C&C / tải malware", f"{PAPER['rq3_cc_download_%'][0]}% / {PAPER['rq3_cc_download_%'][1]}%",
         f"threat của URLhaus: {rq3['threat_%']}", "Không so được: URLhaus không ghi C&C; thay bằng loại dịch vụ"],
        ["RQ3", "Độ bao phủ phân loại loại dịch vụ (nhóm bị lạm dụng)", "—",
         f"v1: {rq3['coverage_v1']['eSLD_%']}% eSLD; v2: {rq3['coverage_v2']['eSLD_%']}% eSLD, "
         f"{rq3['coverage_v2']['bao_cao_%']}% báo cáo", "Phần mở rộng của đồ án"],
        ["RQ4", "URL còn online: bị lạm dụng so với tên miền khác", f"{PAPER['rq4_online_%'][0]}% so với {PAPER['rq4_online_%'][1]}%",
         f"{on_a}% so với {on_o}%", "Cùng chiều" if on_a > on_o else "Khác chiều"],
        ["RQ4", "Còn sống lâu dài", "91,9% so với 60,1% sau ~3 tháng",
         f"{s14_a}% so với {s14_o}% sau 14 ngày (Kaplan–Meier)", "Không so trực tiếp: mốc thời gian và cách đo khác"],
    ]
    return pd.DataFrame(rows, columns=["RQ", "Chỉ số", "Bài báo (CTA, 4 năm)", "Đồ án (URLhaus)", "Đánh giá"])


def success_criteria(rq2_tests: pd.DataFrame, comps: pd.DataFrame, summ: pd.DataFrame, primary: str,
                     min_precision: float, holdout: dict | None) -> pd.DataFrame:
    rows = []
    t = rq2_tests.set_index("chi_so") if len(rq2_tests) else pd.DataFrame()
    p = t["p_value"].get("Số báo cáo", np.nan) if len(t) else np.nan
    rb = t["rank_biserial"].get("Số báo cáo", np.nan) if len(t) else np.nan
    rows.append(["TC1 (tái lập)", "Nhóm bị lạm dụng có nhiều báo cáo hơn, Mann-Whitney p < 0,05",
                 f"p = {p:.2g}, r = {rb}", bool(p < 0.05 and rb > 0)])
    c = comps[(comps["scheme"] == "group") & (comps["model"] == primary) & (comps["metric"] == "f1")]
    s = summ[(summ["scheme"] == "group") & (summ["model"] == primary)]
    if len(c) and len(s):
        c, s = c.iloc[0], s.iloc[0]
        rows.append(["TC2a (cải tiến)", f"F1({primary}) − F1(baseline) > 0, khoảng tin cậy 95% (corrected t) không chứa 0",
                     f"{c['mean_diff']:+.3f} [{c['ci_low']:+.3f}; {c['ci_high']:+.3f}], p = {c['p_value']:.2g}",
                     bool(c["ci_low"] > 0)])
        rows.append(["TC2b (an toàn)", f"Precision trung bình của {primary} ≥ {min_precision}",
                     f"{s['precision_mean']:.3f}", bool(s["precision_mean"] >= min_precision)])
    if holdout:
        rows.append(["TC3 (holdout)", "F1 mô hình ≥ F1 baseline trên tập giữ riêng (đánh giá một lần)",
                     f"{holdout['model']['f1']:.3f} so với {holdout['baseline']['f1']:.3f} "
                     f"(n = {holdout['n']}, chênh 95%: {holdout['f1_diff_ci95'][0]:+.2f}–{holdout['f1_diff_ci95'][1]:+.2f})",
                     bool(holdout["model"]["f1"] >= holdout["baseline"]["f1"])])
    else:
        rows.append(["TC3 (holdout)", "F1 mô hình ≥ F1 baseline trên tập giữ riêng", "Chưa có nhãn holdout", None])
    return pd.DataFrame(rows, columns=["Tiêu chí", "Điều kiện", "Kết quả", "Đạt"])
