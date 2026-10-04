"""
Script 06 (chạy SAU 04 và 05): vẽ "bản đồ" các dịch vụ bị lạm dụng.
  - Nút màu: dịch vụ bị lạm dụng (eSLD), tô màu theo loại dịch vụ (bộ luật của script 05),
    kích thước theo số báo cáo.
  - Nút xám: họ malware (thẻ URLhaus), kích thước theo số dịch vụ nối tới.
  - Cạnh: dịch vụ đó từng chứa URL của họ malware đó.
Đầu ra (../output/analysis/):
  map_network.png       hình bản đồ để chiếu khi demo / chèn vào slide
  map_network.graphml   mở bằng Gephi nếu muốn xem tương tác
Không gọi API nào.
"""
import sys
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")

import importlib.util
import os

import numpy as np
import pandas as pd
import networkx as nx
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("a05", os.path.join(HERE, "05_rq3_trends_stats.py"))
a05 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(a05)
a04 = a05.a04

OUT = a04.OUT_DIR
MAX_FAMILIES = 30          # chỉ vẽ các họ malware nối với nhiều dịch vụ nhất cho dễ đọc
SEED = 42                  # cố định bố cục để lần chạy nào cũng ra cùng một hình

CAT_COLORS = {
    "Cloud / CDN / lưu trữ đối tượng": "#1F4FD8",
    "Chia sẻ tệp": "#E8590C",
    "Kho mã nguồn": "#2B8A3E",
    "DNS động / tunnel": "#9C36B5",
    "Hosting web / tạo website": "#C2255C",
    "Rút gọn URL": "#0B7285",
    "Nhắn tin / mạng xã hội": "#E67700",
    a05.OTHER_CAT: "#868E96",
}
FAM_COLOR = "#CED4DA"

if __name__ == "__main__":
    dt = pd.read_csv(f"{OUT}/domains_table.csv")
    ab = dt[dt["nhom"] == "bi_lam_dung"].copy()
    if ab.empty:
        sys.exit("Không có tên miền bị lạm dụng nào trong domains_table.csv.")
    ab["dich_vu"] = ab["esld"].map(a05.categorize)
    reports = dict(zip(ab["esld"], ab["reports"]))

    urls = a04.load_urls()
    urls = urls[urls["esld"].isin(set(ab["esld"]))]

    G = nx.Graph()
    for esld, tags in zip(urls["esld"], urls["tags"]):
        for t in tags:
            if a05.is_family(t):
                fam = t.strip()
                if G.has_edge(esld, fam):
                    G[esld][fam]["weight"] += 1
                else:
                    G.add_edge(esld, fam, weight=1)
    for _, r in ab.iterrows():                     # thêm cả dịch vụ không có thẻ họ malware nào
        G.add_node(r["esld"])
    for n in G.nodes:
        is_svc = n in reports
        G.nodes[n]["kind"] = "service" if is_svc else "family"
        if is_svc:
            G.nodes[n]["category"] = a05.categorize(n)
            G.nodes[n]["reports"] = int(reports[n])

    fams = [n for n, d in G.nodes(data=True) if d["kind"] == "family"]
    keep_f = set(sorted(fams, key=lambda f: G.degree(f), reverse=True)[:MAX_FAMILIES])
    H = G.subgraph([n for n in G.nodes if G.nodes[n]["kind"] == "service" or n in keep_f]).copy()
    H.remove_nodes_from([n for n in list(H.nodes) if H.nodes[n]["kind"] == "service" and H.degree(n) == 0
                         and reports.get(n, 0) < 3])   # bỏ dịch vụ lẻ loi, ít báo cáo cho đỡ rối

    nx.write_graphml(G, f"{OUT}/map_network.graphml")

    pos = nx.spring_layout(H, k=1.6 / np.sqrt(max(H.number_of_nodes(), 1)), iterations=300, seed=SEED, weight=None)
    svc = [n for n in H.nodes if H.nodes[n]["kind"] == "service"]
    fam = [n for n in H.nodes if H.nodes[n]["kind"] == "family"]

    fig, ax = plt.subplots(figsize=(16, 10))
    nx.draw_networkx_edges(H, pos, ax=ax, edge_color="#ADB5BD", alpha=0.45, width=0.8)
    nx.draw_networkx_nodes(H, pos, nodelist=fam, ax=ax, node_color=FAM_COLOR, edgecolors="#868E96",
                           node_size=[60 + 60 * H.degree(n) for n in fam], linewidths=0.6)
    nx.draw_networkx_nodes(H, pos, nodelist=svc, ax=ax,
                           node_color=[CAT_COLORS.get(H.nodes[n]["category"], "#868E96") for n in svc],
                           node_size=[140 + 70 * np.sqrt(H.nodes[n]["reports"]) for n in svc],
                           edgecolors="white", linewidths=1.2)
    nx.draw_networkx_labels(H, pos, labels={n: n for n in svc}, ax=ax, font_size=9, font_weight="bold")
    top_fam = sorted(fam, key=lambda f: H.degree(f), reverse=True)[:12]
    nx.draw_networkx_labels(H, pos, labels={n: n for n in top_fam}, ax=ax, font_size=8, font_color="#495057")

    used = sorted({H.nodes[n]["category"] for n in svc})
    handles = [Line2D([0], [0], marker="o", color="w", markerfacecolor=CAT_COLORS.get(c, "#868E96"), markersize=11, label=c) for c in used]
    handles.append(Line2D([0], [0], marker="o", color="w", markerfacecolor=FAM_COLOR, markeredgecolor="#868E96", markersize=11, label="Họ malware (thẻ URLhaus)"))
    ax.legend(handles=handles, loc="lower left", fontsize=10, frameon=True)
    ax.set_title("Bản đồ dịch vụ Internet bị malware lạm dụng (URLhaus, 30 ngày)\n"
                 "Kích thước nút dịch vụ theo số báo cáo; cạnh = dịch vụ từng chứa URL của họ malware đó", fontsize=13)
    ax.axis("off")
    fig.tight_layout()
    fig.savefig(f"{OUT}/map_network.png", dpi=200)
    plt.close(fig)

    print(f"Bản đồ: {len(svc)} dịch vụ bị lạm dụng, {len(fam)} họ malware (top {MAX_FAMILIES}), {H.number_of_edges()} cạnh")
    print(f"Toàn bộ đồ thị (để mở bằng Gephi): {G.number_of_nodes()} nút, {G.number_of_edges()} cạnh")
    print(f"✅ Đã lưu {OUT}/map_network.png và map_network.graphml")