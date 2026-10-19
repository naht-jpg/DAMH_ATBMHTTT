"""Đồ thị hai phía eSLD – họ malware (thẻ URLhaus): độ trung tâm và bản đồ dịch vụ bị lạm dụng."""
from __future__ import annotations

import networkx as nx
import numpy as np
import pandas as pd
from scipy.stats import mannwhitneyu

from .categories import OTHER, categorize

GENERIC_TAGS = {"exe", "elf", "dll", "32-bit", "64-bit", "zip", "rar", "7z", "sh", "bat", "ps1", "vbs", "js", "hta", "doc",
    "docx", "xls", "xlsx", "msi", "apk", "jar", "iso", "img", "lnk", "pdf", "txt", "html", "php", "arm", "arm4", "arm5", "arm6",
    "arm7", "aarch64", "mips", "mipsel", "x86", "x86-64", "x86_64", "i686", "powerpc", "ppc", "sparc", "m68k", "sh4", "ascii",
    "encrypted", "opendir", "payload", "malware", "botnet", "c2", "dropper", "loader", "stealer", "rat", "trojan", "ua-wget",
    "none", "geofenced", "ip-check", "github", "discord", "cloudflare", "macro", "script", "zip-encrypted"}

CAT_COLORS = {"Cloud / CDN / lưu trữ đối tượng": "#1F4FD8", "Chia sẻ tệp": "#E8590C", "Kho mã nguồn": "#2B8A3E",
              "DNS động / tunnel": "#9C36B5", "Hosting web / tạo website": "#C2255C", "Rút gọn URL": "#0B7285",
              "Nhắn tin / mạng xã hội": "#B08900", "Công cụ dành cho nhà phát triển / truy cập từ xa": "#00A3D9",
              OTHER: "#868E96"}
FAM_COLOR = "#CED4DA"


def is_family(tag: str) -> bool:
    t = tag.strip().lower()
    return bool(t) and t not in GENERIC_TAGS and not t.startswith(("dropped-by-", "ua-", "geo-"))


def build_graph(dom_urls: pd.DataFrame) -> nx.Graph:
    G = nx.Graph()
    for esld, tags in zip(dom_urls["esld"], dom_urls["tags"]):
        for t in tags:
            if is_family(t):
                fam = "fam:" + t.strip()
                if G.has_edge(esld, fam):
                    G[esld][fam]["weight"] += 1
                else:
                    G.add_node(esld, kind="esld"); G.add_node(fam, kind="family")
                    G.add_edge(esld, fam, weight=1)
    return G


def centrality(G: nx.Graph, abused: set) -> dict:
    if not G.number_of_edges():
        return {"esld": pd.DataFrame(), "family": pd.DataFrame(), "tests": pd.DataFrame(), "summary": {}}
    n = G.number_of_nodes()
    btw = nx.betweenness_centrality(G, k=None if n <= 1500 else 500, seed=0)
    deg_c = nx.degree_centrality(G)
    comp = {v: i for i, c in enumerate(sorted(nx.connected_components(G), key=len, reverse=True)) for v in c}
    rows = []
    for v, d in G.nodes(data=True):
        rows.append({"node": v.removeprefix("fam:"), "kind": d["kind"], "degree": G.degree(v),
                     "weighted_degree": G.degree(v, weight="weight"), "degree_centrality": round(deg_c[v], 5),
                     "betweenness": round(btw[v], 5), "component": comp[v]})
    df = pd.DataFrame(rows)
    es = df[df["kind"] == "esld"].copy()
    es["nhom"] = np.where(es["node"].isin(abused), "bi_lam_dung", "ten_mien_khac")
    es["dich_vu"] = es["node"].map(categorize)
    es = es.sort_values(["betweenness", "degree"], ascending=False)
    fam = df[df["kind"] == "family"].sort_values(["degree", "betweenness"], ascending=False)
    tests = []
    for col in ("degree", "betweenness"):
        a, o = es.loc[es["nhom"] == "bi_lam_dung", col], es.loc[es["nhom"] == "ten_mien_khac", col]
        if len(a) and len(o):
            u, p = mannwhitneyu(a, o, alternative="two-sided")
            tests.append({"chi_so": col, "trung_vi_bi_lam_dung": a.median(), "trung_vi_khac": o.median(),
                          "p_value": float(p), "rank_biserial": round(2 * u / (len(a) * len(o)) - 1, 3)})
    top10 = es.head(10)
    summary = {"n_esld_nodes": len(es), "n_family_nodes": len(fam), "n_edges": G.number_of_edges(),
               "n_components": len(set(comp.values())),
               "largest_component_share_%": round(float(100 * max(pd.Series(comp).value_counts()) / n), 1),
               "abused_share_of_top10_betweenness_%": round(float(100 * (top10["nhom"] == "bi_lam_dung").mean()), 1),
               "abused_share_of_all_esld_nodes_%": round(float(100 * (es["nhom"] == "bi_lam_dung").mean()), 1)}
    return {"esld": es, "family": fam, "tests": pd.DataFrame(tests), "summary": summary}


def service_map(dom_urls: pd.DataFrame, abused_reports: dict, max_families: int, seed: int):
    """Đồ thị chỉ gồm dịch vụ bị lạm dụng và các họ malware nối với chúng, kèm bố cục để vẽ."""
    M = nx.Graph()
    for esld, tags in zip(dom_urls["esld"], dom_urls["tags"]):
        if esld in abused_reports:
            for t in tags:
                if is_family(t):
                    fam = t.strip()
                    if M.has_edge(esld, fam):
                        M[esld][fam]["weight"] += 1
                    else:
                        M.add_edge(esld, fam, weight=1)
    for e in abused_reports:
        M.add_node(e)
    for v in M.nodes:
        if v in abused_reports:
            M.nodes[v].update(kind="service", category=categorize(v), reports=int(abused_reports[v]))
        else:
            M.nodes[v]["kind"] = "family"
    fams = [v for v, d in M.nodes(data=True) if d["kind"] == "family"]
    keep = set(sorted(fams, key=lambda v: (-M.degree(v), v))[:max_families])
    H = M.subgraph([v for v in M.nodes if M.nodes[v]["kind"] == "service" or v in keep]).copy()
    comps = sorted(nx.connected_components(H), key=lambda c: (-len(c), sorted(c)[0]))
    left_out = sorted(v for c in comps[1:] for v in c if H.nodes[v]["kind"] == "service")
    H = H.subgraph(comps[0] if comps else set()).copy()
    # spring layout có seed cố định: trải đều hơn kamada_kawai khi có nút ít cạnh (ví dụ google.com)
    n = H.number_of_nodes()
    pos = (nx.spring_layout(H, k=0.9 / np.sqrt(n), iterations=500, seed=seed) if n > 1
           else {v: (0.0, 0.0) for v in H})
    return M, H, pos, left_out


def draw_static(H, pos, path, n_labels: int = 30):
    import matplotlib.pyplot as plt
    from matplotlib.lines import Line2D
    svc = [v for v in H.nodes if H.nodes[v]["kind"] == "service"]
    fam = [v for v in H.nodes if H.nodes[v]["kind"] == "family"]
    labels = sorted(svc, key=lambda v: -H.nodes[v]["reports"])[:n_labels]
    fig, ax = plt.subplots(figsize=(16, 11))
    nx.draw_networkx_edges(H, pos, ax=ax, edge_color="#ADB5BD", alpha=0.45, width=0.8)
    nx.draw_networkx_nodes(H, pos, nodelist=fam, ax=ax, node_color=FAM_COLOR, edgecolors="#868E96",
                           node_size=[50 + 40 * H.degree(v) for v in fam], linewidths=0.6)
    nx.draw_networkx_nodes(H, pos, nodelist=svc, ax=ax,
                           node_color=[CAT_COLORS.get(H.nodes[v]["category"], "#868E96") for v in svc],
                           node_size=[120 + 60 * np.sqrt(H.nodes[v]["reports"]) for v in svc],
                           edgecolors="white", linewidths=1.2)
    nx.draw_networkx_labels(H, pos, labels={v: v for v in labels}, ax=ax, font_size=9, font_weight="bold",
                            bbox=dict(facecolor="white", edgecolor="none", alpha=0.7, pad=0.6))
    nx.draw_networkx_labels(H, pos, labels={v: v for v in sorted(fam, key=lambda v: -H.degree(v))[:10]},
                            ax=ax, font_size=8, font_color="#495057")
    handles = [Line2D([0], [0], marker="o", color="w", markerfacecolor=CAT_COLORS.get(c, "#868E96"), markersize=11, label=c)
               for c in sorted({H.nodes[v]["category"] for v in svc})]
    handles.append(Line2D([0], [0], marker="o", color="w", markerfacecolor=FAM_COLOR, markeredgecolor="#868E96",
                          markersize=11, label="Họ malware (thẻ URLhaus)"))
    ax.legend(handles=handles, loc="lower left", fontsize=11, framealpha=0.9)
    ax.set_title("Bản đồ dịch vụ Internet bị malware lạm dụng (URLhaus)\n"
                 f"Nhãn: {len(labels)} dịch vụ có nhiều báo cáo nhất; nút xám = họ malware", fontsize=13)
    ax.axis("off")
    fig.tight_layout()
    fig.savefig(path, dpi=200, bbox_inches="tight")
    return fig


def draw_interactive(H, pos, path):
    import plotly.graph_objects as go
    svc = [v for v in H.nodes if H.nodes[v]["kind"] == "service"]
    fam = [v for v in H.nodes if H.nodes[v]["kind"] == "family"]
    ex, ey = [], []
    for a, b in H.edges():
        ex += [pos[a][0], pos[b][0], None]; ey += [pos[a][1], pos[b][1], None]
    traces = [go.Scatter(x=ex, y=ey, mode="lines", line=dict(color="#ADB5BD", width=0.7), hoverinfo="skip", showlegend=False)]
    topf = set(sorted(fam, key=lambda v: -H.degree(v))[:10])
    traces.append(go.Scatter(x=[pos[v][0] for v in fam], y=[pos[v][1] for v in fam], mode="markers+text",
                             text=[v if v in topf else "" for v in fam], textposition="top center",
                             textfont=dict(size=9, color="#495057"),
                             marker=dict(size=[6 + 2 * H.degree(v) for v in fam], color=FAM_COLOR,
                                         line=dict(color="#868E96", width=1)),
                             hovertext=[f"Họ malware: {v}<br>Số dịch vụ nối tới: {H.degree(v)}" for v in fam],
                             hoverinfo="text", name="Họ malware (thẻ URLhaus)"))
    for c in sorted({H.nodes[v]["category"] for v in svc}):
        nodes = [v for v in svc if H.nodes[v]["category"] == c]
        traces.append(go.Scatter(x=[pos[v][0] for v in nodes], y=[pos[v][1] for v in nodes], mode="markers+text",
                                 text=nodes, textposition="top center", textfont=dict(size=11),
                                 marker=dict(size=[10 + 3 * np.sqrt(H.nodes[v]["reports"]) for v in nodes],
                                             color=CAT_COLORS.get(c, "#868E96"), line=dict(color="white", width=1)),
                                 hovertext=[f"<b>{v}</b><br>{c}<br>Số báo cáo: {H.nodes[v]['reports']}"
                                            f"<br>Số họ malware: {H.degree(v)}" for v in nodes],
                                 hoverinfo="text", name=c))
    fig = go.Figure(traces)
    fig.update_layout(title="Bản đồ dịch vụ Internet bị malware lạm dụng (tương tác)", height=800, plot_bgcolor="white",
                      xaxis=dict(visible=False), yaxis=dict(visible=False, scaleanchor="x"), dragmode="pan",
                      legend=dict(itemsizing="constant"), margin=dict(l=10, r=10, t=50, b=10))
    fig.write_html(path, include_plotlyjs=True, config={"scrollZoom": True})
    return fig
