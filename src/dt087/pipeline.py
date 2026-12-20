"""Điều phối toàn bộ thí nghiệm. Mỗi bước là một phương thức; notebook và scripts/run_all.py gọi cùng một mã.

Thứ tự: ingest → tranco_vt → baseline_rq → temporal → graph → geo → model → report.
Mọi kết quả (bảng thô, hình, log, thời gian, manifest) ghi vào output/runs/<run_id>/.
"""
from __future__ import annotations

import shutil

import matplotlib.pyplot as plt
import networkx as nx
import numpy as np
import pandas as pd

from . import analysis, geo, graph, ingest, model, plots, report, temporal
from .config import Config, load_config
from .runlog import Run
from .tranco import load_tranco
from .virustotal import VTCache


class Pipeline:
    def __init__(self, cfg: Config | None = None, run_id: str | None = None, tag: str = "", show: bool = False):
        self.cfg = cfg or load_config()
        self.run = Run(self.cfg, run_id=run_id, tag=tag)
        self.log = self.run.log
        self.show = show
        self.R: dict = {}

    def _fig(self, fig):
        if self.show:
            plt.show()
        else:
            plt.close(fig)

    # ------------------------------------------------------------ Bước 2: dữ liệu
    def ingest(self):
        with self.run.stage("ingest"):
            if self.cfg["flags"]["fetch_urlhaus"]:
                ingest.fetch_recent_csv(self.cfg, self.log)
                self.run.count("urlhaus_downloads")
            urls, per_file = ingest.load_urls(self.cfg)
            for f in ingest.source_files(self.cfg):
                self.run.register_input(f"urlhaus/{f.name}", f)
            q = ingest.quality_report(urls, per_file)
            self.run.save_json(q, "02_data/quality_report.json")
            self.run.save_json(ingest.SCHEMA, "02_data/schema.json")
            self.R.update(urls=urls, quality=q, dom_urls=urls[urls["kind"] == "domain"].copy())
            self.log.info(f"{q['unique_urls']} URL duy nhất, {q['unique_eslds']} eSLD, {q['span_days']} ngày; "
                          f"loại {q['duplicates_removed']} bản trùng, {q['malformed_rows']} dòng lỗi")
        return self

    def tranco_vt(self):
        with self.run.stage("tranco_vt"):
            tr_path = self.cfg.path("tranco_csv")
            tranco = load_tranco(tr_path)
            self.run.register_input("tranco", tr_path)
            cache = VTCache(self.cfg)
            eslds = list(self.R["urls"]["esld"].dropna().unique())
            if self.cfg["flags"]["query_vt"]:
                # Ưu tiên tên miền trong Tranco (bài báo chỉ cần VT cho nhóm này), rồi tên miền có nhãn, rồi còn lại
                cnt = self.R["dom_urls"].groupby("esld").size().sort_values(ascending=False)
                in_tr = set(tranco["domain"])
                lp = self.cfg.path("labels_dev")
                labeled = set(pd.read_csv(lp)["esld"]) if lp.exists() else set()
                order = sorted(cnt.index, key=lambda e: (e not in in_tr, e not in labeled, -cnt[e]))
                cache.fill(order, self.cfg, self.run)
            cache.save()
            self.run.register_input("vt_cache", cache.path)
            for p in cache.legacy_files:
                self.run.register_input(f"vt_legacy/{p.name}", p)
            vt = analysis.vt_frame({k: v for k, v in cache.data.items() if k in set(eslds)})
            self.R.update(tranco=tranco, vt=vt, vt_cache=cache)
            self.log.info(f"VirusTotal: {len(vt)}/{len(eslds)} eSLD có dữ liệu, "
                          f"{int(vt['vt_full'].sum())} có đủ thuộc tính")
            # Độ ổn định theo thời gian: so lần tra đầu (vt_progress) với lần tra đầy đủ sau đó
            legacy = [p for p in cache.legacy_files if p.name == "vt_progress.json"]
            if legacy:
                import json
                old = json.loads(legacy[0].read_text(encoding="utf-8")).get("done", {})
                full = [p for p in cache.legacy_files if p.name == "vt_full.json"]
                new = json.loads(full[0].read_text(encoding="utf-8")) if full else {}
                drift = analysis.vt_drift(old, new, set(tranco["domain"]), self.cfg["analysis"]["abuse_threshold"])
                self.run.save_csv(drift, "03_baseline/vt_drift.csv")
                self.R["vt_drift"] = drift
        return self

    # ------------------------------------------------------------ Bước 5: baseline + RQ1–RQ3
    def baseline_rq(self):
        a = self.cfg["analysis"]
        with self.run.stage("baseline_rq"):
            dt = analysis.domain_table(self.R["urls"], self.R["tranco"], self.R["vt"], a["abuse_threshold"])
            abused = set(dt.loc[dt["nhom"] == analysis.GROUP_ABUSED, "esld"])
            groups = analysis.url_groups(self.R["urls"], abused)
            rq1 = analysis.rq1_summary(dt, self.R["urls"], groups)
            sens = analysis.sensitivity(dt, a["sensitivity"])
            comp, tests = analysis.rq2(dt)
            boot = analysis.bootstrap(dt, a["bootstrap_seeds"], a["n_boot"])
            rq3 = analysis.rq3_categories(dt, self.R["dom_urls"])
            out = self.run
            out.save_csv(dt.drop(columns=["categories"], errors="ignore"), "03_baseline/domains_table.csv")
            out.save_json(rq1, "03_baseline/rq1_summary.json")
            out.save_csv(sens, "03_baseline/rq1_threshold_sensitivity.csv")
            out.save_csv(comp, "03_baseline/rq2_comparison.csv", index=True)
            out.save_csv(tests, "03_baseline/rq2_mannwhitney.csv")
            out.save_csv(boot, "03_baseline/rq2_bootstrap_ci.csv")
            out.save_csv(rq3["table"], "03_baseline/rq3_service_categories.csv", index=True)
            out.save_csv(rq3["unclassified"], "03_baseline/rq3_unclassified.csv")
            out.save_json({k: v for k, v in rq3.items() if k not in ("table", "unclassified")},
                          "03_baseline/rq3_coverage.json")
            self._fig(plots.overview(rq1, dt, sens, a["abuse_threshold"], out.path("figures/rq1_rq2_overview.png")))
            rob = self._robustness(dt, a)
            out.save_csv(rob, "03_baseline/robustness_campaign.csv")
            self.R.update(dt=dt, abused=abused, groups=groups, rq1=rq1, sens=sens, rq2_comp=comp, rq2_tests=tests,
                          boot=boot, rq3=rq3, robustness=rob)
            self.log.info(f"RQ1: {rq1['n_abused']} eSLD bị lạm dụng ({rq1['abused_share_eslds_%']}%), "
                          f"{rq1['abused_share_reports_%']}% số báo cáo")
        return self

    def _robustness(self, dt, a):
        """Các chỉ số RQ1–RQ2 tính lại khi bỏ đợt lạm dụng lớn nhất, để kết luận không chỉ do một chiến dịch."""
        urls, thr = self.R["urls"], a["abuse_threshold"]
        camp = set(a.get("campaign_eslds") or [])
        top_rep = urls["reporter"].value_counts()
        top_rep = top_rep.index[0] if len(top_rep) else None
        variants = [("Toàn bộ dữ liệu", urls)]
        if camp:
            variants.append(("Bỏ " + ", ".join(sorted(camp)), urls[~urls["esld"].isin(camp)]))
        if top_rep is not None:
            variants.append((f"Bỏ người báo cáo nhiều nhất ({top_rep})", urls[urls["reporter"] != top_rep]))
        rows = []
        for name, u in variants:
            d = analysis.domain_table(u, self.R["tranco"], self.R["vt"], thr)
            ab = d["nhom"] == analysis.GROUP_ABUSED
            rows.append({"bien_the": name, "so_url": len(u), "so_eSLD": len(d), "so_bi_lam_dung": int(ab.sum()),
                         "ty_le_eSLD_%": round(100 * ab.mean(), 2) if len(d) else None,
                         "ty_le_bao_cao_%": round(100 * d.loc[ab, "reports"].sum() / max(d["reports"].sum(), 1), 2),
                         "bao_cao_trung_vi_bi_lam_dung": d.loc[ab, "reports"].median(),
                         "bao_cao_trung_vi_tat_ca": d["reports"].median(),
                         "thoi_gian_trung_vi_bi_lam_dung": round(d.loc[ab, "period_days"].median(), 2),
                         "thoi_gian_trung_vi_tat_ca": round(d["period_days"].median(), 2),
                         "chi_1_ben_bao_cao_%": round(100 * (d["reporters"] == 1).mean(), 1),
                         "online_url_bi_lam_dung_%": round(100 * u.loc[u["esld"].isin(set(d.loc[ab, "esld"])),
                                                                      "is_online"].mean(), 1),
                         "online_url_ten_mien_khac_%": round(100 * u.loc[u["kind"].eq("domain")
                                                                        & ~u["esld"].isin(set(d.loc[ab, "esld"])),
                                                                        "is_online"].mean(), 1)})
        return pd.DataFrame(rows)

    def paper_compare(self):
        from . import paper_compare as pc
        with self.run.stage("paper_compare"):
            dt, du, out = self.R["dt"], self.R["dom_urls"], self.run
            sub = pc.subdomain_counts(du)
            t2, t3 = pc.table2_top_reports(dt), pc.table3_top_subdomains(dt, sub)
            comp, ov = pc.share_comparison(dt, sub), pc.overlap_table2(dt)
            prob, cnt = pc.heatmap_abuse_prob(dt)
            wk = pc.weekly_top(du, self.R["abused"])
            out.save_csv(t2, "03_baseline/paper_table2_top_reports.csv")
            out.save_csv(t3, "03_baseline/paper_table3_top_subdomains.csv")
            out.save_csv(comp, "03_baseline/paper_share_comparison.csv")
            out.save_csv(ov, "03_baseline/paper_table2_overlap.csv")
            out.save_csv(prob.round(1), "03_baseline/paper_fig4_abuse_prob.csv", index=True)
            self._fig(pc.plot_table2(t2, out.path("figures/paper_table2_top_reports.png")))
            self._fig(pc.plot_table3(t3, out.path("figures/paper_table3_top_subdomains.png")))
            self._fig(pc.plot_shares(comp, out.path("figures/paper_share_comparison.png")))
            self._fig(pc.plot_cdf_period(dt, out.path("figures/paper_fig3_cdf_period.png")))
            self._fig(pc.plot_heatmap(prob, cnt, out.path("figures/paper_fig4_heatmap.png")))
            if len(wk):
                out.save_csv(wk, "03_baseline/paper_fig2_weekly_top.csv", index=True)
                self._fig(pc.plot_weekly(wk, out.path("figures/paper_fig2_weekly_top.png")))
            self.R.update(paper_t2=t2, paper_t3=t3, paper_comp=comp, paper_overlap=ov, paper_prob=prob,
                          paper_weekly=wk)
        return self
    
    # ------------------------------------------------------------ phân tích thời gian
    def temporal(self):
        with self.run.stage("temporal"):
            daily = temporal.daily_counts(self.R["urls"], self.R["groups"], self.cfg["analysis"]["trim_partial_days"])
            trends = temporal.trend_tests(daily)
            rq4, curves, test, t_end = temporal.rq4_survival(self.R["urls"], self.R["groups"])
            self.run.save_csv(daily, "04_temporal/daily_counts.csv", index=True)
            self.run.save_csv(trends, "04_temporal/trend_tests.csv")
            self.run.save_csv(rq4, "04_temporal/rq4_survival.csv")
            self.run.save_json({"logrank": test, "export_time_estimate": str(t_end)}, "04_temporal/rq4_logrank.json")
            self._fig(plots.rq3_trend(self.R["rq3"]["table"], daily, self.run.path("figures/rq3_and_trend.png")))
            counts = self.R["groups"][self.R["urls"]["url_status"].notna()].value_counts().to_dict()
            self._fig(plots.survival(curves, counts, self.run.path("figures/rq4_survival.png")))
            self.R.update(daily=daily, trends=trends, rq4=rq4, rq4_test=test)
        return self

    # ------------------------------------------------------------ đồ thị và bản đồ
    def graph(self):
        g = self.cfg["graph"]
        with self.run.stage("graph"):
            G = graph.build_graph(self.R["dom_urls"])
            cen = graph.centrality(G, self.R["abused"])
            self.run.save_csv(cen["esld"], "05_graph/centrality_esld.csv")
            self.run.save_csv(cen["family"], "05_graph/centrality_family.csv")
            self.run.save_csv(cen["tests"], "05_graph/centrality_tests.csv")
            self.run.save_json(cen["summary"], "05_graph/graph_summary.json")
            ab = self.R["dt"][self.R["dt"]["nhom"] == analysis.GROUP_ABUSED]
            M, H, pos, left_out = graph.service_map(self.R["dom_urls"], dict(zip(ab["esld"], ab["reports"])),
                                                    g["max_families"], g["layout_seed"])
            nx.write_graphml(M, self.run.path("05_graph/map_network.graphml"))
            if H.number_of_nodes():
                self._fig(graph.draw_static(H, pos, self.run.path("figures/map_network.png"), g["map_labels"]))
                fig = graph.draw_interactive(H, pos, self.run.path("figures/map_network_interactive.html"))
                if self.show:
                    fig.show(config={"scrollZoom": True})
            self.R.update(G=G, centrality=cen, map_H=H, map_left_out=left_out)
        return self

    def geo(self):
        with self.run.stage("geo"):
            p = self.cfg.path("geo_db")
            res = geo.ip_countries(self.R["urls"], p)
            if res is None:
                self.log.info("Bỏ qua geolocation: chưa có file DB-IP Country Lite (xem README).")
            else:
                self.run.register_input("geo_db", p)
                self.run.save_csv(res, "05_graph/ip_countries.csv")
            self.R["geo"] = res
        return self

    # ------------------------------------------------------------ Bước 6–7: cải tiến
    def _dev_labels_path(self):
        p = self.cfg.path("labels_dev")
        if not p.exists():
            legacy = self.cfg.path("labels_dev_legacy")
            if legacy.exists():
                p.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(legacy, p)
                self.log.info(f"Đã chép nhãn cũ {legacy.name} sang {p.relative_to(self.cfg.root)}")
        return p

    def model(self):
        m = self.cfg["model"]
        thr = self.cfg["analysis"]["abuse_threshold"]
        model.RF_TREES = int(m.get("rf_trees", 300))
        with self.run.stage("model_features"):
            ref = self.R["urls"]["ts"].max()
            F = model.build_features(self.R["dt"], self.R["dom_urls"], ref)
            self.run.save_csv(F[["esld", "has_vt_full", *model.FEATURES]], "06_model/features.csv")
            lp = self._dev_labels_path()
            if not lp.exists():
                self.log.info("Chưa có tập nhãn phát triển: bỏ qua phần mô hình.")
                self.R["F"] = F
                return self
            self.run.register_input("labels_dev", lp)
            lab, info = model.load_labels(lp, set(F["esld"]))
            D = model.labeled_set(F, lab)
            hp0 = self.cfg.path("labels_holdout")
            if hp0.exists():
                hl0, _ = model.load_labels(hp0)
                overlap = set(hl0["esld"]) & set(lab["esld"])
                if overlap:
                    raise ValueError(f"Rò rỉ: {len(overlap)} tên miền nằm ở cả tập phát triển và holdout, "
                                     f"ví dụ {sorted(overlap)[:3]}")
            info.update(used_for_training=len(D), used_positive=int(D["label"].sum()))
            self.run.save_json(info, "06_model/labels_info.json")
            if len(D) < 30 or D["label"].sum() < 8 or (len(D) - D["label"].sum()) < 8:
                self.log.info(f"Tập nhãn quá nhỏ ({info}): cần ≥ 30 nhãn, mỗi lớp ≥ 8.")
                self.R.update(F=F, labels_info=info)
                return self
            grp = model.similarity_groups(list(D["esld"]), m["group_similarity"])
            n_groups = len(set(grp.values()))
            self.run.save_csv(pd.DataFrame({"esld": list(grp), "nhom_tuong_tu": list(grp.values())}),
                              "06_model/similarity_groups.csv")
            self.log.info(f"Tập nhãn: {len(D)} tên miền ({int(D['label'].sum())} lớp 1), {n_groups} nhóm tương tự")
        raws, pools = [], []
        for scheme in ("stratified", "group"):
            with self.run.stage(f"model_cv_{scheme}"):
                r_, p_ = model.evaluate_cv(D, m["candidates"], scheme, m["n_splits"], m["n_repeats"], m["cv_seed"],
                                           thr, model.FEATURES, m["group_similarity"], return_pooled=True)
                raws.append(r_); pools.append(p_)
        raw, pooled = pd.concat(raws, ignore_index=True), pd.concat(pools, ignore_index=True)
        summ, comps = model.summarize(raw)
        pooled_summ = (pooled.groupby(["scheme", "model"], sort=False)[["precision", "recall", "f1"]]
                       .agg(["mean", "std"]).round(4))
        pooled_summ.columns = [f"{a}_{b}" for a, b in pooled_summ.columns]
        self.run.save_csv(raw, "06_model/cv_raw_results.csv")
        self.run.save_csv(pooled, "06_model/cv_pooled_by_repeat.csv")
        self.run.save_csv(pooled_summ, "06_model/cv_pooled_summary.csv", index=True)
        self.run.save_csv(summ, "06_model/cv_summary.csv")
        self.run.save_csv(comps, "06_model/cv_paired_tests.csv")
        self._fig(plots.model_comparison(raw, "group", self.run.path("figures/model_comparison_group.png")))
        self._fig(plots.model_bars(summ, "group", self.run.path("figures/model_bars_group.png")))
        with self.run.stage("model_ablation"):
            abl = model.ablation(D, m["primary"], m["n_splits"], max(5, m["n_repeats"] // 2), m["cv_seed"], thr,
                                 m["group_similarity"])
            self.run.save_csv(abl, "06_model/ablation.csv")
        with self.run.stage("model_errors_final"):
            errs, cm = model.oof_errors(D, m["primary"], m["n_splits"], m["cv_seed"], thr, m["group_similarity"])
            self.run.save_csv(errs, "06_model/error_analysis.csv")
            self._fig(plots.confusion_heatmap(cm, self.run.path("figures/confusion_matrix.png")))
            est = model.fit_final(D, m["primary"], m["cv_seed"])
            coef = model.coefficients(est)
            if coef is not None:
                self.run.save_csv(coef.rename("he_so").to_frame(), "06_model/coefficients.csv", index=True)
                self._fig(plots.coef_plot(coef, self.run.path("figures/model_coefficients.png")))
            allv = F[F["has_vt_full"] == 1].copy()
            allv["du_doan"] = est.predict(allv[model.FEATURES].to_numpy(dtype=float))
            allv["baseline"] = analysis.paper_rule(allv["in_tranco"], allv["vt_found"], allv["det"], thr).astype(int)
            allv["co_nhan"] = allv["esld"].isin(set(D["esld"]))
            self.run.save_csv(allv[["esld", "in_tranco", "det", "baseline", "du_doan", "co_nhan"]],
                              "06_model/predictions_all.csv")
            apply = {"n_domains": len(allv), "baseline_positive": int(allv["baseline"].sum()),
                     "model_positive": int(allv["du_doan"].sum()),
                     "model_positive_outside_tranco": int(((allv["du_doan"] == 1) & (allv["in_tranco"] == 0)).sum()),
                     "confusion_matrix_oof_group": cm.tolist()}
            self.run.save_json(apply, "06_model/apply_all.json")
        with self.run.stage("model_holdout"):
            hp = self.cfg.path("labels_holdout")
            holdout = None
            if hp.exists():
                hlab, hinfo = model.load_labels(hp, set(F["esld"]))
                overlap = set(hlab["esld"]) & set(D["esld"])
                if overlap:
                    raise ValueError(f"Rò rỉ: {len(overlap)} tên miền nằm ở cả tập phát triển và holdout")
                H = model.labeled_set(F, hlab)
                if len(H) >= 10:
                    holdout = model.evaluate_holdout(D, H, m["primary"], m["cv_seed"], thr,
                                                     hp.with_name("holdout_evaluation_log.json"), m)
                    self.run.save_json(holdout, "06_model/holdout_result.json")
                    if holdout.get("warning"):
                        self.log.info("CẢNH BÁO: " + holdout["warning"])
            else:
                full90 = ingest.data_mode(self.cfg) == "full90"
                since = pd.Timestamp(m["holdout_new_since"], tz="UTC") if full90 and m.get("holdout_new_since") else None
                tpl = model.holdout_template(F, lab, m["holdout_size"], m["holdout_seed"], since)
                tp = hp.with_name("labels_holdout_TEMPLATE_full90.csv" if full90 else "labels_holdout_TEMPLATE.csv")
                if full90 or not tp.exists():   # full90: cập nhật lại mỗi lần chạy vì VirusTotal được tra dần
                    tpl.to_csv(tp, index=False, encoding="utf-8-sig")
                self.log.info(f"Chưa có holdout. Đã tạo mẫu {tp.name} ({len(tpl)} tên miền chưa gán nhãn): "
                              "gán nhãn rồi đổi tên thành labels_holdout.csv.")
        self.R.update(F=F, D=D, labels_info=info, cv_raw=raw, cv_pooled=pooled, cv_pooled_summary=pooled_summ,
                      cv_summary=summ, cv_tests=comps, ablation=abl,
                      errors=errs, confusion=cm, coef=coef, apply=apply, holdout=holdout)
        return self

    # ------------------------------------------------------------ Bước 7–8: tổng hợp
    def report(self):
        with self.run.stage("report"):
            mp = report.paper_mapping(self.R["rq1"], self.R["rq2_comp"], self.R["rq2_tests"], self.R["boot"],
                                      self.R["rq3"], self.R["rq4"])
            self.run.save_csv(mp, "07_report/paper_mapping.csv")
            self.R["mapping"] = mp
            q, rq1 = self.R["quality"], self.R["rq1"]
            coverage = {"URL có tên miền (không phải IP) %": round(q["host_kind_%"].get("domain", 0), 2),
                        "eSLD nằm trong Tranco %": round(100 * rq1["n_in_tranco"] / max(rq1["n_eslds"], 1), 2),
                        "eSLD có dữ liệu VirusTotal %": round(100 * rq1["n_vt_has"] / max(rq1["n_eslds"], 1), 2),
                        "Phân loại dịch vụ v2, nhóm bị lạm dụng (eSLD %)": self.R["rq3"]["coverage_v2"]["eSLD_%"],
                        "Phân loại dịch vụ v2, mọi eSLD %": self.R["rq3"]["coverage_v2_all_eslds_%"]}
            if "labels_info" in self.R:
                coverage["eSLD có nhãn %"] = round(100 * self.R["labels_info"].get("used_for_training", 0)
                                                   / max(rq1["n_eslds"], 1), 2)
            self.run.save_json(coverage, "07_report/coverage.json")
            self.R["coverage"] = coverage
            if "cv_summary" in self.R:
                sc = report.success_criteria(self.R["rq2_tests"], self.R["cv_tests"], self.R["cv_summary"],
                                             self.cfg["model"]["primary"], self.cfg["model"]["min_precision"],
                                             self.R.get("holdout"))
                self.run.save_csv(sc, "07_report/success_criteria.csv")
                self.R["success"] = sc
        self.run.write_manifest()
        self.log.info(f"Xong. Kết quả trong {self.run.dir}")
        return self

    def run_all(self):
        return self.ingest().tranco_vt().baseline_rq().paper_compare().temporal().graph().geo().model().report()
