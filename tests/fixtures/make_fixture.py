"""Tạo một dự án DT087 thu nhỏ với DỮ LIỆU GIẢ để kiểm thử (không phải dữ liệu thật, không có URL thật).

Tên miền giả đều chứa "fx" (hư cấu); tên dịch vụ phổ biến chỉ dùng làm chuỗi; không truy cập mạng.

    python tests/fixtures/make_fixture.py <thư_mục_đích>
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import yaml

SERVICES = ["dropbox.com", "github.com", "githubusercontent.com", "workers.dev", "pages.dev", "mediafire.com",
            "discordapp.com", "amazonaws.com", "duckdns.org", "bit.ly", "gofile.io", "catbox.moe", "r2.dev",
            "vercel.app", "googleapis.com", "pixeldrain.com", "gitlab.com", "jsdelivr.net"]
COMPROMISED = ["harbourlinen-fx.de", "greenvalleydental-fx.cl", "orbitplumbing-fx.co.uk", "lumacafe-fx.mx",
               "norderhaus-fx.ae", "petrafloral-fx.org", "kitecycles-fx.com.au", "solarisprint-fx.co.za",
               "maplestudio-fx.ie", "vinyasayoga-fx.in"]          # "trang hợp pháp bị xâm nhập" (ngoài Tranco)
_R = np.random.default_rng(7)
ATTACKER = ([f"{v}fx.win" for v in ["acitvated", "activatd", "actvated", "activatedd", "acivated"]]
            + [f"brightrose{c}fx.blog" for c in "abcdef"] + [f"0rder-verify{i}fx.com" for i in range(6)]
            + [f"update-player{i}fx.top" for i in range(6)]
            + ["".join(_R.choice(list("bcdfghjklmnpqrstvwxz"), 9)) + "fx.site" for _ in range(10)])
FAMILIES = ["Mozi", "AsyncRAT", "Lumma", "XWorm", "RedLine", "Remcos", "Vidar", "QuasarRAT", "AgentTesla", "Mirai"]


def make_project(dest: Path, seed: int = 0, n_ip: int = 300) -> Path:
    rng = np.random.default_rng(seed)
    dest = Path(dest)
    for d in ["data/urlhaus_snapshots", "data/urlhaus_raw", "data/labels", "data/tranco/top", "output"]:
        (dest / d).mkdir(parents=True, exist_ok=True)
    t0 = pd.Timestamp("2026-09-01T00:00:00Z")
    rows = []

    def add(host, n, fam_pool, online_p, life_days):
        for _ in range(n):
            ts = t0 + pd.Timedelta(seconds=int(rng.integers(0, 30 * 86400)))
            online = rng.random() < online_p
            life = rng.exponential(life_days)
            lo = None if (not online and rng.random() < 0.15) else min(ts + pd.Timedelta(days=life), t0 + pd.Timedelta(days=30))
            fams = list(rng.choice(fam_pool, size=int(rng.integers(1, 3)), replace=False))
            path = f"/f{int(rng.integers(0, 1e6))}/{rng.choice(['a.exe', 'b.sh', 'c.zip', 'mozi.m'])}"
            rows.append({"id": len(rows) + 1, "dateadded": ts.strftime("%Y-%m-%d %H:%M:%S"),
                         "url": f"http://{host}{path}", "url_status": "online" if online else "offline",
                         "last_online": lo.strftime("%Y-%m-%d %H:%M:%S") if lo is not None else "",
                         "threat": "malware_download", "tags": ",".join(fams + ["exe"]),
                         "urlhaus_link": f"https://urlhaus.invalid/url/{len(rows) + 1}/",
                         "reporter": f"rep{int(rng.integers(0, 8))}"})
    for s in SERVICES:
        add(f"u{int(rng.integers(0, 99))}.{s}", int(rng.integers(3, 25)), FAMILIES, 0.2, 3.0)
    for s in COMPROMISED:
        add(f"www.{s}", int(rng.integers(1, 5)), FAMILIES[:6], 0.15, 2.0)
    for s in ATTACKER:
        add(s, int(rng.integers(1, 4)), FAMILIES[3:], 0.1, 0.8)
    for _ in range(n_ip):
        ip = f"10.{rng.integers(0, 255)}.{rng.integers(0, 255)}.{rng.integers(1, 254)}"
        add(f"{ip}:{rng.choice([80, 8080])}", 1, ["Mozi", "Mirai"], 0.08, 1.0)
    df = pd.DataFrame(rows)
    # CSV gốc: có dòng chú thích, một dòng lỗi và một bản trùng để kiểm tra ingest
    header = "# URLhaus fixture (dữ liệu giả)\n# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n"
    body = df.to_csv(index=False, header=False, quoting=1)
    body += '"999999","2026-09-10 00:00:00","http://broken.test/x"\n'                 # dòng thiếu cột
    body += df.iloc[[0]].to_csv(index=False, header=False, quoting=1)               # bản trùng
    (dest / "data/urlhaus_raw/recent_20261001_000000.csv").write_text(header + body, encoding="utf-8")
    # snapshot JSON cũ (một phần dữ liệu) để kiểm tra việc gộp nguồn
    old = df.sample(40, random_state=seed)
    snap = {"query_status": "ok", "urls": [{"url": r.url, "date_added": r.dateadded, "url_status": r.url_status,
                                            "last_online": r.last_online or None, "threat": r.threat,
                                            "tags": r.tags.split(","), "reporter": r.reporter} for r in old.itertuples()]}
    (dest / "data/urlhaus_snapshots/snapshot_20260920_000000.json").write_text(json.dumps(snap), encoding="utf-8")
    # Tranco: dịch vụ phổ biến + vài tên khác
    top = [(i + 1, s) for i, s in enumerate(SERVICES)] + [(1000 + i, f"filler{i}-fx.com") for i in range(50)]
    pd.DataFrame(top).to_csv(dest / "data/tranco/top/top-1m.csv", header=False, index=False)
    # VirusTotal (cache đầy đủ): dịch vụ ít phát hiện + lâu năm, kẻ tấn công nhiều phát hiện + mới
    ref = t0.timestamp()
    vt = {}
    for s in SERVICES:
        det = int(rng.choice([0, 0, 1, 2, 5, 8]))          # vài dịch vụ bị đánh dấu nhiều (baseline bỏ sót)
        vt[s] = {"found": True, "malicious": det, "suspicious": 0, "harmless": 60, "reputation": int(rng.integers(-5, 50)),
                 "n_categories": 3, "categories": "file sharing", "n_pop_ranks": int(rng.integers(3, 7)),
                 "best_pop_rank": int(rng.integers(1, 5000)), "creation_date": int(ref - rng.uniform(8, 25) * 3.15e7),
                 "votes_malicious": 0, "votes_harmless": 3}
    for s in COMPROMISED:
        vt[s] = {"found": True, "malicious": int(rng.integers(1, 6)), "suspicious": 0, "harmless": 55, "reputation": 0,
                 "n_categories": 1, "categories": "business", "n_pop_ranks": int(rng.integers(0, 2)), "best_pop_rank": None,
                 "creation_date": int(ref - rng.uniform(3, 15) * 3.15e7), "votes_malicious": 0, "votes_harmless": 0}
    for s in ATTACKER:
        vt[s] = {"found": True, "malicious": int(rng.integers(3, 15)), "suspicious": int(rng.integers(0, 3)),
                 "harmless": 50, "reputation": int(rng.integers(-30, 0)), "n_categories": 0, "categories": "",
                 "n_pop_ranks": 0, "best_pop_rank": None,
                 "creation_date": int(ref - rng.uniform(0.01, 0.6) * 3.15e7) if rng.random() < 0.85 else None,
                 "votes_malicious": 1, "votes_harmless": 0}
    (dest / "output/vt_full.json").write_text(json.dumps(vt), encoding="utf-8")
    legacy = {"done": {s: {"found": True, "malicious": max(0, vt[s]["malicious"] - 1), "suspicious": 0,
                           "harmless": 60, "reputation": 0, "is_abused_candidate": True} for s in SERVICES[:12]}}
    (dest / "output/vt_progress.json").write_text(json.dumps(legacy), encoding="utf-8")
    # Nhãn phát triển: phần lớn tên miền, chừa lại một phần để thử holdout
    lab = ([(s, 1) for s in SERVICES] + [(s, 1) for s in COMPROMISED[:7]] + [(s, 0) for s in ATTACKER[:26]])
    pd.DataFrame([{"esld": e, "label": l, "tra_cuu": "", "ghi_chu": "fixture"} for e, l in lab]).to_csv(
        dest / "data/labels/labels_dev.csv", index=False, encoding="utf-8-sig")
    cfg = yaml.safe_load((Path(__file__).resolve().parents[2] / "config.yaml").read_text(encoding="utf-8"))
    cfg["paths"]["tranco_csv"] = "data/tranco/top/top-1m.csv"
    cfg["model"]["n_repeats"] = 2          # test chỉ kiểm tra luồng chạy, không cần nhiều lần lặp
    cfg["model"]["rf_trees"] = 25
    cfg["analysis"]["n_boot"] = 200
    cfg.setdefault("data", {})["mode"] = "midterm"   # fixture là snapshot kiểu giữa kỳ
    (dest / "config.yaml").write_text(yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return dest / "config.yaml"


if __name__ == "__main__":
    print(make_project(Path(sys.argv[1] if len(sys.argv) > 1 else "fixture_project")))
