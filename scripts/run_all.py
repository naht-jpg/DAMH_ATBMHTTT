"""Chạy toàn bộ pipeline từ dòng lệnh (không cần Jupyter).

    python scripts/run_all.py                      # dùng config.yaml ở thư mục gốc
    python scripts/run_all.py --config other.yaml --tag thu_nghiem
    python scripts/run_all.py --stages ingest tranco_vt baseline_rq

Mặc định KHÔNG gọi API (flags trong config.yaml đều false).
"""
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")

import matplotlib
matplotlib.use("Agg")

from dt087.config import load_config  # noqa: E402
from dt087.pipeline import Pipeline  # noqa: E402

STAGES = ["ingest", "tranco_vt", "baseline_rq", "paper_compare", "temporal", "graph", "geo", "model", "report"]

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=str(ROOT / "config.yaml"))
    ap.add_argument("--tag", default="")
    ap.add_argument("--stages", nargs="*", default=STAGES, choices=STAGES,
                    help="các bước cần chạy (các bước phía sau cần kết quả của bước trước)")
    args = ap.parse_args()
    p = Pipeline(load_config(args.config), tag=args.tag)
    for st in args.stages:
        getattr(p, st)()
    if "report" not in args.stages:
        p.run.write_manifest()
