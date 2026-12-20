"""Chạy toàn bộ pipeline từ dòng lệnh (không cần Jupyter).

    python scripts/run_all.py                      # dùng config.yaml ở thư mục gốc
    python scripts/run_all.py --config other.yaml --tag thu_nghiem
    python scripts/run_all.py --stages ingest tranco_vt baseline_rq
    python scripts/run_all.py --mode midterm                 # chạy lại đúng bộ dữ liệu giữa kỳ
    python scripts/run_all.py --stages ingest tranco_vt --query-vt   # tra thêm VirusTotal (tối đa daily_limit/lần)
    python scripts/run_all.py --no-figures                   # bỏ qua bước vẽ hình bổ sung cho báo cáo/slide

Khi chạy đủ tới bước model, script tự gọi tiếp extra_figures.py, slide_figures.py, final_figures.py
cho thư mục kết quả vừa tạo (hình SHAP, rò rỉ, ROC/PR, hiệu chuẩn, DCA, ổn định, theo nhóm...).

Mặc định KHÔNG gọi API (flags trong config.yaml đều false).
"""
import argparse
import subprocess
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
    ap.add_argument("--mode", choices=["midterm", "full90"], help="ghi đè data.mode trong config.yaml")
    ap.add_argument("--query-vt", action="store_true", help="tra VirusTotal cho tên miền còn thiếu (cần VT_API_KEY)")
    ap.add_argument("--stages", nargs="*", default=STAGES, choices=STAGES,
                    help="các bước cần chạy (các bước phía sau cần kết quả của bước trước)")
    ap.add_argument("--no-figures", action="store_true", help="không chạy các script vẽ hình bổ sung")
    args = ap.parse_args()
    over = {}
    if args.mode:
        over["data"] = {"mode": args.mode}
    if args.query_vt:
        over["flags"] = {"query_vt": True}
    cfg = load_config(args.config, overrides=over)
    p = Pipeline(cfg, tag=args.tag or cfg.raw.get("data", {}).get("mode", ""))
    for st in args.stages:
        getattr(p, st)()
    if "report" not in args.stages:
        p.run.write_manifest()
    if "model" in args.stages and not args.no_figures:
        for sc in ("extra_figures.py", "slide_figures.py", "final_figures.py"):
            print(f"--> {sc}")
            r = subprocess.run([sys.executable, str(ROOT / "scripts" / sc), str(p.run.dir)])
            if r.returncode:
                print(f"Cảnh báo: {sc} lỗi (mã {r.returncode}); kết quả chính của pipeline vẫn hợp lệ.")
    print("Thư mục kết quả:", p.run.dir)
