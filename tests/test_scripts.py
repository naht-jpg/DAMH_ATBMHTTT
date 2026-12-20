"""Kiểm thử các script cuối kỳ (demo, hình bổ sung) trên dự án dữ liệu giả: chạy được, không gọi mạng, ra đủ file."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.slow

from dt087.config import load_config
from dt087.pipeline import Pipeline

ROOT = Path(__file__).resolve().parents[1]


def _prepare(project):
    proj = Path(project).parent
    for d in ("scripts", "src"):
        shutil.copytree(ROOT / d, proj / d, dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__"))
    run = Pipeline(load_config(project), tag="s").run_all().run.dir
    return proj, run


def test_demo_and_final_figures(project):
    proj, run = _prepare(project)
    F = __import__("pandas").read_csv(run / "06_model/features.csv", encoding="utf-8-sig")
    d = F.loc[F["has_vt_full"] == 1, "esld"].iloc[0]
    out = subprocess.run([sys.executable, str(proj / "scripts/demo_predict.py"), str(run), d, "khong-co-ten-mien.xyz", "--top", "3"],
                         capture_output=True, text=True, encoding="utf-8")
    assert out.returncode == 0, out.stderr
    assert "p(lớp 1)" in out.stdout and "không có trong dữ liệu" in out.stdout
    for sc in ("slide_figures.py", "final_figures.py"):
        r = subprocess.run([sys.executable, str(proj / "scripts" / sc), str(run)], capture_output=True, text=True, encoding="utf-8")
        assert r.returncode == 0, (sc, r.stderr)
    for f in ["data_distribution.png", "roc_pr_curves.png", "calibration.png", "dca.png", "stability.png", "subgroup.png", "paired_forest.png", "importance.png",
              "shap_local.png", "intro_top10.png"]:
        assert (run / "figures" / f).exists(), f
    res = json.loads((run / "06_model/final_analysis.json").read_text("utf-8"))
    # dự đoán ngoài phần tính lại phải khớp kết quả chính thức của pipeline
    assert all(v < 1e-9 for k, v in res.items() if k.startswith("check_"))
