"""Đóng gói bài nộp (Bước 8): mã nguồn, tài liệu, notebook, nhãn và KẾT QUẢ của một lần chạy, không kèm bí mật
hay dữ liệu gốc URLhaus/VirusTotal.

    python scripts/package_submission.py                 # lần chạy chính thức (OFFICIAL_RUN), không có thì mới nhất
    python scripts/package_submission.py --run 20261020_101500
"""
import argparse
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INCLUDE = ["README.md", "config.yaml", ".env.example", ".gitignore", "requirements.txt", "requirements-lock.txt",
           "pytest.ini", "src", "scripts", "tests", "notebooks", "data/labels",
           "TaiLieu/DT087_Bao_cao_cuoi_ky.docx", "TaiLieu/DT087_BCCK.pptx", "TaiLieu/docs"]
OFFICIAL_RUN = "20261204_224509_full90"      # lần chạy dùng cho báo cáo và slide cuối kỳ
EXCLUDE_NAMES = {".env", "__pycache__", ".ipynb_checkpoints", ".pytest_cache"}
EXCLUDE_IN_RUN = {"vt_cache.json"}

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default=None)
    ap.add_argument("--out", default=str(ROOT / "dist" / "DT087_TranMinhNhat_1150080068.zip"))
    a = ap.parse_args()
    if subprocess.run([sys.executable, str(ROOT / "scripts" / "check_secrets.py")]).returncode:
        sys.exit("Dừng: còn bí mật trong thư mục dự án.")
    runs = sorted((ROOT / "output" / "runs").glob("*"))
    official = ROOT / "output" / "runs" / OFFICIAL_RUN
    run = (ROOT / "output" / "runs" / a.run) if a.run else (official if official.exists() else (runs[-1] if runs else None))
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for item in INCLUDE:
            p = ROOT / item
            files = [p] if p.is_file() else (sorted(p.rglob("*")) if p.exists() else [])
            for f in files:
                if f.is_file() and not (set(f.relative_to(ROOT).parts) & EXCLUDE_NAMES):
                    z.write(f, f.relative_to(ROOT)); n += 1
        if run and run.exists():
            for f in sorted(run.rglob("*")):
                if f.is_file() and f.name not in EXCLUDE_IN_RUN:
                    z.write(f, Path("ket_qua") / run.name / f.relative_to(run)); n += 1
    print(f"Đã đóng gói {n} file vào {out}" + (f" (kết quả của lần chạy {run.name})" if run else " (chưa có lần chạy nào)"))
