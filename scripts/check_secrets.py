"""Quét bí mật trước khi nộp bài / đẩy lên Git (Bước 8).

    python scripts/check_secrets.py [thư_mục]

Tìm: giá trị khóa trong .env xuất hiện ở file khác, link export URLhaus có khóa, chuỗi giống khóa VirusTotal
(64 ký tự hex) trong mã nguồn và notebook. Thoát với mã 1 nếu phát hiện.
"""
import re
import sys
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", ".venv", "__pycache__", ".pytest_cache", ".ipynb_checkpoints"}
TEXT_EXT = {".py", ".ipynb", ".md", ".txt", ".yaml", ".yml", ".json", ".csv", ".log", ".html", ".cfg", ".ini", ".toml"}
PATTERNS = {
    "Link export URLhaus có khóa": re.compile(r"urlhaus-api\.abuse\.ch/v2/files/exports/(?!\{key\}|YOUR)[A-Za-z0-9]{16,}"),
    "Chuỗi giống khóa VirusTotal (64 hex)": re.compile(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])"),
}
SHA_CONTEXT = re.compile(r"sha256|checksum|\"sha", re.I)


def env_values():
    env = ROOT / ".env"
    if not env.exists():
        return []
    vals = []
    for line in env.read_text(encoding="utf-8", errors="ignore").splitlines():
        if "=" in line and not line.strip().startswith("#"):
            v = line.split("=", 1)[1].strip().strip('"').strip("'")
            if len(v) >= 8:
                vals.append(v)
    return vals


def main():
    secrets = env_values()
    found = []
    for p in ROOT.rglob("*"):
        if not p.is_file() or set(p.relative_to(ROOT).parts) & SKIP_DIRS or p.name == ".env":
            continue
        if p.suffix.lower() not in TEXT_EXT or p.stat().st_size > 50 * 2**20:
            continue
        text = p.read_text(encoding="utf-8", errors="ignore")
        for v in secrets:
            if v in text:
                found.append((p, "Giá trị trong .env"))
        for name, rx in PATTERNS.items():
            for m in rx.finditer(text):
                line = text[max(0, text.rfind("\n", 0, m.start())):m.end() + 40]
                if name.startswith("Chuỗi") and (SHA_CONTEXT.search(line) or p.suffix.lower() == ".html"):
                    continue          # checksum SHA256 trong manifest / mã JS của plotly, không phải khóa
                found.append((p, name))
    if found:
        print("PHÁT HIỆN BÍ MẬT, không được nộp:")
        for p, n in sorted(set(found)):
            print(f"  {p.relative_to(ROOT)}: {n}")
        sys.exit(1)
    print(f"Không phát hiện bí mật trong {ROOT}")


if __name__ == "__main__":
    main()
