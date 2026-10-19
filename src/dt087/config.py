"""Đọc config.yaml và file .env. Không bao giờ in giá trị khóa API."""
from __future__ import annotations

import copy
import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

try:
    from dotenv import load_dotenv
except ImportError:  # python-dotenv là tùy chọn khi chạy test
    load_dotenv = None


def find_root(start: Path | None = None) -> Path:
    """Tìm thư mục gốc dự án: thư mục đầu tiên (đi ngược lên) có config.yaml."""
    p = (start or Path.cwd()).resolve()
    for cand in [p, *p.parents]:
        if (cand / "config.yaml").exists():
            return cand
    raise FileNotFoundError("Không tìm thấy config.yaml trong thư mục hiện tại hoặc các thư mục cha.")


@dataclass
class Config:
    root: Path
    raw: dict
    path_to_file: Path
    secrets: dict = field(default_factory=dict, repr=False)

    def __getitem__(self, key):
        return self.raw[key]

    def path(self, key: str) -> Path:
        v = self.raw["paths"][key]
        return (self.root / v).resolve()

    def paths(self, key: str) -> list[Path]:
        return [(self.root / v).resolve() for v in self.raw["paths"][key]]

    def secret(self, name: str) -> str | None:
        return self.secrets.get(name) or None

    def as_public_dict(self) -> dict:
        """Bản sao cấu hình để lưu cùng kết quả (không chứa bí mật)."""
        return copy.deepcopy(self.raw)


SECRET_NAMES = ("URLHAUS_AUTH_KEY", "URLHAUS_RECENT_CSV_URL", "VT_API_KEY")


def load_config(path: str | Path | None = None, overrides: dict | None = None) -> Config:
    """Đọc cấu hình. Thứ tự ưu tiên đường dẫn: tham số -> biến môi trường DT087_CONFIG -> config.yaml ở gốc."""
    if path is None:
        path = os.getenv("DT087_CONFIG")
    if path is None:
        cfg_file = find_root() / "config.yaml"
    else:
        cfg_file = Path(path).resolve()
    root = cfg_file.parent
    raw = yaml.safe_load(cfg_file.read_text(encoding="utf-8"))
    if overrides:
        _deep_update(raw, overrides)
    if load_dotenv is not None and (root / ".env").exists():
        load_dotenv(root / ".env", override=False)
    secrets = {k: os.getenv(k) for k in SECRET_NAMES}
    return Config(root=root, raw=raw, path_to_file=cfg_file, secrets=secrets)


def _deep_update(base: dict, upd: dict) -> None:
    for k, v in upd.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _deep_update(base[k], v)
        else:
            base[k] = v


def redact(text: str, cfg: Config) -> str:
    """Xóa mọi giá trị bí mật khỏi chuỗi trước khi ghi log."""
    for v in cfg.secrets.values():
        if v:
            text = text.replace(v, "***")
    return text
