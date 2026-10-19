"""Quản lý một lần chạy: thư mục kết quả riêng, log, thời gian/tài nguyên từng bước, manifest checksum."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import platform
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import pandas as pd
import yaml

from .config import Config, redact

try:
    import psutil
except ImportError:
    psutil = None


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class _RedactFilter(logging.Filter):
    def __init__(self, cfg: Config):
        super().__init__()
        self.cfg = cfg

    def filter(self, record):
        record.msg = redact(str(record.msg), self.cfg)
        if record.args:
            record.args = tuple(redact(str(a), self.cfg) for a in record.args)
        return True


class Run:
    """Một lần chạy pipeline. Mọi kết quả ghi vào output/runs/<run_id>/."""

    def __init__(self, cfg: Config, run_id: str | None = None, tag: str = ""):
        self.cfg = cfg
        self.run_id = run_id or time.strftime("%Y%m%d_%H%M%S") + (f"_{tag}" if tag else "")
        self.dir = cfg.path("runs_dir") / self.run_id
        self.dir.mkdir(parents=True, exist_ok=True)
        self.timings: list[dict] = []
        self.counters: dict[str, int] = {}
        self.inputs: dict[str, Path] = {}
        self.log = logging.getLogger(f"dt087.{self.run_id}")
        self.log.setLevel(logging.INFO)
        self.log.propagate = False
        if not self.log.handlers:
            fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s", "%Y-%m-%d %H:%M:%S")
            fh = logging.FileHandler(self.dir / "run.log", encoding="utf-8")
            fh.setFormatter(fmt)
            sh = logging.StreamHandler(sys.stdout)
            sh.setFormatter(logging.Formatter("%(message)s"))
            for h in (fh, sh):
                h.addFilter(_RedactFilter(cfg))
                self.log.addHandler(h)
        (self.dir / "config_used.yaml").write_text(
            yaml.safe_dump(cfg.as_public_dict(), allow_unicode=True, sort_keys=False), encoding="utf-8")
        self.log.info(f"Run {self.run_id} -> {self.dir}")

    # ---------- đo thời gian và tài nguyên ----------
    @contextmanager
    def stage(self, name: str):
        proc = psutil.Process(os.getpid()) if psutil else None
        rss0 = proc.memory_info().rss if proc else None
        t0, c0 = time.perf_counter(), time.process_time()
        self.log.info(f"[{name}] bắt đầu")
        status = "ok"
        try:
            yield
        except Exception:
            status = "error"
            raise
        finally:
            rss1 = proc.memory_info().rss if proc else None
            row = {"stage": name, "status": status,
                   "wall_s": round(time.perf_counter() - t0, 3),
                   "cpu_s": round(time.process_time() - c0, 3),
                   "rss_mb_end": round(rss1 / 2**20, 1) if rss1 else None,
                   "rss_mb_delta": round((rss1 - rss0) / 2**20, 1) if rss1 else None}
            self.timings.append(row)
            pd.DataFrame(self.timings).to_csv(self.dir / "timings.csv", index=False, encoding="utf-8-sig")
            self.log.info(f"[{name}] {status} sau {row['wall_s']} s")

    def count(self, key: str, n: int = 1):
        self.counters[key] = self.counters.get(key, 0) + n

    # ---------- ghi kết quả ----------
    def path(self, name: str) -> Path:
        p = self.dir / name
        p.parent.mkdir(parents=True, exist_ok=True)
        return p

    def save_csv(self, df: pd.DataFrame, name: str, index: bool = False) -> Path:
        p = self.path(name)
        df.to_csv(p, index=index, encoding="utf-8-sig")
        return p

    def save_json(self, obj, name: str) -> Path:
        p = self.path(name)
        p.write_text(json.dumps(obj, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
        return p

    def register_input(self, label: str, path: Path):
        if path and Path(path).exists():
            self.inputs[label] = Path(path)

    # ---------- manifest ----------
    def write_manifest(self, extra: dict | None = None) -> Path:
        import importlib.metadata as md
        pkgs = ["pandas", "numpy", "scipy", "scikit-learn", "networkx", "matplotlib", "plotly",
                "tldextract", "requests", "PyYAML", "psutil"]
        versions = {"python": platform.python_version()}
        for p in pkgs:
            try:
                versions[p] = md.version(p)
            except md.PackageNotFoundError:
                versions[p] = None
        hw = {"platform": platform.platform(), "processor": platform.processor(), "cpu_count": os.cpu_count()}
        if psutil:
            hw["ram_gb"] = round(psutil.virtual_memory().total / 2**30, 1)
        root = self.cfg.root
        def rel(p: Path) -> str:
            try:
                return str(p.relative_to(root))
            except ValueError:
                return str(p)
        manifest = {
            "run_id": self.run_id,
            "finished_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "config_sha256": sha256(self.dir / "config_used.yaml"),
            "inputs_sha256": {k: {"path": rel(p), "sha256": sha256(p), "bytes": p.stat().st_size}
                              for k, p in sorted(self.inputs.items())},
            "outputs": sorted(str(p.relative_to(self.dir)) for p in self.dir.rglob("*") if p.is_file()),
            "versions": versions,
            "hardware": hw,
            "counters": self.counters,
            "timings_total_s": round(sum(t["wall_s"] for t in self.timings), 2),
        }
        if extra:
            manifest.update(extra)
        return self.save_json(manifest, "run_manifest.json")
