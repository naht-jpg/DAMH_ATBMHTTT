"""Danh sách Tranco Top 1M (độ phổ biến tên miền)."""
from __future__ import annotations

from pathlib import Path

import pandas as pd


def load_tranco(path: Path) -> pd.DataFrame:
    if not Path(path).exists():
        raise FileNotFoundError(f"Không thấy file Tranco: {path}")
    t = pd.read_csv(path, header=None, names=["tranco_rank", "domain"], dtype={"tranco_rank": "int64", "domain": "string"})
    t["domain"] = t["domain"].str.lower().str.rstrip(".")
    if t["domain"].duplicated().any():
        t = t.sort_values("tranco_rank").drop_duplicates("domain")
    return t.reset_index(drop=True)
