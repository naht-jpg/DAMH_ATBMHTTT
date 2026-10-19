"""Metadata vị trí (tùy chọn): quốc gia của các URL dùng địa chỉ IPv4 trực tiếp.

- Tra OFFLINE bằng file DB-IP "IP to Country Lite" (CSV: ip_start,ip_end,country; giấy phép CC BY 4.0,
  tải tại db-ip.com/db/download/ip-to-country-lite, ghi tháng phiên bản vào báo cáo).
- KHÔNG phân giải DNS các tên miền độc hại (tránh tiếp xúc hạ tầng của kẻ tấn công), nên chỉ áp dụng cho host là IP.
- Thiếu file thì bỏ qua, pipeline vẫn chạy.
"""
from __future__ import annotations

import bisect
import ipaddress
from pathlib import Path

import pandas as pd


class CountryDB:
    def __init__(self, path: Path):
        starts, ends, cc = [], [], []
        df = pd.read_csv(path, header=None, names=["start", "end", "cc"], dtype=str)
        for s, e, c in zip(df["start"], df["end"], df["cc"]):
            try:
                a, b = ipaddress.ip_address(s), ipaddress.ip_address(e)
            except ValueError:
                continue
            if a.version == 4:
                starts.append(int(a)); ends.append(int(b)); cc.append(c)
        order = sorted(range(len(starts)), key=starts.__getitem__)
        self.starts = [starts[i] for i in order]
        self.ends = [ends[i] for i in order]
        self.cc = [cc[i] for i in order]

    def lookup(self, ip: str) -> str | None:
        try:
            v = int(ipaddress.IPv4Address(ip))
        except ValueError:
            return None
        i = bisect.bisect_right(self.starts, v) - 1
        return self.cc[i] if i >= 0 and v <= self.ends[i] else None


def ip_countries(urls: pd.DataFrame, db_path: Path) -> pd.DataFrame | None:
    if not Path(db_path).exists():
        return None
    db = CountryDB(db_path)
    ips = urls[urls["kind"] == "ip"]
    cc = ips["host"].map(db.lookup).fillna("(không rõ)")
    out = cc.value_counts().rename_axis("country").reset_index(name="so_url")
    out["ty_le_%"] = (100 * out["so_url"] / max(len(ips), 1)).round(2)
    return out
