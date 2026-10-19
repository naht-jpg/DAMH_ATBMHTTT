"""Trích eSLD (effective second-level domain) và phân loại host của URL.

Dùng danh sách hậu tố công khai (PSL) đi kèm gói tldextract, KHÔNG tải bản mới từ mạng,
để kết quả không đổi giữa các lần chạy (phiên bản PSL = phiên bản tldextract trong requirements).
Không phân giải DNS hay truy cập bất kỳ tên miền nào.
"""
from __future__ import annotations

import ipaddress
from difflib import SequenceMatcher
from urllib.parse import urlsplit

import tldextract

_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)   # chỉ dùng PSL đóng gói sẵn


def hostname(url: str) -> str | None:
    try:
        h = urlsplit(url.strip()).hostname
    except (ValueError, AttributeError):
        return None
    return h.lower().rstrip(".") if h else None


def classify_host(url: str) -> tuple[str | None, str]:
    """Trả về (eSLD, loại) với loại ∈ {'domain', 'ip', 'other'}."""
    h = hostname(url)
    if not h:
        return None, "other"
    try:
        ipaddress.ip_address(h)
        return None, "ip"
    except ValueError:
        pass
    ext = _EXTRACT(h)
    if ext.suffix and ext.domain:
        return f"{ext.domain}.{ext.suffix}", "domain"
    return None, "other"


def sld_label(esld: str) -> str:
    """Phần tên trước hậu tố: 'prestige-client.org' -> 'prestige-client'."""
    ext = _EXTRACT(esld)
    return ext.domain or esld


def _norm(label: str) -> str:
    return label.lower().replace("-", "").replace("_", "")


def similarity_groups(eslds: list[str], threshold: float = 0.8) -> dict[str, int]:
    """Gom các tên miền gần giống nhau (typosquat, đổi đuôi) vào cùng một nhóm.

    Dùng khi chia train/test: các tên miền cùng nhóm luôn nằm cùng một phía, tránh rò rỉ
    (ví dụ 'acitvated.win' ở tập train và 'activatd.win' ở tập test).
    Hai tên cùng nhóm nếu phần tên giống hệt (khác đuôi) hoặc tỉ lệ giống nhau >= threshold.
    """
    items = list(dict.fromkeys(eslds))
    labels = [_norm(sld_label(e)) for e in items]
    parent = list(range(len(items)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            a, b = labels[i], labels[j]
            if a == b or (min(len(a), len(b)) >= 4 and SequenceMatcher(None, a, b).ratio() >= threshold):
                parent[find(i)] = find(j)
    roots = {}
    return {e: roots.setdefault(find(i), len(roots)) for i, e in enumerate(items)}
