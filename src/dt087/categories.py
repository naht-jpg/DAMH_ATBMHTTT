"""RQ3 (điều chỉnh): phân loại loại dịch vụ của eSLD bằng bộ luật khớp tên miền.

URLhaus không ghi mục đích C&C như dữ liệu CTA của bài báo (cột threat gần như toàn malware_download),
nên RQ3 được trả lời theo LOẠI DỊCH VỤ bị lạm dụng: hosting, rút gọn URL, cloud, chia sẻ tệp...
- RULES_V1: bộ luật của bản giữa kỳ (giữ nguyên để so sánh).
- RULES_V2: mở rộng V1 bằng các dịch vụ quan sát được trong dữ liệu. Vì xây sau khi xem dữ liệu,
  độ bao phủ V2 là độ bao phủ trên chính dữ liệu đó (lạc quan); báo cáo cả hai.
"""
from __future__ import annotations

OTHER = "Khác (chưa phân loại)"

RULES_V1 = {
    "Cloud / CDN / lưu trữ đối tượng": ["amazonaws.com", "cloudfront.net", "r2.dev", "workers.dev", "pages.dev", "vercel.app",
        "netlify.app", "windows.net", "azurewebsites.net", "azureedge.net", "googleapis.com", "googleusercontent.com",
        "firebaseapp.com", "firebasestorage.app", "web.app", "appspot.com", "herokuapp.com", "onrender.com", "fly.dev",
        "b-cdn.net", "digitaloceanspaces.com", "imagekit.io", "aliyuncs.com", "myqcloud.com", "backblazeb2.com",
        "wasabisys.com", "google.com", "live.com", "sharepoint.com", "1drv.ms"],
    "Hosting web / tạo website": ["000webhostapp.com", "weebly.com", "wixsite.com", "blogspot.com", "wordpress.com", "github.io",
        "glitch.me", "repl.co", "replit.app", "rf.gd", "epizy.com", "infinityfreeapp.com", "free.nf", "42web.io", "kesug.com",
        "byethost.com", "netai.net", "comuf.com", "comxa.com", "hol.es", "square.site", "webflow.io", "site123.me", "jimdofree.com"],
    "Rút gọn URL": ["bit.ly", "tinyurl.com", "is.gd", "cutt.ly", "t.co", "rb.gy", "shorturl.at", "goo.gl", "ow.ly", "t.ly",
        "rebrand.ly", "tiny.cc", "v.gd", "s.id", "bit.do", "shorturl.me"],
    "Chia sẻ tệp": ["mediafire.com", "mega.nz", "mega.co.nz", "dropbox.com", "dropboxusercontent.com", "pixeldrain.com",
        "anonfiles.com", "filen.io", "gofile.io", "transfer.sh", "catbox.moe", "uploadnow.io", "sendspace.com", "4shared.com",
        "wetransfer.com", "files.fm", "tmpfiles.org", "file.io", "krakenfiles.com", "od.lk", "megawrzuta.pl", "qu.ax",
        "bashupload.com", "temp.sh"],
    "Kho mã nguồn": ["github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "bitbucket.com", "sourceforge.net",
        "codeberg.org", "gitee.com"],
    "DNS động / tunnel": ["ddns.net", "duckdns.org", "no-ip.biz", "no-ip.org", "hopto.org", "eu.org", "dynu.net", "freeddns.org",
        "ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "serveo.net", "loca.lt", "zapto.org", "sytes.net",
        "myftp.biz", "ddnsking.com"],
    "Nhắn tin / mạng xã hội": ["discordapp.com", "discord.com", "discordapp.net", "telegram.org", "t.me", "facebook.com",
        "vk.com", "twitter.com", "x.com"],
}

_V2_EXTRA = {
    "Cloud / CDN / lưu trữ đối tượng": ["azionedge.net", "azurestaticapps.net", "bunnycdn.com", "cloudinary.com", "imgix.net",
        "jsdelivr.net", "volces.com", "wixmp.com"],
    "Hosting web / tạo website": ["lovable.app", "secureserver.net", "colocrossing.com", "hosting24.pl", "mycpanel.rs",
        "cprapid.com", "webstarterz.com"],
    "Chia sẻ tệp": ["opendrive.com"],
    "DNS động / tunnel": ["eu.cc", "us.kg", "qzz.io", "work.gd", "mypi.co", "publicvm.com"],
    "Công cụ dành cho nhà phát triển / truy cập từ xa": ["screenconnect.com", "webhook.site", "oast.live"],
}

RULES_V2 = {k: list(v) for k, v in RULES_V1.items()}
for _k, _v in _V2_EXTRA.items():
    RULES_V2.setdefault(_k, []).extend(_v)


def _index(rules: dict) -> dict:
    idx = {}
    for cat, lst in rules.items():
        for d in lst:
            if d in idx and idx[d] != cat:
                raise ValueError(f"Luật mâu thuẫn: {d} thuộc cả {idx[d]} và {cat}")
            idx[d] = cat
    return idx


_IDX = {"v1": _index(RULES_V1), "v2": _index(RULES_V2)}


def categorize(esld: str | None, version: str = "v2") -> str:
    if not esld:
        return OTHER
    return _IDX[version].get(esld.lower(), OTHER)
