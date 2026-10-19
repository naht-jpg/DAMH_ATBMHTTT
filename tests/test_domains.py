import pytest

from dt087.domains import classify_host, similarity_groups, sld_label


@pytest.mark.parametrize("url,esld,kind", [
    ("http://abc.def.dropbox.com/x.exe", "dropbox.com", "domain"),
    ("https://raw.githubusercontent.com/u/r/main/a.sh", "githubusercontent.com", "domain"),
    ("http://shop.example.co.uk/a", "example.co.uk", "domain"),            # hậu tố nhiều cấp
    ("http://foo.workers.dev/p", "workers.dev", "domain"),                # giữ như bản giữa kỳ (không dùng PSL private)
    ("HTTP://WWW.GitHub.COM/X", "github.com", "domain"),                  # chữ hoa
    ("http://xn--bcher-kva.de/a", "xn--bcher-kva.de", "domain"),          # punycode
    ("http://1.2.3.4:8080/mozi.m", None, "ip"),
    ("http://[2001:db8::1]/a", None, "ip"),                                # IPv6
    ("http://localhost/a", None, "other"),
    ("not a url", None, "other"),
    ("http://", None, "other"),
])
def test_classify_host(url, esld, kind):
    assert classify_host(url) == (esld, kind)


def test_sld_label():
    assert sld_label("prestige-client.org") == "prestige-client"


def test_similarity_groups_typosquats_together():
    g = similarity_groups(["acitvated.win", "activatd.win", "actvated.win", "dropbox.com", "prestige-client.org",
                           "prestige-client.live", "github.com"], 0.8)
    assert g["acitvated.win"] == g["activatd.win"] == g["actvated.win"]
    assert g["prestige-client.org"] == g["prestige-client.live"]          # cùng tên, khác đuôi
    assert len({g["dropbox.com"], g["github.com"], g["acitvated.win"]}) == 3


def test_similarity_short_names_not_merged():
    g = similarity_groups(["t.co", "t.ly", "bit.ly"], 0.8)                # tên quá ngắn không ghép theo tỉ lệ
    assert g["t.co"] == g["t.ly"]                                         # nhưng cùng phần tên 't' thì vẫn chung nhóm
    assert g["bit.ly"] != g["t.co"]
