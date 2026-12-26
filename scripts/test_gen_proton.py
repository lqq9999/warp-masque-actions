#!/usr/bin/env python3
"""gen_proton.select_servers 离线测试（假 logicals，不联网、不登录）。

跑: python3 -m unittest test_gen_proton -v   （在 scripts/ 目录下）
或: python3 scripts/test_gen_proton.py       （在仓库根目录下）
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_proton import select_servers


def phys(ip, pub="PUB", status=1, domain=None, features=None):
    p = {"EntryIP": ip, "X25519PublicKey": pub}
    if status is not None:
        p["Status"] = status
    if domain is not None:
        p["Domain"] = domain
    if features is not None:
        p["Features"] = features
    return p


def logical(cc="JP", score=1.0, load=10, status=1, tier=0,
            features=0, servers=None):
    x = {"Tier": tier, "ExitCountry": cc, "Score": score, "Load": load,
         "Features": features, "Servers": servers or []}
    if status is not None:
        x["Status"] = status
    return x


class SelectServersTest(unittest.TestCase):
    def test_offline_logical_skipped_missing_status_kept(self):
        picked = select_servers([
            logical(score=0.1, status=0, servers=[phys("1.0.0.1")]),
            logical(score=0.2, status=None, servers=[phys("1.0.0.2")]),
        ])
        self.assertEqual([s["ip"] for s in picked], ["1.0.0.2"])

    def test_first_online_physical_not_servers0(self):
        picked = select_servers([
            logical(servers=[
                phys("1.0.0.1", pub="OFFLINE", status=0),
                phys("1.0.0.2", pub="ONLINE", domain="node-jp-01.protonvpn.net"),
            ]),
        ])
        self.assertEqual(len(picked), 1)
        self.assertEqual(picked[0]["ip"], "1.0.0.2")
        self.assertEqual(picked[0]["pub"], "ONLINE")
        self.assertEqual(picked[0]["domain"], "node-jp-01.protonvpn.net")

    def test_physical_missing_status_and_domain(self):
        picked = select_servers([
            logical(servers=[phys("1.0.0.1", status=None)]),
        ])
        self.assertEqual(picked[0]["ip"], "1.0.0.1")
        self.assertEqual(picked[0]["domain"], "")

    def test_all_physical_offline_skips_logical(self):
        picked = select_servers([
            logical(score=0.1, servers=[phys("1.0.0.1", status=0)]),
            logical(score=0.2, servers=[phys("1.0.0.2")]),
        ])
        self.assertEqual([s["ip"] for s in picked], ["1.0.0.2"])

    def test_dedupe_entry_ip_per_country(self):
        picked = select_servers([
            logical(score=0.1, servers=[phys("1.0.0.1")]),
            logical(score=0.2, servers=[phys("1.0.0.1")]),  # 同入口，跳过
            logical(score=0.3, servers=[phys("1.0.0.3")]),
            logical(cc="US", score=0.1, servers=[phys("1.0.0.1")]),  # 跨国不去重
        ])
        jp = [s["ip"] for s in picked if s["cc"] == "JP"]
        us = [s["ip"] for s in picked if s["cc"] == "US"]
        self.assertEqual(jp, ["1.0.0.1", "1.0.0.3"])
        self.assertEqual(us, ["1.0.0.1"])

    def test_ipv6_preferred_within_score_bucket_only(self):
        picked = select_servers([
            logical(score=1.2, servers=[phys("1.0.0.1")]),               # 无 v6
            logical(score=1.8, features=16, servers=[phys("1.0.0.2")]),  # 同档有 v6 -> 排前
            logical(score=0.5, servers=[phys("1.0.0.3")]),               # 更好档位 -> 最前
            logical(score=2.1, features=16, servers=[phys("1.0.0.4")]),  # 差一档，不越级
        ], per_country=4)
        self.assertEqual([s["ip"] for s in picked],
                         ["1.0.0.3", "1.0.0.2", "1.0.0.1", "1.0.0.4"])

    def test_ipv6_feature_on_physical_counts(self):
        picked = select_servers([
            logical(score=1.2, servers=[phys("1.0.0.1")]),
            logical(score=1.8, servers=[phys("1.0.0.2", features=16)]),
        ])
        self.assertEqual(picked[0]["ip"], "1.0.0.2")

    def test_tier_country_and_per_country_cap(self):
        picked = select_servers([
            logical(score=0.1, tier=1, servers=[phys("1.0.0.9")]),   # 付费，跳过
            logical(cc="FR", score=0.1, servers=[phys("1.0.0.8")]),  # 不在 WANT
            *[logical(score=1.0 + i / 10, servers=[phys(f"1.0.1.{i}")])
              for i in range(5)],
        ])
        self.assertEqual([s["name"] for s in picked], ["日本1", "日本2", "日本3"])
        self.assertTrue(all(s["port"] == 51820 for s in picked))


if __name__ == "__main__":
    unittest.main()
