"""订阅六协议回归：SOCKS5 入站保留生成，但不进订阅/短链/Clash。"""
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import laobing_singbox as sg

class FiveProtocolTests(unittest.TestCase):
    def test_socks_inbound_kept_not_in_subscription(self):
        s = sg.default_settings("203.0.113.10")
        cfg = sg.build_config(s)
        self.assertIn("in-socks", [i["tag"] for i in cfg["inbounds"]])
        links = sg.share_links(s)
        self.assertEqual(sorted(links), ["anytls","httpupgrade","hy2","tuic","vless","vmess"])
        self.assertNotIn("socks://", "\n".join(links.values()))
        self.assertNotIn("socks5", sg.clash_yaml(s))
        self.assertNotIn("SOCKS5", sg.clash_yaml(s))
        home = [o for o in cfg["outbounds"] if o["tag"]=="home"][0]
        self.assertEqual((home["server"], home["server_port"]), ("127.0.0.1", 8500))

if __name__ == "__main__":
    unittest.main()


class HttpUpgradeTests(unittest.TestCase):
    def test_inbound_direct_default_and_subscription(self):
        s = sg.default_settings("203.0.113.10")
        s["tls_sni"] = "example.com"; s["tls_host"] = "example.com"
        s["tls_insecure"] = True; s["tls_pin_sha256"] = "AA:BB"
        cfg = sg.build_config(s)
        inb = [i for i in cfg["inbounds"] if i["tag"] == "in-httpupgrade"][0]
        self.assertEqual(inb["type"], "vless")
        self.assertEqual(inb["listen_port"], 2087)
        self.assertEqual(inb["transport"], {"type": "httpupgrade", "path": "/httpupgrade"})
        rule = [r for r in cfg["route"]["rules"] if r["inbound"] == ["in-httpupgrade"]][0]
        self.assertEqual(rule["outbound"], "direct")
        link = sg.share_links(s)["httpupgrade"]
        self.assertIn("type=httpupgrade", link)
        self.assertIn("host=example.com", link)
        self.assertIn("path=%2Fhttpupgrade", link)
        self.assertIn("pinSHA256=AA:BB", link)
        self.assertIn("云上老兵-VLESS HTTPUpgrade-直连极速", link)
        y = sg.clash_yaml(s)
        self.assertIn("v2ray-http-upgrade: true", y)
        self.assertIn("fingerprint: AA:BB", y)
        # ALPN 三处钉 http/1.1：入站 TLS、订阅链接、Clash YAML
        self.assertEqual(inb["tls"]["alpn"], ["http/1.1"])
        self.assertIn("alpn=http/1.1", link)
        self.assertIn("alpn: [http/1.1]", y)

    def test_old_settings_without_httpupgrade_fields(self):
        s = sg.default_settings("203.0.113.10")
        for f in ("exits", "ports", "enabled"):
            s[f].pop("httpupgrade")
        cfg = sg.build_config(s)  # 不应 KeyError
        self.assertIn("in-httpupgrade", [i["tag"] for i in cfg["inbounds"]])
        self.assertIn("httpupgrade", sg.share_links(s))


class CfPortMigrationTests(unittest.TestCase):
    def test_new_install_defaults_are_cf_ports(self):
        s = sg.default_settings("203.0.113.10")
        self.assertEqual(s["ports"]["vmess"], 2086)
        self.assertEqual(s["ports"]["httpupgrade"], 2087)
        self.assertEqual(sg.migrate_cf_ports(s), [])

    def test_stock_old_defaults_migrate(self):
        s = sg.default_settings("203.0.113.10")
        s["ports"]["vmess"] = 21002
        s["ports"].pop("httpupgrade")  # 老五协议机器缺字段
        notices = sg.migrate_cf_ports(s, lambda p: True)
        self.assertEqual((s["ports"]["vmess"], s["ports"]["httpupgrade"]),
                         (2086, 2087))
        self.assertEqual([n["ok"] for n in notices], [True, True])
        # 订阅随端口走
        self.assertIn(":2087?", sg.share_links(s)["httpupgrade"])

    def test_manual_ports_untouched(self):
        s = sg.default_settings("203.0.113.10")
        s["ports"]["vmess"] = 8443      # 用户手动改过
        s["ports"]["httpupgrade"] = 2053
        self.assertEqual(sg.migrate_cf_ports(s, lambda p: True), [])
        self.assertEqual((s["ports"]["vmess"], s["ports"]["httpupgrade"]),
                         (8443, 2053))

    def test_occupied_port_keeps_old_and_reports(self):
        s = sg.default_settings("203.0.113.10")
        s["ports"]["vmess"] = 21002
        s["ports"]["httpupgrade"] = 21007
        notices = sg.migrate_cf_ports(s, lambda p: p != 2086)
        self.assertEqual(s["ports"]["vmess"], 21002)   # 被占保留
        self.assertEqual(s["ports"]["httpupgrade"], 2087)
        blocked = [n for n in notices if not n["ok"]]
        self.assertEqual(len(blocked), 1)
        self.assertEqual(blocked[0]["key"], "vmess")
        self.assertIn("占用", blocked[0]["reason"])

    def test_conflict_with_other_protocol_keeps_old(self):
        s = sg.default_settings("203.0.113.10")
        s["ports"]["vmess"] = 21002
        s["ports"]["anytls"] = 2086  # 用户把别的协议改到了 2086
        notices = sg.migrate_cf_ports(s, lambda p: True)
        self.assertEqual(s["ports"]["vmess"], 21002)
        self.assertFalse([n for n in notices if n["key"] == "vmess"][0]["ok"])
