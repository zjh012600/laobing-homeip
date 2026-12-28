"""Cloudflare 优选域名（面板预填 + 双端写回）测试。

矩阵：没填订阅不变 / 填了双格式多优选 / 改域名跟随 / 清空恢复 /
重启保留 / 错域名不炸 / 写回接口 404·400·429·只改一项。
全部用测试域名，不碰真实值。
"""
import base64
import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import laobing_features as lb
import laobing_singbox as sg

_import_data_dir = tempfile.TemporaryDirectory()
_original_data_dir = os.environ.get("VPNGATE_DATA_DIR")
os.environ["VPNGATE_DATA_DIR"] = _import_data_dir.name
try:
    import vpngate_manager as manager
finally:
    if _original_data_dir is None:
        os.environ.pop("VPNGATE_DATA_DIR", None)
    else:
        os.environ["VPNGATE_DATA_DIR"] = _original_data_dir

DOMAIN = "cf.example.com"


def settings(domain="", httpupgrade=False):
    s = sg.default_settings("203.0.113.7")
    s["cf_preferred_domain"] = domain
    s["cf_preferred_httpupgrade"] = httpupgrade
    return s


def decode_vmess(link):
    return json.loads(base64.b64decode(link[len("vmess://"):]))


class SubscriptionTest(unittest.TestCase):
    def test_no_domain_subscription_unchanged(self):
        s = settings()
        links = sg.share_links(s)
        self.assertEqual(
            ["vless", "vmess", "hy2", "tuic", "anytls", "httpupgrade"],
            list(links))
        self.assertNotIn("优选", sg.clash_yaml(s))
        self.assertNotIn("优选", base64.b64decode(
            sg.subscription_base64(s)).decode())

    def test_domain_adds_eight_vmess_preferred(self):
        s = settings(DOMAIN)
        links = sg.share_links(s)
        self.assertEqual(14, len(links))
        for i in range(1, 9):
            vm = decode_vmess(links[f"vmess_pref_lb{i}"])
            self.assertEqual(f"lb{i}.nishuonishuo.ccwu.cc", vm["add"])
            self.assertEqual("2086", vm["port"])
            self.assertEqual(DOMAIN, vm["host"])
            self.assertEqual("/vmess", vm["path"])
            self.assertEqual(s["uuid"], vm["id"])
            self.assertTrue(vm["ps"].endswith(f"· 优选 lb{i}"))
        yaml = sg.clash_yaml(s)
        self.assertEqual(16, yaml.count("· 优选 lb"))  # 节点+组内各 8
        self.assertIn(f"        Host: {DOMAIN}", yaml)
        # 优选名进 proxy-group
        group = yaml.split("proxy-groups:")[1]
        self.assertIn("· 优选 lb1", group)
        self.assertIn("· 优选 lb8", group)

    def test_httpupgrade_toggle_default_off_on_adds_eight(self):
        off = sg.share_links(settings(DOMAIN, httpupgrade=False))
        self.assertFalse(any(k.startswith("httpupgrade_pref")
                             for k in off))
        s = settings(DOMAIN, httpupgrade=True)
        links = sg.share_links(s)
        self.assertEqual(22, len(links))
        for i in range(1, 9):
            link = links[f"httpupgrade_pref_lb{i}"]
            self.assertIn(f"@lb{i}.nishuonishuo.ccwu.cc:2087?", link)
            self.assertIn(f"sni={DOMAIN}", link)
            self.assertIn(f"host={DOMAIN}", link)
            self.assertIn("type=httpupgrade", link)
            self.assertNotIn("insecure", link)
            self.assertNotIn("pinSHA256", link)
        yaml = sg.clash_yaml(s)
        self.assertEqual(32, yaml.count("· 优选 lb"))  # 节点+组内各 16
        self.assertIn(f"    servername: {DOMAIN}", yaml)

    def test_invalid_stored_domain_ignored_not_crash(self):
        for bad in ("not a domain", "https://x", "-bad-.com", "a..b",
                    "x" * 300 + ".com"):
            links = sg.share_links(settings(bad, httpupgrade=True))
            self.assertEqual(6, len(links), bad)
            self.assertNotIn("优选", sg.clash_yaml(settings(bad)))

    def test_custom_cf_port_followed_non_cf_falls_back(self):
        s = settings(DOMAIN, httpupgrade=True)
        s["ports"]["vmess"] = 8080
        s["ports"]["httpupgrade"] = 8443
        links = sg.share_links(s)
        self.assertEqual("8080", decode_vmess(links["vmess_pref_lb1"])["port"])
        self.assertIn(":8443?", links["httpupgrade_pref_lb1"])
        s["ports"]["vmess"] = 21002
        s["ports"]["httpupgrade"] = 21007
        links = sg.share_links(s)
        self.assertEqual("2086", decode_vmess(links["vmess_pref_lb1"])["port"])
        self.assertIn(":2087?", links["httpupgrade_pref_lb1"])

    def test_disabled_protocol_no_preferred(self):
        s = settings(DOMAIN, httpupgrade=True)
        s["enabled"]["vmess"] = False
        links = sg.share_links(s)
        self.assertFalse(any(k.startswith("vmess_pref") for k in links))
        self.assertTrue(any(k.startswith("httpupgrade_pref")
                            for k in links))


class PanelSettingTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        lb.load_settings(self.dir)

    def test_save_reload_change_clear(self):
        r = lb.set_cf_preferred_domain(
            self.dir, "https://CF.Example.com:2086/path",
            resolver=lambda _d: ["104.16.0.1"])
        self.assertEqual(DOMAIN, r["domain"])
        self.assertEqual("", r["warning"])
        # 重启保留：重新从盘加载
        s = lb.load_settings(self.dir)
        self.assertEqual(DOMAIN, s["cf_preferred_domain"])
        names = [decode_vmess(x)["ps"] for x in
                 base64.b64decode(sg.subscription_base64(s))
                 .decode().splitlines() if x.startswith("vmess://")]
        self.assertTrue(any(n.endswith("· 优选 lb1") for n in names))
        # 改域名订阅跟随
        lb.set_cf_preferred_domain(self.dir, "cf2.example.org",
                                   resolver=lambda _d: ["104.16.0.1"])
        s = lb.load_settings(self.dir)
        vm = decode_vmess(sg.share_links(s)["vmess_pref_lb1"])
        self.assertEqual("cf2.example.org", vm["host"])
        # 清空恢复原订阅
        lb.set_cf_preferred_domain(self.dir, "")
        s = lb.load_settings(self.dir)
        self.assertEqual("", s["cf_preferred_domain"])
        self.assertEqual(6, len(sg.share_links(s)))

    def test_invalid_format_rejected_settings_untouched(self):
        lb.set_cf_preferred_domain(self.dir, DOMAIN,
                                   resolver=lambda _d: ["104.16.0.1"])
        with self.assertRaises(ValueError):
            lb.set_cf_preferred_domain(self.dir, "不是域名!!")
        s = lb.load_settings(self.dir)
        self.assertEqual(DOMAIN, s["cf_preferred_domain"])

    def test_dns_check_warns_but_saves(self):
        r = lb.set_cf_preferred_domain(
            self.dir, DOMAIN, resolver=lambda _d: ["203.0.113.9"])
        self.assertIn("橙色云朵还没打开", r["warning"])
        self.assertEqual(DOMAIN,
                         lb.load_settings(self.dir)["cf_preferred_domain"])
        r = lb.set_cf_preferred_domain(
            self.dir, DOMAIN, resolver=lambda _d: [])
        self.assertIn("解析不到", r["warning"])
        # 原有节点不受影响
        s = lb.load_settings(self.dir)
        self.assertIn("vmess", sg.share_links(s))

    def test_httpupgrade_flag_only_changed_when_given(self):
        lb.set_cf_preferred_domain(self.dir, DOMAIN, httpupgrade=True,
                                   resolver=lambda _d: ["104.16.0.1"])
        # 双端写回口径：不带开关参数，不翻开关
        lb.set_cf_preferred_domain(self.dir, "cf2.example.org",
                                   check=False)
        s = lb.load_settings(self.dir)
        self.assertTrue(s["cf_preferred_httpupgrade"])
        self.assertEqual("cf2.example.org", s["cf_preferred_domain"])

    def test_mask_and_normalize(self):
        self.assertEqual("c***.com", lb.mask_cf_domain(DOMAIN))
        self.assertEqual(DOMAIN, lb.normalize_cf_domain(
            " HTTPS://cf.example.com:443/x?y=1 "))


class WriteBackHttpTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        s = lb.load_settings(self.dir)
        self.token = s["subscription_token"]
        manager._app_api_hits.clear()

    def _serve(self):
        server = manager.DualStackHTTPServer(("127.0.0.1", 0),
                                             manager.Handler)
        runner = threading.Thread(target=server.serve_forever,
                                  daemon=True)
        runner.start()
        self.addCleanup(server.shutdown)
        return server

    def _post(self, server, path, body):
        conn = http.client.HTTPConnection("127.0.0.1",
                                          server.server_port, timeout=5)
        try:
            conn.request("POST", path, json.dumps(body),
                         {"Content-Type": "application/json"})
            res = conn.getresponse()
            return res.status, json.loads(res.read() or b"{}")
        finally:
            conn.close()

    def test_write_back_ok_wrong_token_bad_format(self):
        with mock.patch.object(manager, "DATA_DIR", self.dir):
            server = self._serve()
            code, body = self._post(
                server, f"/app/{self.token}/cf-domain",
                {"domain": DOMAIN})
            self.assertEqual((200, True), (code, body["ok"]))
            s = lb.load_settings(self.dir)
            self.assertEqual(DOMAIN, s["cf_preferred_domain"])
            # 错令牌 404、格式错 400、空域名 400
            code, _ = self._post(server, "/app/" + "x" * 32 + "/cf-domain",
                                 {"domain": DOMAIN})
            self.assertEqual(404, code)
            code, _ = self._post(server, f"/app/{self.token}/cf-domain",
                                 {"domain": "bad domain!"})
            self.assertEqual(400, code)
            code, _ = self._post(server, f"/app/{self.token}/cf-domain",
                                 {"domain": ""})
            self.assertEqual(400, code)
            code, _ = self._post(server, f"/app/{self.token}/cf-domain",
                                 {})
            self.assertEqual(400, code)

    def test_write_back_only_changes_domain(self):
        lb.set_cf_preferred_domain(self.dir, DOMAIN, httpupgrade=True,
                                   resolver=lambda _d: ["104.16.0.1"])
        before = lb.load_settings(self.dir)
        with mock.patch.object(manager, "DATA_DIR", self.dir):
            server = self._serve()
            code, body = self._post(
                server, f"/app/{self.token}/cf-domain",
                {"domain": "cf2.example.org", "httpupgrade": False,
                 "ports": {"vmess": 1}, "subscription_token": "hack"})
            self.assertEqual(200, code)
        after = lb.load_settings(self.dir)
        self.assertEqual("cf2.example.org", after["cf_preferred_domain"])
        self.assertTrue(after["cf_preferred_httpupgrade"])
        self.assertEqual(before["ports"], after["ports"])
        self.assertEqual(before["subscription_token"],
                         after["subscription_token"])
        self.assertEqual(before["uuid"], after["uuid"])

    def test_write_back_rate_limited(self):
        with mock.patch.object(manager, "DATA_DIR", self.dir):
            server = self._serve()
            codes = [self._post(server, f"/app/{self.token}/cf-domain",
                                {"domain": DOMAIN})[0]
                     for _ in range(11)]
            self.assertEqual([200] * 10 + [429], codes)


class PanelUiTest(unittest.TestCase):
    def test_ui_block_present_plain_words(self):
        html = manager.INDEX_HTML
        self.assertIn("Cloudflare 优选域名（可选）", html)
        self.assertIn("lbSaveCfDomain", html)
        self.assertIn("橙色云朵", html)


if __name__ == "__main__":
    unittest.main()
