"""云上老兵 · 家宽版 v0.1 原型：sing-box 六协议配置生成器（独立实现）。

出站分工（用户定的卖点）：
- Hysteria2 与 VLESS HTTPUpgrade 默认直连（极速节点，机房 IP；
  HTTPUpgrade 是 TCP 兜底，Hy2 晚高峰 UDP 被限 -1 时顶上，且能套 CF 优选）
- 其余协议默认走家宽 SOCKS5（住宅 IP），kill-switch：家宽组无 direct 回落
- 面板可逐协议切换出口，重新生成配置
"""
import base64
import json
import secrets
import string
import urllib.parse
import uuid as uuidlib

PROTOCOLS = [
    # key, 显示名, 默认出口, 默认端口
    ("vless", "VLESS Reality", "home", 21001),
    ("vmess", "VMess WS", "home", 2086),
    ("hy2", "Hysteria2", "direct", 443),
    ("tuic", "TUIC5", "home", 21004),
    ("anytls", "AnyTLS", "home", 21005),
    ("httpupgrade", "VLESS HTTPUpgrade", "direct", 2087),
    # SOCKS5 入站保留生成（手动可用），但不进订阅链接/短链/Clash
    ("socks", "SOCKS5", "home", 21006),
]
EXIT_LABEL = {"direct": "直连极速", "home": "家宽"}

# Hysteria2 Brutal 带宽声明（Mbps）：服务端入站与订阅链接必须同时带，
# 缺一端就回落 BBR、跑不出 Brutal 的抗丢包吞吐（2026-12-22 美国机实测：
# 两端都没带时 Hy2 只有约 13 MB/s）。数值是声明上限而非限速，
# 客户端实际带宽更低时可在客户端节点里改小，避免 Brutal 过冲丢包。
HY2_UP_MBPS = 100
HY2_DOWN_MBPS = 500

# 能套 CF 的两条协议默认走 CF 代理端口（VMess 明文 WS=2086 HTTP 口、
# HTTPUpgrade TLS=2087 HTTPS 口），装完加橙云域名即可套优选，不用改端口。
OLD_CF_DEFAULT_PORTS = {"vmess": 21002, "httpupgrade": 21007}


def migrate_cf_ports(s, port_free=lambda port: True):
    """存量迁移：旧默认端口自动迁到 CF 端口，手动改过的非默认端口不动。

    port_free(port)->bool 查占用（面板传 socket 绑定检测）。被占则保留
    旧端口。返回 notices 列表 [{key,from,to,ok,reason}]，供面板/更新提示。
    """
    ports = s.setdefault("ports", {})
    defaults = {k: p for k, _, _, p in PROTOCOLS}
    notices = []
    for key, old in OLD_CF_DEFAULT_PORTS.items():
        new = defaults[key]
        cur = ports.get(key)
        if cur == new:
            continue
        if cur is not None and int(cur) != old:
            continue  # 用户手动改过，不动
        conflict = [k for k, v in ports.items()
                    if k != key and v is not None and int(v) == new]
        if conflict:
            ports[key] = old
            notices.append({"key": key, "from": old, "to": new, "ok": False,
                            "reason": f"端口 {new} 已被 {conflict[0]} 占用"})
        elif not port_free(new):
            ports[key] = old
            notices.append({"key": key, "from": old, "to": new, "ok": False,
                            "reason": f"端口 {new} 被其他服务占用"})
        else:
            ports[key] = new
            notices.append({"key": key, "from": old, "to": new, "ok": True,
                            "reason": ""})
    return notices



def _x25519_keypair():
    """纯 Python 生成 Reality X25519 密钥对（无第三方依赖，安装即用）。"""
    p = 2**255 - 19
    k = bytearray(secrets.token_bytes(32))
    k[0] &= 248; k[31] &= 127; k[31] |= 64
    n = int.from_bytes(k, "little")
    x1, x2, z2, x3, z3, swap = 9, 1, 0, 9, 1, 0
    for t in range(254, -1, -1):
        bit = (n >> t) & 1
        swap ^= bit
        if swap:
            x2, x3 = x3, x2; z2, z3 = z3, z2
        swap = bit
        a = (x2 + z2) % p; aa = a * a % p; b = (x2 - z2) % p; bb = b * b % p
        e = (aa - bb) % p; c = (x3 + z3) % p; d = (x3 - z3) % p
        da = d * a % p; cb = c * b % p
        x3 = (da + cb) ** 2 % p; z3 = x1 * (da - cb) ** 2 % p
        x2 = aa * bb % p; z2 = e * (aa + 121665 * e) % p
    if swap:
        x2, x3 = x3, x2; z2, z3 = z3, z2
    pub = (x2 * pow(z2, p - 2, p)) % p
    enc = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
    return enc(bytes(k)), enc(pub.to_bytes(32, "little"))


def alnum_password(length=24):
    """纯字母数字密码，避免符号在客户端解析中出问题。"""
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def default_settings(host="YOUR_SERVER_IP"):
    priv, pub = _x25519_keypair()
    return {
        "host": host,
        "uuid": str(uuidlib.uuid4()),
        "password": secrets.token_urlsafe(18),
        "socks_username": "laobing",
        "socks_password": alnum_password(),
        "reality_private_key": priv,
        "reality_public_key": pub,
        "reality_short_id": secrets.token_hex(4),
        "reality_sni": "apple.com",
        # TLS 协议（Hy2/TUIC/AnyTLS）证书：有域名正规证书时 tls_insecure=False，
        # 订阅不带 insecure（新版 Xray 已移除 allowInsecure，带了 v2rayN 内核起不来）
        "tls_sni": "",
        "tls_host": "",
        "tls_insecure": True,
        "tls_pin_sha256": "",  # 自签档证书指纹，Hy2 链接 pinSHA256
        "cert_path": "cert.pem",
        "key_path": "key.pem",
        "home_socks": {"server": "127.0.0.1", "port": 8500,
                       "username": "", "password": ""},
        "exits": {k: d for k, _, d, _ in PROTOCOLS},
        "ports": {k: p for k, _, _, p in PROTOCOLS},
        "enabled": {k: True for k, _, _, _ in PROTOCOLS},
    }


def node_name(key, settings):
    label = dict((k, n) for k, n, _, _ in PROTOCOLS)[key]
    dflt = dict((k, d) for k, _, d, _ in PROTOCOLS)[key]
    return f"云上老兵-{label}-{EXIT_LABEL[settings['exits'].get(key, dflt)]}"


def build_config(s, listen="0.0.0.0"):
    inbounds = []
    if s["enabled"]["vless"]:
        inbounds.append({
            "type": "vless", "tag": "in-vless", "listen": listen,
            "listen_port": s["ports"]["vless"],
            "users": [{"uuid": s["uuid"], "flow": "xtls-rprx-vision"}],
            "tls": {"enabled": True, "server_name": s["reality_sni"],
                    "reality": {"enabled": True,
                                "handshake": {"server": s["reality_sni"],
                                              "server_port": 443},
                                "private_key": s["reality_private_key"],
                                "short_id": [s["reality_short_id"]]}},
        })
    if s["enabled"]["vmess"]:
        inbounds.append({
            "type": "vmess", "tag": "in-vmess", "listen": listen,
            "listen_port": s["ports"]["vmess"],
            "users": [{"uuid": s["uuid"], "alterId": 0}],
            "transport": {"type": "ws", "path": "/vmess"},
        })
    tls = {"enabled": True, "certificate_path": s["cert_path"],
           "key_path": s["key_path"]}
    if s["enabled"]["hy2"]:
        inbounds.append({
            "type": "hysteria2", "tag": "in-hy2", "listen": listen,
            "listen_port": s["ports"]["hy2"],
            "users": [{"password": s["password"]}], "tls": dict(tls),
            "up_mbps": HY2_DOWN_MBPS, "down_mbps": HY2_UP_MBPS,
        })
    if s["enabled"]["tuic"]:
        inbounds.append({
            "type": "tuic", "tag": "in-tuic", "listen": listen,
            "listen_port": s["ports"]["tuic"],
            "users": [{"uuid": s["uuid"], "password": s["password"]}],
            "congestion_control": "bbr", "tls": dict(tls, alpn=["h3"]),
        })
    if s["enabled"]["anytls"]:
        inbounds.append({
            "type": "anytls", "tag": "in-anytls", "listen": listen,
            "listen_port": s["ports"]["anytls"],
            "users": [{"password": s["password"]}], "tls": dict(tls),
        })
    if s["enabled"].get("httpupgrade", True):
        # VLESS+HTTPUpgrade：TCP 兜底（Hy2 UDP 高峰 -1 时顶上）+ 可套 CF。
        # transport 不写 host：直连 Host=tls_sni、套 CF Host=用户橙云域名都收，
        # 靠 path + UUID 鉴权。TLS 复用证书档位（正规/自签 pinSHA256）。
        inbounds.append({
            "type": "vless", "tag": "in-httpupgrade", "listen": listen,
            "listen_port": s["ports"].get("httpupgrade", 2087),
            "users": [{"uuid": s["uuid"]}],
            "transport": {"type": "httpupgrade", "path": "/httpupgrade"},
            "tls": dict(tls),
        })


    if s["enabled"].get("socks", True):
        inbounds.append({
            "type": "socks", "tag": "in-socks", "listen": listen,
            "listen_port": s["ports"].get("socks", 21006),
            "users": [{"username": s.get("socks_username", "laobing"),
                       "password": s.get("socks_password", "")}],
        })

    home = {"type": "socks", "tag": "home",
            "server": s["home_socks"]["server"],
            "server_port": s["home_socks"]["port"], "version": "5"}
    if s["home_socks"].get("username"):
        home["username"] = s["home_socks"]["username"]
        home["password"] = s["home_socks"]["password"]

    rules = []
    for key, _, dflt_exit, _ in PROTOCOLS:
        if s["enabled"].get(key, True):
            rules.append({"inbound": [f"in-{key}"],
                          "outbound": s["exits"].get(key, dflt_exit)})
    return {
        "log": {"level": "warn", "timestamp": True},
        # DNS 走 TCP 经家宽 socks：不依赖 UDP ASSOCIATE（空闲关联被回收/
        # 隧道切换后旧关联黑洞都会让 UDP DNS 失败，进而 Reality 握手
        # 解析 apple.com 失败）。TCP CONNECT 每次新建、绑 tun0，
        # kill-switch 语义不变：家宽断则 DNS 断，绝不回落直连解析。
        "dns": {"servers": [{"type": "tcp", "tag": "remote",
                             "server": "8.8.8.8", "detour": "home"}],
                "final": "remote", "strategy": "ipv4_only"},
        "inbounds": inbounds,
        "outbounds": [{"type": "direct", "tag": "direct"}, home],
        # kill-switch：final 指向家宽，家宽断线即断，不回落机房 IP；
        # 直连只允许被显式规则命中的协议（默认 Hysteria2）
        "route": {"rules": rules, "final": "home",
                  "auto_detect_interface": True},
    }


def _tls_params(s):
    """TLS 协议订阅参数：正规证书时不带 insecure（Xray 已移除 allowInsecure）。"""
    host = s.get("tls_host") or s["host"]
    sni = s.get("tls_sni") or s["reality_sni"]
    insecure = bool(s.get("tls_insecure", True))
    return host, sni, insecure


def share_links(s):
    host, u, pw = s["host"], s["uuid"], s["password"]
    tls_host, tls_sni, tls_insecure = _tls_params(s)
    links = {}
    if s["enabled"]["vless"]:
        links["vless"] = (
            f"vless://{u}@{host}:{s['ports']['vless']}?encryption=none"
            f"&flow=xtls-rprx-vision&security=reality&sni={s['reality_sni']}"
            f"&fp=chrome&pbk={s['reality_public_key']}"
            f"&sid={s['reality_short_id']}&type=tcp#{node_name('vless', s)}")
    if s["enabled"]["vmess"]:
        vm = {"v": "2", "ps": node_name("vmess", s), "add": host,
              "port": str(s["ports"]["vmess"]), "id": u, "aid": "0",
              "scy": "auto", "net": "ws", "type": "none", "host": "",
              "path": "/vmess", "tls": "", "sni": ""}
        links["vmess"] = "vmess://" + base64.b64encode(
            json.dumps(vm).encode()).decode()
    if s["enabled"]["hy2"]:
        # Hy2 在 v2rayN 走 Xray 内核：新版已移除 allowInsecure，
        # insecure=1 会让内核拒绝启动（延迟 -1）。自签档改用
        # pinSHA256 证书指纹固定（insecure=0），正规证书两者都不带。
        pin = str(s.get("tls_pin_sha256") or "")
        if tls_insecure and pin:
            q = f"sni={tls_sni}&insecure=0&pinSHA256={pin}"
        else:
            q = f"sni={tls_sni}" + ("&insecure=1" if tls_insecure else "")
        links["hy2"] = (f"hysteria2://{pw}@{tls_host}:{s['ports']['hy2']}"
                        f"?{q}&upmbps={HY2_UP_MBPS}&downmbps={HY2_DOWN_MBPS}"
                        f"#{node_name('hy2', s)}")
    if s["enabled"]["tuic"]:
        q = ("congestion_control=bbr&udp_relay_mode=native"
             f"&alpn=h3&sni={tls_sni}"
             + ("&allow_insecure=1" if tls_insecure else ""))
        links["tuic"] = (f"tuic://{u}:{pw}@{tls_host}:{s['ports']['tuic']}"
                         f"?{q}#{node_name('tuic', s)}")
    if s["enabled"]["anytls"]:
        q = f"sni={tls_sni}" + ("&insecure=1" if tls_insecure else "")
        links["anytls"] = (f"anytls://{pw}@{tls_host}:{s['ports']['anytls']}"
                           f"?{q}#{node_name('anytls', s)}")
    if s["enabled"].get("httpupgrade", True):
        # 与 Hy2 同口径：自签档 pinSHA256 指纹固定（Xray 已移除 allowInsecure），
        # 正规证书不带 insecure。host=TLS SNI，套 CF 时用户改地址+Host+SNI。
        pin = str(s.get("tls_pin_sha256") or "")
        if tls_insecure and pin:
            q = f"security=tls&sni={tls_sni}&fp=chrome&insecure=0&pinSHA256={pin}"
        else:
            q = f"security=tls&sni={tls_sni}&fp=chrome" + ("&insecure=1" if tls_insecure else "")
        links["httpupgrade"] = (
            f"vless://{u}@{tls_host}:{s['ports'].get('httpupgrade', 2087)}"
            f"?encryption=none&{q}&type=httpupgrade&host={tls_sni}"
            f"&path=%2Fhttpupgrade#{node_name('httpupgrade', s)}")
    return links


def socks_link(s):
    """SOCKS5 节点链接：入站保留生成，但不进订阅，面板单独复制。"""
    cred = (urllib.parse.quote(str(s.get("socks_username", "laobing")), safe="")
            + ":" + urllib.parse.quote(str(s.get("socks_password", "")), safe=""))
    return (f"socks://{cred}@{s['host']}:{s['ports'].get('socks', 21006)}"
            f"#{urllib.parse.quote(node_name('socks', s))}")


def subscription_base64(s):
    return base64.b64encode(
        "\n".join(share_links(s).values()).encode()).decode()


def clash_yaml(s):
    host, u, pw = s["host"], s["uuid"], s["password"]
    tls_host, tls_sni, tls_insecure = _tls_params(s)
    lines = ["proxies:"]
    if s["enabled"]["vless"]:
        lines += [f"  - name: {node_name('vless', s)}", "    type: vless",
                  f"    server: {host}", f"    port: {s['ports']['vless']}",
                  f"    uuid: {u}", "    network: tcp", "    tls: true",
                  "    udp: true", "    flow: xtls-rprx-vision",
                  f"    servername: {s['reality_sni']}",
                  "    reality-opts:",
                  f"      public-key: {s['reality_public_key']}",
                  f"      short-id: {s['reality_short_id']}",
                  "    client-fingerprint: chrome"]
    if s["enabled"]["vmess"]:
        lines += [f"  - name: {node_name('vmess', s)}", "    type: vmess",
                  f"    server: {host}", f"    port: {s['ports']['vmess']}",
                  f"    uuid: {u}", "    alterId: 0", "    cipher: auto",
                  "    network: ws", "    ws-opts:", "      path: /vmess"]
    if s["enabled"]["hy2"]:
        lines += [f"  - name: {node_name('hy2', s)}", "    type: hysteria2",
                  f"    server: {tls_host}", f"    port: {s['ports']['hy2']}",
                  f"    password: {pw}", f"    sni: {tls_sni}",
                  f'    up: "{HY2_UP_MBPS} Mbps"',
                  f'    down: "{HY2_DOWN_MBPS} Mbps"']
        if tls_insecure and s.get("tls_pin_sha256"):
            lines.append(f"    fingerprint: {s['tls_pin_sha256']}")
        elif tls_insecure:
            lines.append("    skip-cert-verify: true")
    if s["enabled"]["tuic"]:
        lines += [f"  - name: {node_name('tuic', s)}", "    type: tuic",
                  f"    server: {tls_host}", f"    port: {s['ports']['tuic']}",
                  f"    uuid: {u}", f"    password: {pw}",
                  f"    sni: {tls_sni}", "    alpn: [h3]",
                  "    congestion-controller: bbr"]
        if tls_insecure:
            lines.append("    skip-cert-verify: true")
    if s["enabled"]["anytls"]:
        lines += [f"  - name: {node_name('anytls', s)}", "    type: anytls",
                  f"    server: {tls_host}", f"    port: {s['ports']['anytls']}",
                  f"    password: {pw}", f"    sni: {tls_sni}"]
        if tls_insecure:
            lines.append("    skip-cert-verify: true")
    if s["enabled"].get("httpupgrade", True):
        # mihomo 口径：network: ws + ws-opts.v2ray-http-upgrade: true
        lines += [f"  - name: {node_name('httpupgrade', s)}", "    type: vless",
                  f"    server: {tls_host}",
                  f"    port: {s['ports'].get('httpupgrade', 2087)}",
                  f"    uuid: {u}", "    network: ws", "    tls: true",
                  "    udp: true", f"    servername: {tls_sni}",
                  "    client-fingerprint: chrome", "    ws-opts:",
                  "      path: /httpupgrade",
                  "      v2ray-http-upgrade: true",
                  "      headers:", f"        Host: {tls_sni}"]
        if tls_insecure and s.get("tls_pin_sha256"):
            lines.append(f"    fingerprint: {s['tls_pin_sha256']}")
        elif tls_insecure:
            lines.append("    skip-cert-verify: true")
    names = [node_name(k, s) for k, _, _, _ in PROTOCOLS
             if k != "socks" and s["enabled"].get(k, True)]
    lines += ["proxy-groups:", "  - name: 云上老兵", "    type: select",
              "    proxies:"] + [f"      - {n}" for n in names]
    lines += ["rules:", "  - MATCH,云上老兵"]
    return "\n".join(lines) + "\n"
