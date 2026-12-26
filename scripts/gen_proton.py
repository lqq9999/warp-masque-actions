#!/usr/bin/env python3
"""登录 Proton，产出一段可粘贴进 Worker 的凭据文本。

Worker 不碰 Proton 登录（那会触发风控），只消费这段文本。
证书最长 7 天，过期重跑本流水线换新的。

用法: PROTON_USER=x PROTON_PASS=y python3 gen_proton.py <输出目录>
"""
import asyncio, base64, hashlib, json, os, platform, re, sys, time
import urllib.request
# proton / cryptography 只在 main() 里用，延迟到函数内导入，
# 这样离线测试选服逻辑时不用装这两个包。

# 只挑这些国家的落地，够用且不会让配置爆炸
WANT = {"JP": "日本", "SG": "新加坡", "US": "美国", "NL": "荷兰",
        "CH": "瑞士", "CA": "加拿大", "PL": "波兰", "RO": "罗马尼亚",
        "NO": "挪威", "MX": "墨西哥"}
PER_COUNTRY = 3     # 每国取几台
IPV6_FEATURE = 16   # Features 位掩码里的 IPv6 支持位

# Proton 会按 appversion 拒绝太旧的客户端（HTTP 422 / Code 5003），
# 所以每次运行时去官方 api-core 仓库拉最新版本号，不再写死。
# 拉不到时用内置版本兜底（2026-12-21 时的最新版）。
FALLBACK_CLIENT_VERSION = "7.0.0"
VERSIONS_URL = ("https://raw.githubusercontent.com/ProtonVPN/"
                "python-proton-vpn-api-core/stable/versions.yml")


def latest_client_version() -> str:
    """取官方 api-core 的最新版本号，取不到就用内置版本。"""
    pinned = os.environ.get("PROTON_CLIENT_VERSION", "").strip()
    if re.fullmatch(r"\d+\.\d+\.\d+", pinned):
        return pinned
    try:
        req = urllib.request.Request(
            VERSIONS_URL, headers={"User-Agent": "warp-masque-actions"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            text = resp.read().decode("utf-8", "replace")
        m = re.search(r"^version:\s*(\d+\.\d+\.\d+)\s*$", text, re.M)
        if m:
            return m.group(1)
        print("versions.yml 里没解析到版本号，用内置版本")
    except Exception as e:
        print(f"拉取最新客户端版本失败，用内置版本 "
              f"{FALLBACK_CLIENT_VERSION}：{e}")
    return FALLBACK_CLIENT_VERSION


def ed25519_to_wg(raw_sk: bytes) -> str:
    """Proton 的 wg 私钥是从 Ed25519 私钥推的：SHA512 前 32 字节 + clamp。"""
    h = bytearray(hashlib.sha512(raw_sk).digest()[:32])
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    return base64.b64encode(bytes(h)).decode()


def _is_online(obj) -> bool:
    """Status=1 在线、0 离线。字段缺失/为 None 时当在线，兼容旧数据不误杀。"""
    status = (obj or {}).get("Status")
    return status is None or status != 0


def _pick_physical(logical):
    """同 logical 内选第一个在线且带公钥+EntryIP 的 physical，
    不再无条件取 Servers[0]（它可能已离线）。选不到返回 None。"""
    for phys in logical.get("Servers") or []:
        if not _is_online(phys):
            continue
        if phys.get("X25519PublicKey") and phys.get("EntryIP"):
            return phys
    return None


def _has_ipv6(logical, phys) -> bool:
    features = (logical.get("Features") or 0) | (phys.get("Features") or 0)
    return bool(features & IPV6_FEATURE)


def select_servers(logicals, want=None, per_country=PER_COUNTRY):
    """从 logicals 列表挑免费落地，每国 per_country 台。

    - 只选 Tier 0、目标国家、logical 在线的；
    - physical 选第一个在线的（见 _pick_physical）；
    - 同国家内 EntryIP 去重，避免三台其实是同一入口；
    - 排序以 Score 为主（越小越好），IPv6 支持只在同一 Score 档位
      （整数档）内优先，不为它选到明显更差/高负载的服务器；
      同档同 IPv6 时再比 Score、Load。
    返回 blob v1 的 servers 列表（多带 domain 字段，Worker 暂不用）。
    """
    want = WANT if want is None else want
    candidates = []
    for srv in logicals or []:
        if srv.get("Tier") != 0:
            continue
        cc = srv.get("ExitCountry")
        if cc not in want or not _is_online(srv):
            continue
        phys = _pick_physical(srv)
        if phys is None:
            continue
        score = srv.get("Score")
        score = 99 if score is None else score
        load = srv.get("Load")
        candidates.append((
            int(score),                       # Score 档位
            0 if _has_ipv6(srv, phys) else 1,  # 档内 IPv6 优先
            score,
            100 if load is None else load,
            cc, phys,
        ))
    candidates.sort(key=lambda c: c[:4])

    picked, by_cc, seen_ip = [], {}, {}
    for _, _, _, _, cc, phys in candidates:
        if by_cc.get(cc, 0) >= per_country:
            continue
        ip = phys["EntryIP"]
        if ip in seen_ip.setdefault(cc, set()):
            continue
        seen_ip[cc].add(ip)
        by_cc[cc] = by_cc.get(cc, 0) + 1
        picked.append({
            "name": f"{want[cc]}{by_cc[cc]}",
            "cc": cc, "ip": ip, "port": 51820,
            "pub": phys["X25519PublicKey"],
            "domain": phys.get("Domain") or "",
        })
    return picked


async def main():
    from proton.session import Session
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives import serialization

    outdir = sys.argv[1] if len(sys.argv) > 1 else "dist"
    version = latest_client_version()
    arch = platform.machine().replace("_", "-") or "x86-64"
    appversion = f"linux-vpn-gui@{version}+{arch}"
    print(f"当前使用的 appversion: {appversion}")
    s = Session(appversion=appversion,
                user_agent=f"ProtonVPN/{version} (Linux; ubuntu/24.04)")

    if not await s.async_authenticate(os.environ["PROTON_USER"],
                                      os.environ["PROTON_PASS"]):
        sys.exit("登录失败：账号密码不对，或触发了风控（等十几分钟再试）")
    print("登录成功")

    vpn = (await s.async_api_request("/vpn/v2")).get("VPN", {})
    print(f"套餐 {vpn.get('PlanName')} / Tier {vpn.get('MaxTier')} / 最大连接 {vpn.get('MaxConnect')}")

    # 申请证书。Duration 写多久都封顶 7 天，实测过
    sk = ed25519.Ed25519PrivateKey.generate()
    pem = sk.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    raw = sk.private_bytes(serialization.Encoding.Raw,
                           serialization.PrivateFormat.Raw,
                           serialization.NoEncryption())
    cert = await s.async_api_request("/vpn/v1/certificate", jsondata={
        "ClientPublicKey": pem, "Mode": "session",
        "Duration": "10080 min", "DeviceName": "worker",
    })
    exp = cert["ExpirationTime"]
    wg_sk = ed25519_to_wg(raw)
    print(f"证书到期 {time.strftime('%F %T', time.gmtime(exp))} UTC "
          f"（{(exp - time.time()) / 86400:.1f} 天）")

    # 服务器列表，只要免费的；选服细节见 select_servers
    lg = await s.async_api_request("/vpn/logicals")
    picked = select_servers(lg["LogicalServers"])
    by_cc = {}
    for srv in picked:
        by_cc[srv["cc"]] = by_cc.get(srv["cc"], 0) + 1

    print(f"选中 {len(picked)} 台，覆盖 {len(by_cc)} 国: "
          + " ".join(f"{c}x{n}" for c, n in sorted(by_cc.items())))

    payload = {
        "v": 1,
        "privateKey": wg_sk,
        "expiresAt": exp,
        "generatedAt": int(time.time()),
        "servers": picked,
    }

    os.makedirs(outdir, exist_ok=True)
    # 压成一行 base64，方便整段复制粘贴，不会被换行搞乱
    blob = base64.b64encode(
        json.dumps(payload, separators=(",", ":")).encode()).decode()

    with open(os.path.join(outdir, "proton-blob.txt"), "w") as f:
        f.write(blob + "\n")
    with open(os.path.join(outdir, "proton.json"), "w") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)

    print(f"\n已生成 {outdir}/proton-blob.txt（{len(blob)} 字符）")
    print("把这段整个复制，粘贴到 Worker 管理页的 Proton 凭据框即可。")


if __name__ == "__main__":
    asyncio.run(main())
