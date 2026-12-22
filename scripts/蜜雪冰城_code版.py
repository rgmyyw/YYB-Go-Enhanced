#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# name: 蜜雪冰城
# cron: 18 20 * * *
# new Env('蜜雪冰城');

# ========== 企业微信推送配置（可选） ==========
QYWX_TOKEN = __import__("os").getenv("QYWX_TOKEN", "")  # 企业微信机器人 Webhook key（机器人地址 ?key= 后面的值，留空不推送）

# ==========================================================
# 功能说明：code 换 token（含缓存与自动刷新）
# 机制：本地 code 服务获取微信 code → 换取 token → 缓存到本地 JSON；
#       下次运行先读取缓存 token，并调用用户信息接口验证是否仍有效；
#       有效则直接复用（无需再获取 code）；失效或过期则重新获取 code 自动刷新。
# ==========================================================


"""
蜜雪冰城小程序动态 code 版

🔧 2026-12-22 排查记录：
   ① 解包 2.8.79/2.8.80 两版小程序，复刻新版校验（全请求 version 头 + s=3 + MD5 签名
      salt_weixin + 4 段 int32 绝对值变换，见 enhance_sign），旧 RSA-SHA256 签名已删除。
   ② 实测 2.8.80 版 + 真机手动签到同样被拒"请升级至最新版本"——原生 signin 端点已被
      服务端整体关停（9 月起社区脚本全部失效，wxsign 项目也放弃 signin），非客户端问题。
   ③ 替代方案：新增兑吧「雪王币抽奖」每日免费抽（会员权益 activityType=1013 入口 →
      duiba 免密登录 → JS 挑战 Node 沙箱取 token → luck/draw.do），链路口径来自
      wxsign 项目 2026-09-27 真机实测。活动规则禁止机器人，是否自动跑自行权衡。
   签名实现已与包内 JS 逐字节对拍一致；抽奖链路待真机复验。
   保留 signin 调用：服务端若恢复即自动生效。

功能：
  1. 本地 code 服务获取微信 code
  2. /v1/app/code2Session + /v1/app/regByUnionid 两步登录（MD5 签名）
  3. 每日签到（领雪王币）
  4. 雪王铺活动访问
  5. 查询雪王币余额
  6. 品赞代理，业务请求优先代理，失败直连兜底

环境变量：
  PLUSPLUS_TOKEN    PushPlus token，可选
  QYWX_TOKEN        企业微信机器人 Webhook key，可选（机器人地址 ?key= 后面的值）
  PROXY_API         品赞代理提取 API，可选
  PROXY_TYPE        http / socks5，默认 http

依赖：
  pip install requests
"""

import hashlib
import json
import os
import random
import re
import shutil
import tempfile
import time
import traceback
from datetime import datetime
from typing import Any, Dict, List, Tuple
from urllib.parse import quote, urlparse

import requests


APP_NAME = "蜜雪冰城小程序"
APPID = "wx7696c66d2245d107"

SERVERS = [
    "127.0.0.1:8088",
]
if os.getenv("CODE_SERVER"):
    SERVERS = [os.getenv("CODE_SERVER")]

PLUSPLUS_TOKEN = os.getenv("PLUSPLUS_TOKEN", "")
PROXY_API = os.getenv("PROXY_API", "")
PROXY_TYPE = os.getenv("PROXY_TYPE", "http").lower()

PROXY_RETRY_TIMES = 3
PROXY_VALIDATE_URL = "http://httpbin.org/ip"
PROXY_FETCH_INTERVAL = 3
ENABLE_DIRECT_FALLBACK = True
REQUEST_TIMEOUT = 30

BASE_URL = "https://mxsa.mxbc.net"
API_BASE = f"{BASE_URL}/api"
APP_ID = "d82be6bbc1da11eb9dd000163e122ecb"  # 蜜雪业务 appId（签名用）
APP_VERSION = "2.8.80"  # 解包 wx7696c66d2245d107 小程序包所得；2.8.80 起 signin 闸门要求此版本（实测 2.8.79 被拒）
SALT_WEIXIN = "0d787c102fe2f7b4279af8925819d5fd"  # 新版 MD5 签名盐（包内 @/config/index）
SIGN_VERSION = 3  # 请求参数 s=3（服务端按 s 判签名算法版本，旧 RSA 客户端无 s 被版本闸门拦截）

CODE2SESSION_URL = f"{API_BASE}/v1/app/code2Session"
REG_BY_UNIONID_URL = f"{API_BASE}/v1/app/regByUnionid"
CUSTOMER_INFO_URL = f"{API_BASE}/v1/customer/info"
SIGNIN_URL = f"{API_BASE}/v1/customer/signin"
DUIBA_LOGIN_URL = f"{API_BASE}/v1/duiba/getLoginUrl"

COOKIE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mxbccookie.json")

# 兑吧「雪王币抽奖」每日免费抽（原生 signin 已被服务端关停，见文件头说明）
MEMBER_RIGHTS_URL = f"{API_BASE}/v2/memberRights/mainPage/levels"
DUIBA_MOBILE_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 13_2_3 like Mac OS X)mxsa_mxbc"
LOTTERY_ACTIVITY_TYPE = 1013  # 雪王币抽奖（会员权益），wxsign 2026-09-27 实测口径
NODE_TOKEN_RUNNER = r"""
const vm = require('vm'), fs = require('fs');
const ctx = vm.createContext({});
ctx.window = ctx; ctx.globalThis = ctx;
ctx.document = { createElement: () => ({ set innerHTML(code) { vm.runInContext(code, ctx); } }), head: { appendChild() {}, removeChild() {} } };
ctx.location = { href: 'https://76177-activity.dexfu.cn/' };
ctx.navigator = { userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 13_2_3 like Mac OS X) mxsa_mxbc' };
ctx.setTimeout = () => {};
const names = () => new Set(Object.getOwnPropertyNames(ctx).filter(k => typeof ctx[k] === 'function'));
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), ctx);   // getTokenKey JS（解码器等辅助函数）
const afterKey = names();
vm.runInContext(fs.readFileSync(process.argv[3], 'utf8'), ctx);   // getToken JS（定义产出 token 的函数）
const candidates = [...names()].filter(k => !afterKey.has(k));
if (ctx.window.aWlgXsMotnsZuy) candidates.unshift('aWlgXsMotnsZuy');  // vendors.js 硬编码调用名
for (const name of [...new Set(candidates)]) {
  try { const t = ctx[name](); if (t) { process.stdout.write(String(t)); process.exit(0); } } catch (e) {}
}
process.exit(1);
"""


def now_text() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def sleep(seconds: float) -> None:
    time.sleep(seconds)


def mask(value: Any) -> str:
    value = str(value or "")
    if len(value) <= 12:
        return value
    return f"{value[:6]}...{value[-6:]}"


def mask_phone(phone: Any) -> str:
    phone = str(phone or "")
    if len(phone) == 11:
        return f"{phone[:3]}****{phone[7:]}"
    return phone


def json_preview(data: Any, limit: int = 800) -> str:
    try:
        return json.dumps(data, ensure_ascii=False)[:limit]
    except Exception:
        return str(data)[:limit]


def to_float(value: Any) -> float:
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def safe_data(resp: Dict[str, Any]) -> Dict[str, Any]:
    """Safely extract 'data' from an API response, handling null/missing."""
    return resp.get("data") or {}


def log_title() -> None:
    print()
    print("╔" + "═" * 50 + "╗")
    print("║ 🍦 蜜雪冰城小程序动态 code 版                 ║")
    print(f"║ 🕒 启动时间: {now_text():<32}║")
    print(f"║ 🔢 账号数量: {len(SERVERS):<34}║")
    print("╚" + "═" * 50 + "╝")


def log_account_header(index: int, total: int, server: str) -> None:
    print()
    print("┌" + "─" * 50 + "┐")
    print(f"│ 🧩 账号 {index} / {total:<37}│")
    print(f"│ 🌍 来源 {server:<40}│")
    print("└" + "─" * 50 + "┘")


def direct_session() -> requests.Session:
    session = requests.Session()
    session.trust_env = False
    return session


_PROXY_API_DISABLED_REASON = ""


def parse_proxy_response(text: Any) -> Dict[str, Any] | None:
    global _PROXY_API_DISABLED_REASON
    if not isinstance(text, str):
        text = json.dumps(text, ensure_ascii=False)

    text = text.strip()
    if not text:
        return None

    if text.startswith(("{", "[")):
        try:
            data = json.loads(text)
            proxy_obj = None
            if isinstance(data, dict):
                raw_data = data.get("data")
                if isinstance(raw_data, list) and raw_data:
                    proxy_obj = raw_data[0]
                elif isinstance(raw_data, dict):
                    if isinstance(raw_data.get("list"), list) and raw_data["list"]:
                        proxy_obj = raw_data["list"][0]
                    elif isinstance(raw_data.get("proxy_list"), list) and raw_data["proxy_list"]:
                        proxy_obj = raw_data["proxy_list"][0]
                    else:
                        proxy_obj = raw_data
                elif data.get("ip") and data.get("port"):
                    proxy_obj = data
                elif isinstance(data.get("result"), dict):
                    proxy_obj = data["result"]

                if isinstance(proxy_obj, str) and ":" in proxy_obj:
                    text = proxy_obj.strip()
                    proxy_obj = None

                if isinstance(proxy_obj, dict):
                    host = proxy_obj.get("ip") or proxy_obj.get("host")
                    port = proxy_obj.get("port")
                    if host and port and str(port).isdigit() and 1 <= int(port) <= 65535:
                        return {
                            "host": str(host).strip(),
                            "port": int(port),
                            "username": str(proxy_obj.get("user") or proxy_obj.get("username") or proxy_obj.get("account") or ""),
                            "password": str(proxy_obj.get("pass") or proxy_obj.get("password") or ""),
                        }
                msg = str(data.get("message") or data.get("msg") or "").strip()
                if msg and any(k in msg for k in ("白名单", "业务已关闭", "余额", "套餐", "过期", "禁用", "不存在")):
                    _PROXY_API_DISABLED_REASON = msg
            return None
        except Exception:
            return None

    if text.startswith("<"):
        return None

    first_line = text.splitlines()[0].strip()
    if ":" in first_line:
        parts = first_line.split(":")
        if len(parts) >= 2 and parts[0].strip() and parts[1].strip().isdigit():
            port_num = int(parts[1].strip())
            if 1 <= port_num <= 65535:
                return {
                    "host": parts[0].strip(),
                    "port": port_num,
                    "username": parts[2].strip() if len(parts) > 2 else "",
                    "password": parts[3].strip() if len(parts) > 3 else "",
                }

    return None


def build_proxy_dict(proxy_info: Dict[str, Any] | None) -> Dict[str, str] | None:
    if not proxy_info:
        return None

    host = proxy_info["host"]
    port = proxy_info["port"]
    username = proxy_info.get("username", "")
    password = proxy_info.get("password", "")

    auth = ""
    if username and password:
        auth = f"{quote(username)}:{quote(password)}@"

    scheme = "socks5" if PROXY_TYPE == "socks5" else "http"
    proxy_url = f"{scheme}://{auth}{host}:{port}"

    print(f"🛠️ [代理] 生成 {scheme.upper()} 代理 {host}:{port}")

    return {
        "http": proxy_url,
        "https": proxy_url,
    }


def validate_proxy(proxies: Dict[str, str] | None) -> Tuple[bool, str]:
    if not proxies:
        return False, ""

    try:
        response = requests.get(PROXY_VALIDATE_URL, proxies=proxies, timeout=15)
        if response.status_code == 200:
            try:
                ip = response.json().get("origin", "未知")
            except Exception:
                ip = "未知"
            print(f"✅ [代理] 验证通过，出口 IP: {ip}")
            return True, ip
    except Exception as exc:
        print(f"⚠️ [代理] 验证失败: {exc}")

    return False, ""


def get_valid_proxy(account_name: str) -> Tuple[Dict[str, str] | None, str]:
    if not PROXY_API:
        print(f"⚠️ [代理] {account_name} 未配置 PROXY_API，使用直连")
        return None, ""

    if _PROXY_API_DISABLED_REASON:
        print(f"⚠️ [代理] 代理接口暂不可用({_PROXY_API_DISABLED_REASON})，本轮直接直连")
        return None, ""

    print(f"🌐 [代理] {account_name} 正在获取品赞代理...")

    for index in range(1, PROXY_RETRY_TIMES + 1):
        try:
            response = direct_session().get(PROXY_API, timeout=15)
            proxy_info = parse_proxy_response(response.text)

            if not proxy_info:
                if _PROXY_API_DISABLED_REASON:
                    print(f"⚠️ [代理] 代理接口返回限制({_PROXY_API_DISABLED_REASON})，切换直连")
                    return None, ""
                print(f"⚠️ [代理] 第 {index} 次代理解析失败")
                continue

            print(f"✅ [代理] 提取到 {proxy_info['host']}:{proxy_info['port']}")
            proxies = build_proxy_dict(proxy_info)

            ok, ip = validate_proxy(proxies)
            if ok:
                return proxies, ip

            print(f"⚠️ [代理] 第 {index} 次代理不可用")
        except Exception as exc:
            print(f"⚠️ [代理] 第 {index} 次获取代理异常: {exc}")

        if index < PROXY_RETRY_TIMES:
            sleep(2)

    print("⚠️ [代理] 获取失败，使用直连")
    return None, ""


def request_with_proxy(
    method: str,
    url: str,
    *,
    proxies: Dict[str, str] | None = None,
    server: str = "",
    **kwargs,
) -> requests.Response:
    kwargs.setdefault("timeout", REQUEST_TIMEOUT)

    if proxies:
        try:
            return requests.request(method, url, proxies=proxies, **kwargs)
        except Exception as exc:
            print(f"⚠️ [代理] {server} 代理请求失败: {exc}")
            if not ENABLE_DIRECT_FALLBACK:
                raise
            print("🔁 [兜底] 切换直连重试")

    session = direct_session()
    return session.request(method, url, **kwargs)


def send_qywx(title, content):
    """企业微信机器人推送（Webhook）。未配置 QYWX_TOKEN 时自动跳过。"""
    if not QYWX_TOKEN:
        print("[企业微信] 未配置 QYWX_TOKEN，跳过推送")
        return False
    key = QYWX_TOKEN.split("key=")[-1].strip()
    import json as _qywx_json, urllib.request as _qywx_urllib
    try:
        text = "%s\n%s" % (title, content)
        if len(text.encode("utf-8")) > 2000:
            text = text.encode("utf-8")[:2000].decode("utf-8", "ignore")
        payload = _qywx_json.dumps({"msgtype": "text", "text": {"content": text}}).encode("utf-8")
        req = _qywx_urllib.Request("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=" + key,
                                   data=payload, headers={"Content-Type": "application/json"})
        res = _qywx_json.loads(_qywx_urllib.urlopen(req, timeout=10).read().decode("utf-8"))
        ok = res.get("errcode") == 0
        print("[企业微信] 推送%s errcode=%s errmsg=%s" % ("成功 ✓" if ok else "失败 ✗", res.get("errcode"), res.get("errmsg", "")))
        return ok
    except Exception as _exc:
        print("[企业微信] 推送异常:", _exc)
        return False


def send_pushplus(title: str, content: str) -> None:
    send_qywx(title, content)  # 企业微信推送（QYWX_TOKEN 未配置时自动跳过）
    if not PLUSPLUS_TOKEN:
        print("⚠️ [PushPlus] 未配置 PLUSPLUS_TOKEN，跳过推送")
        return

    try:
        requests.post(
            "https://www.pushplus.plus/send",
            json={
                "token": PLUSPLUS_TOKEN,
                "title": "🍦 蜜雪冰城任务完成",
                "content": content,
                "template": "txt",
            },
            timeout=10,
        )
        print("✅ [PushPlus] 推送成功")
    except Exception as exc:
        print(f"❌ [PushPlus] 推送失败: {exc}")


def get_code(server: str) -> str | None:
    url = f"http://{server}/login"
    print(f"🔐 [授权] 请求本地 code 服务: {url}")

    try:
        response = direct_session().get(
            url,
            params={"appId": APPID},
            timeout=20,
        )
        data = response.json()

        if data.get("err") != 0 or not data.get("code"):
            print(f"❌ [授权] code 获取失败: {json_preview(data)}")
            return None

        print("✅ [授权] code 获取成功")
        return data["code"]
    except Exception as exc:
        print(f"❌ [授权] code 获取异常: {exc}")
        return None


def sign_content(params: Dict[str, Any]) -> str:
    """createStrBeforeSign：键排序、跳过空值（0 保留）、对象 JSON 化后 k=v & 拼接（照包内实现）。"""
    parts: List[str] = []
    for key in sorted(params.keys()):
        value = params[key]
        if value or value == 0:
            if isinstance(value, (dict, list)):
                value = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
            parts.append(f"{key}={value}")
    return "&".join(parts)


def enhance_sign(params: Dict[str, Any]) -> Dict[str, Any]:
    """utils/enhanceMD5.js 复现：appId/t/s=3 入参，sign = md5(串+盐) + 4 段 int32 绝对值十进制拼接。"""
    params.pop("sign", None)
    params["appId"] = APP_ID
    params["t"] = int(time.time() * 1000)
    params["s"] = SIGN_VERSION
    digest = hashlib.md5((sign_content(params) + SALT_WEIXIN).encode("utf-8")).hexdigest()
    extra = ""
    for index in range(4):
        chunk = bytes.fromhex(digest[index * 8:(index + 1) * 8])
        value = int.from_bytes(chunk, "big", signed=True)
        if value == -(2 ** 31):  # 包内对 -2^31 特判为 2^31-1
            value = 2 ** 31 - 1
        extra += str(abs(value))
    params["sign"] = digest + extra
    return params


def common_headers(token: str | None = None, cid: str = "") -> Dict[str, str]:
    """新版客户端所有请求统一带 version 头（request/index.js: h={version}）；x-ssos-cid/traceNo 每请求附上。"""
    headers = {
        "Host": "mxsa.mxbc.net",
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/81.0.4044.138 Safari/537.36 "
            "MicroMessenger/7.0.4.501 NetType/WIFI MiniProgramEnv/Windows WindowsWechat/WMPF"
        ),
        "xweb_xhr": "1",
        "version": APP_VERSION,
        "Access-Token": token or "",
        "x-ssos-cid": cid or "",
        "traceNo": "",
        "Content-Type": "application/json",
        "Accept": "*/*",
        "Referer": f"https://servicewechat.com/{APPID}/59/page-frame.html",
        "Accept-Language": "en-us,en",
    }
    return headers


def extract_token(data: Any) -> str | None:
    if not isinstance(data, dict):
        return None

    candidates = [
        data.get("token"),
        data.get("accessToken"),
        data.get("access_token"),
        data.get("jwt"),
    ]

    inner = data.get("data")
    if isinstance(inner, dict):
        candidates.extend([
            inner.get("token"),
            inner.get("accessToken"),
            inner.get("access_token"),
            inner.get("jwt"),
        ])

    for item in candidates:
        if item and item != "null":
            return str(item)

    return None


def login_by_code(server: str, code: str, proxies: Dict[str, str] | None) -> Tuple[str | None, Dict[str, Any] | None]:
    try:
        print("🔐 [登录] code2Session 获取 openid")

        session_resp = request_with_proxy(
            "POST",
            CODE2SESSION_URL,
            headers=common_headers(),
            json=enhance_sign({"miniAppId": APPID, "code": code}),
            proxies=proxies,
            server=server,
        )
        session_data = session_resp.json()

        if session_data.get("code") != 0 or not safe_data(session_data).get("openid"):
            print(f"❌ [登录] code2Session 失败: {json_preview(session_data)}")
            return None, session_data

        open_id = safe_data(session_data).get("openid")
        union_id = safe_data(session_data).get("unionid")
        print("✅ [登录] code2Session 成功")

        print("🔐 [登录] regByUnionid 换 accessToken")
        reg_resp = request_with_proxy(
            "POST",
            REG_BY_UNIONID_URL,
            headers=common_headers(),
            json=enhance_sign({
                "code": code,
                "openId": open_id,
                "unionid": union_id,
                "third": "wxmini",
                "miniAppId": APPID,
            }),
            proxies=proxies,
            server=server,
        )
        reg_data = reg_resp.json()

        token = extract_token(reg_data)
        if not token:
            print(f"❌ [登录] 未识别 token 字段: {json_preview(reg_data)}")
            return None, reg_data

        print(f"✅ [登录] token 获取成功: {mask(token)} 手机号: {mask_phone(safe_data(reg_data).get('mobilePhone')) or '未绑定'}")
        return token, reg_data
    except Exception as exc:
        print(f"❌ [登录] 请求异常: {exc}")
        return None, None


def api_get(server: str, url: str, token: str, proxies: Dict[str, str] | None, extra_params: Dict[str, Any] | None = None, cid: str = "") -> Dict[str, Any]:
    response = request_with_proxy(
        "GET",
        url,
        headers=common_headers(token, cid),
        params=enhance_sign(dict(extra_params or {})),
        proxies=proxies,
        server=server,
    )
    try:
        return response.json()
    except Exception:
        return {
            "code": -1,
            "msg": f"JSON解析失败: {response.text[:300]}",
        }


def api_post(server: str, url: str, token: str, proxies: Dict[str, str] | None, payload: Dict[str, Any], cid: str = "") -> Dict[str, Any]:
    response = request_with_proxy(
        "POST",
        url,
        headers=common_headers(token, cid),
        json=enhance_sign(dict(payload or {})),
        proxies=proxies,
        server=server,
    )
    try:
        return response.json()
    except Exception:
        return {
            "code": -1,
            "msg": f"JSON解析失败: {response.text[:300]}",
        }


# ====================== Token缓存管理 ======================
def load_token_cache() -> Dict[str, Any]:
    try:
        if os.path.exists(COOKIE_FILE):
            with open(COOKIE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception as exc:
        print(f"⚠️ [缓存] 读取失败: {exc}")
    return {}


def save_token_cache(cache: Dict[str, Any]) -> None:
    try:
        with open(COOKIE_FILE, "w", encoding="utf-8") as f:
            json.dump(cache, f, ensure_ascii=False, indent=2)
        print("✅ [缓存] Token保存成功")
    except Exception as exc:
        print(f"❌ [缓存] 保存失败: {exc}")


def get_cached_token(server: str) -> Tuple[str | None, str]:
    cache = load_token_cache()
    data = cache.get(server)
    if data and data.get("token") and data.get("expireTime"):
        try:
            expire = datetime.fromisoformat(data["expireTime"]).timestamp() * 1000
            if time.time() * 1000 < expire - 3600 * 1000:
                print(f"✅ [缓存] 使用 {server} token")
                return data["token"], str(data.get("cid") or "")
            print("⚠️ [缓存] token 已过期")
        except Exception as exc:
            print(f"⚠️ [缓存] 过期时间解析异常: {exc}")
    return None, ""


def set_cached_token(server: str, token: str, expire_time: str, cid: str = "") -> None:
    cache = load_token_cache()
    cache[server] = {"token": token, "cid": cid, "expireTime": expire_time, "updateTime": datetime.now().isoformat()}
    save_token_cache(cache)


def login_with_cache(server: str, proxies: Dict[str, str] | None) -> Tuple[str | None, str, Dict[str, Any] | None]:
    """优先使用缓存 token（客户信息接口验证），失效自动 code 刷新"""
    cache_token, cache_cid = get_cached_token(server)
    if cache_token:
        print("🔍 [缓存] 验证 token")
        try:
            info = api_get(server, CUSTOMER_INFO_URL, cache_token, proxies, cid=cache_cid)
            if info.get("code") == 0:
                print(f"✅ [缓存] token 有效，用户: {mask_phone(safe_data(info).get('mobilePhone')) or '未知'} 雪王币: {safe_data(info).get('customerPoint')}")
                return cache_token, cache_cid, None
        except Exception as exc:
            print(f"⚠️ [缓存] 验证异常: {exc}")
        print("⚠️ [缓存] token 已失效，重新登录")

    code = get_code(server)
    if not code:
        return None, "", None

    token, raw_login = login_by_code(server, code, proxies)
    if not token:
        return None, "", raw_login

    cid = ""
    if raw_login and isinstance(raw_login, dict):
        inner = safe_data(raw_login)
        customer_info = inner.get("customerInfo")
        if isinstance(customer_info, dict):
            cid = str(customer_info.get("customerId") or customer_info.get("id") or "")

    expire_time = None
    if raw_login and isinstance(raw_login, dict):
        inner = raw_login.get("data")
        if isinstance(inner, dict):
            expire_time = inner.get("expireTime") or inner.get("expire_time")
            expires_in = inner.get("expiresIn")
            if not expire_time and isinstance(expires_in, (int, float)) and expires_in > 0:
                expire_time = datetime.fromtimestamp(time.time() + expires_in).isoformat()
    if not expire_time:
        expire_time = datetime.fromtimestamp(time.time() + 24 * 3600).isoformat()
    elif not isinstance(expire_time, str):
        expire_time = datetime.fromtimestamp(expire_time / 1000).isoformat()
    set_cached_token(server, token, expire_time, cid)
    return token, cid, raw_login


def find_lottery_jump_url(resp: Dict[str, Any]) -> str | None:
    """从会员权益响应里找雪王币抽奖（activityType=1013）的 dexfu 活动链接。"""
    def hunt(obj: Any) -> str | None:
        if isinstance(obj, dict):
            if obj.get("activityType") == LOTTERY_ACTIVITY_TYPE:
                url = str(obj.get("jumpUrl") or obj.get("url") or "")
                if "dexfu.cn" in url:
                    return url
            for value in obj.values():
                found = hunt(value)
                if found:
                    return found
        elif isinstance(obj, list):
            for value in obj:
                found = hunt(value)
                if found:
                    return found
        return None

    found = hunt(resp.get("data"))
    if found:
        return found
    raw = json.dumps(resp.get("data") or {}, ensure_ascii=False)
    for url in re.findall(r'https?://[^"\\]+dexfu\.cn[^"\\]*', raw):
        if "/galaxy/app/project/" in url:
            return url.replace("\\/", "/")
    return None


def eval_duiba_challenge(session: requests.Session, base_url: str, project_id: str) -> str | None:
    """兑吧 JS 挑战：拉两段混淆 JS，Node 沙箱 eval 后调用 window 上新增的函数得 token。"""
    node = shutil.which("node")
    if not node:
        print("⚠️ [抽奖] 未找到 node，无法执行兑吧 JS 挑战")
        return None

    key_js = session.get(
        f"{base_url}/getTokenKey.query", params={"projectId": project_id}, timeout=REQUEST_TIMEOUT
    ).json().get("data") or ""
    tok_resp = session.get(
        f"{base_url}/getToken.query", params={"projectId": project_id}, timeout=REQUEST_TIMEOUT
    ).json()
    tok_js = tok_resp.get("data") or ""
    if not key_js or not tok_js:
        print(f"⚠️ [抽奖] JS 挑战下发为空: key={len(key_js)} tok={len(tok_js)}")
        return None

    workdir = tempfile.mkdtemp(prefix="mxbc-challenge-")
    try:
        key_path = os.path.join(workdir, "key.js")
        token_path = os.path.join(workdir, "token.js")
        runner_path = os.path.join(workdir, "runner.js")
        for path, content in (
            (key_path, key_js),
            (token_path, tok_js),
            (runner_path, NODE_TOKEN_RUNNER),
        ):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(content)
        import subprocess

        proc = subprocess.run(
            [node, runner_path, key_path, token_path],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
        print(f"⚠️ [抽奖] Node 沙箱未产出 token: {proc.stderr.strip()[:160]}")
        return None
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def duiba_daily_draw(server: str, token: str, proxies: Dict[str, str] | None, cid: str = "") -> str:
    """兑吧雪王币抽奖：权益入口 → 免密登录 → 状态检查 → JS 挑战 → 每日免费抽。"""
    rights = api_post(server, MEMBER_RIGHTS_URL, token, proxies, {}, cid=cid)
    jump_url = find_lottery_jump_url(rights)
    if not jump_url:
        return "未找到抽奖活动入口"

    login = api_get(server, DUIBA_LOGIN_URL, token, proxies, {"dbredirect": quote(jump_url, safe="")}, cid=cid)
    login_url = safe_data(login).get("loginUrl")
    if login.get("code") != 0 or not login_url:
        return f"免密登录失败: {login.get('msg') or json_preview(login, 160)}"
    print(f"✅ [抽奖] 免密登录链接获取成功")

    session = direct_session()
    session.headers["User-Agent"] = DUIBA_MOBILE_UA
    page = session.get(login_url, timeout=REQUEST_TIMEOUT, allow_redirects=True)
    match = re.search(r"/galaxy/app/project/(\d+)/", page.url)
    if not match:
        return f"未落到抽奖活动页: {page.url[:120]}"
    project_id = match.group(1)
    base_url = f"https://{urlparse(page.url).netloc}/galaxy/app/project/{project_id}"
    print(f"🎰 [抽奖] 活动 project={project_id}")

    status = session.get(f"{base_url}/luck/index.do", timeout=REQUEST_TIMEOUT).json()
    data = status.get("data") or {}
    if data.get("remainFreeTimes") == 0:
        return "今日免费次数已用完"
    print(f"🎲 [抽奖] 剩余免费次数: {data.get('remainFreeTimes', '?')} 雪王币: {data.get('credits', '?')}")

    challenge_token = eval_duiba_challenge(session, base_url, project_id)
    if not challenge_token:
        return "JS 挑战失败，未获得抽奖 token"

    draw = session.get(
        f"{base_url}/luck/draw.do",
        params={"projectId": project_id, "token": challenge_token},
        timeout=REQUEST_TIMEOUT,
    ).json()
    if draw.get("code") == "000000":
        prize = (draw.get("data") or {}).get("optionName") or "未知奖品"
        after = draw.get("data") or {}
        return f"抽奖成功: {prize}（剩余免费 {after.get('remainFreeTimes', '?')}）"
    return f"抽奖未中/失败: {draw.get('code')} {draw.get('msg') or json_preview(draw, 120)}"


def run_account(index: int, total: int, server: str) -> Dict[str, Any]:
    result = {
        "server": server,
        "success": False,
        "proxyStatus": "未使用代理",
        "proxyIp": "-",
        "token": "-",
        "signMsg": "-",
        "lotteryMsg": "-",
        "balance": "-",
        "withdrawMsg": "-",
        "error": "",
    }

    log_account_header(index, total, server)

    proxies, proxy_ip = get_valid_proxy(server)
    result["proxyStatus"] = "使用专属代理" if proxies else "使用直连"
    result["proxyIp"] = proxy_ip or "-"

    sleep(PROXY_FETCH_INTERVAL)

    delay = random.randint(2, 6)
    print(f"⏳ [延迟] 启动延迟 {delay}s")
    sleep(delay)

    token, cid, raw_login = login_with_cache(server, proxies)
    if not token:
        result["error"] = f"登录失败: {json_preview(raw_login)}"
        return result

    result["token"] = mask(token)

    try:
        # 签到
        signin_resp = api_get(server, SIGNIN_URL, token, proxies, cid=cid)
        if signin_resp.get("code") == 0:
            data = safe_data(signin_resp)
            days = data.get("ruleValueGrowth", "?")
            points = data.get("ruleValuePoint", "?")
            result["signMsg"] = f"签到成功，累计 {days} 天，本次 +{points} 雪王币"
            print(f"✅ [签到] {result['signMsg']}")
        else:
            msg = signin_resp.get("msg") or signin_resp.get("message") or json_preview(signin_resp, 300)
            result["signMsg"] = msg
            print(f"⚠️ [签到] {msg}")

        # 雪王铺活动
        lottery_parts: List[str] = []
        duiba_resp = api_get(server, DUIBA_LOGIN_URL, token, proxies, cid=cid)
        if duiba_resp.get("code") == 0 and safe_data(duiba_resp).get("loginUrl"):
            login_url = safe_data(duiba_resp).get("loginUrl")
            origin = urlparse(login_url).scheme + "://" + urlparse(login_url).netloc
            print(f"✅ [雪王铺] 获取跳转链接成功")

            try:
                act_resp = request_with_proxy(
                    "GET",
                    login_url,
                    headers={"User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 13_2_3 like Mac OS X)mxsa_mxbc"},
                    proxies=proxies,
                    server=server,
                    allow_redirects=True,
                )
                set_cookies = act_resp.headers.get("Set-Cookie", "")
                if not set_cookies:
                    set_cookies = "; ".join(
                        f"{k}={v}" for k, v in (act_resp.cookies.items() if hasattr(act_resp.cookies, "items") else [])
                    )
                import re as _re
                keep = _re.findall(r"(?:wdata4|w_ts|_ac|wdata3|dcustom)=[^;]+;?", set_cookies)
                session_cookie = "".join(keep)

                wait_time = random.randint(2, 4)
                sleep(wait_time)

                request_with_proxy(
                    "GET",
                    f"{origin}/chome/index",
                    headers={
                        "Cookie": session_cookie,
                        "User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 13_2_3 like Mac OS X)mxsa_mxbc",
                    },
                    params={"from": "login", "spm": "76177.1.1.1"},
                    proxies=proxies,
                    server=server,
                )
                lottery_parts.append("雪王铺访问成功")
                print("✅ [雪王铺] 调用成功")
            except Exception as exc:
                lottery_parts.append(f"雪王铺访问失败: {exc}")
                print(f"⚠️ [雪王铺] 调用失败: {exc}")
        else:
            msg = duiba_resp.get("msg") or "获取跳转链接失败"
            lottery_parts.append(f"获取跳转链接失败: {msg}")
            print(f"⚠️ [雪王铺] {msg}")

        result["lotteryMsg"] = "、".join(lottery_parts) if lottery_parts else "-"

        # 兑吧每日免费抽奖（原生 signin 已被服务端关停，抽奖是当前有效的雪王币来源）
        try:
            draw_msg = duiba_daily_draw(server, token, proxies, cid)
            print(f"🎰 [抽奖] {draw_msg}")
            lottery_parts.append(draw_msg)
            result["lotteryMsg"] = "、".join(lottery_parts)
        except Exception as exc:
            print(f"⚠️ [抽奖] 异常: {exc}")
            lottery_parts.append(f"抽奖异常: {exc}")
            result["lotteryMsg"] = "、".join(lottery_parts)

        # 余额
        info_resp = api_get(server, CUSTOMER_INFO_URL, token, proxies, cid=cid)
        if info_resp.get("code") == 0:
            data = safe_data(info_resp)
            points = data.get("customerPoint", "0")
            result["balance"] = str(points)
            print(f"💰 [余额] 当前雪王币: {points}")
        else:
            msg = info_resp.get("msg") or json_preview(info_resp, 300)
            result["balance"] = "-"
            print(f"⚠️ [余额] 查询失败: {msg}")

        result["withdrawMsg"] = "该应用无提现功能"
        result["success"] = True
        return result

    except Exception as exc:
        result["error"] = traceback.format_exc().strip()
        print(f"❌ [账号] 执行失败: {exc}")
        return result


def build_notify(results: List[Dict[str, Any]]) -> str:
    success_count = sum(1 for item in results if item["success"])
    fail_count = len(results) - success_count

    content = f"""🍦 蜜雪冰城小程序任务结果

━━━━━━━━━━━━━━━━━━━━
🏁 总结：{success_count} 成功 / {fail_count} 失败
🕒 时间：{now_text()}
━━━━━━━━━━━━━━━━━━━━
"""

    for idx, res in enumerate(results, 1):
        icon = "✅" if res["success"] else "❌"

        content += f"""
🧩 账号 {idx}
📝 签到：{res["signMsg"]}
🍦 雪王铺：{res["lotteryMsg"]}
💰 雪王币：{res["balance"]}
{icon} 结果：{"成功" if res["success"] else "失败"}
"""

        if not res["success"]:
            content += f"❌ 原因：{res['error']}\n"

        content += "━━━━━━━━━━━━━━━━━━━━\n"

    return content


def main() -> None:
    log_title()

    results: List[Dict[str, Any]] = []

    for index, server in enumerate(SERVERS, 1):
        try:
            result = run_account(index, len(SERVERS), server)
            results.append(result)
        except Exception as exc:
            print(f"❌ [主程序] {server} 执行异常: {exc}")
            results.append({
                "server": server,
                "success": False,
                "proxyStatus": "-",
                "proxyIp": "-",
                "token": "-",
                "signMsg": "-",
                "lotteryMsg": "-",
                "balance": "-",
                "withdrawMsg": "-",
                "error": traceback.format_exc().strip(),
            })

        if index < len(SERVERS):
            print("⏳ [间隔] 等待 2s 后处理下一个账号")
            sleep(2)

    success_count = sum(1 for item in results if item["success"])
    fail_count = len(results) - success_count

    print()
    print("╔" + "═" * 50 + "╗")
    print("║ 🏁 蜜雪冰城任务执行完成                      ║")
    print(f"║ ✅ 成功: {success_count:<39}║")
    print(f"║ ❌ 失败: {fail_count:<39}║")
    print(f"║ 🕒 结束时间: {now_text():<32}║")
    print("╚" + "═" * 50 + "╝")

    send_pushplus("🍦 蜜雪冰城任务完成", build_notify(results))


# --- YYB compatibility layer (managed) ---
import os as _yyb_os
import json as _yyb_json

def _yyb_accounts():
    result = []
    for line in _yyb_os.getenv("YYB_SERVER", "").splitlines():
        line = line.strip()
        if not line or "@" not in line or line == "[object Object]":
            continue
        endpoint, ref = (part.strip() for part in line.split("@", 1))
        if endpoint and ref:
            if not endpoint.startswith(("http://", "https://")):
                endpoint = "http://" + endpoint
            result.append(endpoint.rstrip("/") + "@" + ref)
    return result


def _yyb_parts(server):
    value = str(server).strip()
    if "@" not in value:
        return value.rstrip("/"), ""
    return value.rsplit("@", 1)[0].rstrip("/"), value.rsplit("@", 1)[1]


def _yyb_appid(args, kwargs):
    appid = kwargs.get("appid") or kwargs.get("app_id")
    if not appid and args and isinstance(args[0], str):
        appid = args[0]
    if not appid:
        appid = globals().get("APPID") or globals().get("APP_ID") or ""
    if isinstance(appid, (list, tuple)):
        appid = appid[0] if appid else ""
    return str(appid)


def _yyb_json_request(server, path, appid, payload=None):
    import requests
    endpoint, ref = _yyb_parts(server)
    if not endpoint or not ref or not appid:
        raise RuntimeError("YYB 参数不完整：需要 地址@账号ID 和 app_id")
    headers = {}
    api_key = _yyb_os.getenv("YYB_API_KEY", "").strip()
    if api_key:
        headers["Authorization"] = "Bearer " + api_key
    response = requests.post(
        endpoint + path,
        json={"ref": ref, "app_id": str(appid), **(payload or {})},
        headers=headers,
        timeout=30,
    )
    try:
        body = response.json()
    except ValueError as exc:
        raise RuntimeError("YYB 返回非 JSON") from exc
    if response.status_code >= 400:
        raise RuntimeError(str(body.get("message") or body.get("msg") or body))
    return body


def _yyb_find_code(value):
    if isinstance(value, dict):
        if value.get("code") not in (None, "", "null", "invalid") and isinstance(value.get("code"), str):
            return value["code"]
        for child in value.values():
            found = _yyb_find_code(child)
            if found:
                return found
    elif isinstance(value, list):
        for child in value:
            found = _yyb_find_code(child)
            if found:
                return found
    return None


def _yyb_code(server, *args, **kwargs):
    body = _yyb_json_request(server, "/wxapp/getCode", _yyb_appid(args, kwargs))
    code = _yyb_find_code(body)
    if not code:
        raise RuntimeError(str(body.get("msg") or body.get("message") or "YYB 未返回 wx.login code"))
    return str(code)


def _yyb_phone(server, *args, **kwargs):
    body = _yyb_json_request(server, "/wxapp/getPhoneNumber", _yyb_appid(args, kwargs))
    return body.get("result") or body.get("data") or body


if _yyb_accounts():
    SERVERS = _yyb_accounts()


_yyb_original_get_code = get_code


def get_code(server, *args, **kwargs):
    if "@" in str(server):
        phone_code = kwargs.get("phone_code") is True or (args and args[0] is True)
        if phone_code:
            body = _yyb_phone(server)
            code = _yyb_find_code(body)
            if not code:
                raise RuntimeError("YYB 未返回手机号授权 code")
            return str(code)
        return _yyb_code(server, *args, **kwargs)
    return _yyb_original_get_code(server, *args, **kwargs)


if "get_code_for" in globals():
    _yyb_original_get_code_for = get_code_for

    def get_code_for(server, appid):
        if "@" in str(server):
            return _yyb_code(server, appid)
        return _yyb_original_get_code_for(server, appid)


def get_phone_payload(server, *args, **kwargs):
    if "@" in str(server):
        return _yyb_phone(server, *args, **kwargs)
    raise RuntimeError("当前账号不是 YYB_SERVER 格式，无法获取手机号授权包")


# Adapt the two common source-specific phone helpers when present.
if "get_phone_number_payload" in globals():
    get_phone_number_payload = get_phone_payload
if "get_phone_authorize" in globals():
    get_phone_authorize = get_phone_payload
if "get_phone_data" in globals():
    get_phone_data = get_phone_payload
if "get_phone_package" in globals():
    _yyb_original_get_phone_package = get_phone_package

    def get_phone_package(server, *args, **kwargs):
        if "@" not in str(server):
            return _yyb_original_get_phone_package(server, *args, **kwargs)
        body = _yyb_phone(server, *args, **kwargs)
        # YYB keeps the upstream response shape. Do not invent encryptedData/iv.
        if isinstance(body, dict):
            result = body.get("result") if isinstance(body.get("result"), dict) else body
            data = result.get("data") if isinstance(result, dict) and isinstance(result.get("data"), dict) else result
            raw = data.get("raw") if isinstance(data, dict) and isinstance(data.get("raw"), dict) else data
            if isinstance(raw, dict):
                return {
                    "authCode": str(raw.get("code") or data.get("code") or ""),
                    "encryptPhoneNumber": str(raw.get("encryptedData") or ""),
                    "initVector": str(raw.get("iv") or ""),
                }
        return {"authCode": "", "encryptPhoneNumber": "", "initVector": ""}
if "get_userinfo_blob" in globals():
    _yyb_original_get_userinfo_blob = get_userinfo_blob

    def get_userinfo_blob(server):
        if "@" not in str(server):
            return _yyb_original_get_userinfo_blob(server)
        body = _yyb_json_request(server, "/wx/getuserinfo", _yyb_appid((), {}))
        info = body.get("user_info")
        # /wx/getuserinfo is a profile endpoint; it is not a source of
        # encryptedData/iv/signature. Never fabricate those fields.
        if not isinstance(info, dict):
            return None
        return {"userInfo": info, "rawData": _yyb_json.dumps(info, ensure_ascii=False), "errMsg": "getUserInfo:ok"}
# --- end YYB compatibility layer ---

if __name__ == "__main__":
    main()
