#!/usr/bin/env python3
import html, json, os, threading, time, urllib.request
from datetime import datetime, timezone, timedelta

CST = timezone(timedelta(hours=8))
_lock = threading.Lock()
_last_sent = {}

KNOWN_ATTACKERS = {
    "82.29.54.153":    ("🔴 已确认主攻击者", "Hosteons SG | 526次SSH + 3468次CF API盗用", "#已确认主攻击者 #高危"),
    "209.248.3.145":   ("🔴 高危历史入侵IP", "NL | 曾2715次root登录", "#已知攻击者 #高危"),
    "148.113.208.228": ("🔴 高危历史入侵IP", "OVH CA | 曾2239次root登录", "#已知攻击者 #高危"),
    "51.222.31.235":   ("🔴 高危历史入侵IP", "OVH EU | 曾1065次root登录", "#已知攻击者 #高危"),
    "107.173.41.38": ("🔴 已知高危攻击者", "AS36352 RackNerd | 探测107开发机80/9999与蜜罐", "#已知攻击者 #高危 #IP_107_173_41_38"),
    "103.163.159.19": ("🟠 高频规律探测IP", "AS142126 缅甸 | CF Worker高频循环扫描", "#高频重复IP #疑似攻击者 #IP_103_163_159_19"),
    "199.47.242.104":  ("🟠 历史高频入侵IP", "NL | 曾601次root登录", "#已知攻击者 #历史入侵"),
    "107.173.182.252": ("🟠 历史异常公钥IP", "HostPapa US | 曾15次公钥登录", "#历史异常IP"),
    "45.61.188.134":   ("🟠 历史异常登录IP", "FranTech US | 曾4次root登录", "#历史异常IP"),
    "139.199.223.40":  ("🟡 历史登录IP(待核实)", "TencentCloud | 曾4次root登录", "#历史登录IP"),
    "72.49.49.11":      ("🔴 新捕获蜜罐攻击IP", "30次旧密码登录+Base64内网扫描", "#已知攻击者 #高危"),
    "67.201.59.70":    ("🟠 历史异常登录IP", "PacketExchange US | 曾1次root登录", "#历史异常IP"),
}

def now_str():
    utc = datetime.now(timezone.utc)
    cst = utc.astimezone(CST)
    return utc.strftime("%Y-%m-%d %H:%M:%S UTC"), cst.strftime("%Y-%m-%d %H:%M:%S CST")

def ip_tag(ip):
    return "#IP_" + ip.replace(".", "_").replace(":", "_")

_IP_HIT_COUNTS = {}
def classify_ip(ip):
    _IP_HIT_COUNTS[ip] = _IP_HIT_COUNTS.get(ip, 0) + 1
    if ip in KNOWN_ATTACKERS:
        level, desc, tags = KNOWN_ATTACKERS[ip]
        return True, level, desc, f"{tags} {ip_tag(ip)}"
    return False, "⚪ 新来源IP", "未在历史黑名单中", f"#新IP {ip_tag(ip)}"

def esc(s):
    return html.escape(str(s), quote=False)

def send_tg(html_text, dedup_key=None, cooldown=10):
    token = os.environ.get("TG_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TG_CHAT_ID", "").strip()
    if not token or not chat_id:
        return False
    now = time.time()
    if dedup_key and cooldown > 0:
        with _lock:
            prev = _last_sent.get(dedup_key, 0)
            if now - prev < cooldown:
                return False
            _last_sent[dedup_key] = now
    payload = json.dumps({
        "chat_id": chat_id,
        "text": html_text[:3950],
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }).encode("utf-8")
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            return r.status == 200
    except Exception:
        return False

def send_tg_async(html_text, dedup_key=None, cooldown=10):
    threading.Thread(target=send_tg, args=(html_text, dedup_key, cooldown), daemon=True).start()
