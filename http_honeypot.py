#!/usr/bin/env python3
import json, os, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from tg_notify import now_str, send_tg_async, classify_ip, esc

LOG_FILE = "/var/log/honeytrap/http.jsonl"
SERVER_LABEL = os.environ.get("SERVER_LABEL", "204.44.67.184")
HIGH_RISK_KEYS = ("/proxy", "/tcp", "/raw", "/relay", "/redirect", "/oauth", "/oob", "169.254.169.254", "rbndr.us", "/go?", "/x?", "/r/")

class HoneyHTTPHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args):
        pass

    def _trap(self):
        clen = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(min(clen, 4096)).decode("utf-8", errors="replace") if clen > 0 else ""
        src_ip = (self.headers.get("X-Real-IP") or self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[0].strip()
        host = self.headers.get("Host", "")
        ua = self.headers.get("User-Agent", "")
        utc, cst = now_str()
        is_known, level, desc, ip_tags = classify_ip(src_ip)
        full_req = f"{host}{self.path}".lower()
        is_targeted = any(k in full_req for k in HIGH_RISK_KEYS)

        evt = {
            "ts_utc": utc, "ts_cst": cst, "type": "http_trap",
            "known_attacker": is_known, "targeted": is_targeted,
            "src_ip": src_ip, "host": host, "method": self.command, "path": self.path,
            "ua": ua, "body_preview": body[:512],
        }
        try:
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(evt, ensure_ascii=False) + "\n")
        except Exception:
            pass

        path_tags = []
        if "169.254.169.254" in full_req or "/redirect" in full_req: path_tags.append("#SSRF探测")
        if "/proxy" in full_req or "/relay" in full_req: path_tags.append("#代理中继探测")
        if "/oauth" in full_req: path_tags.append("#OAuth探测")
        if "rbndr.us" in full_req or "/oob" in full_req: path_tags.append("#OOB回连")
        if not path_tags: path_tags.append("#Web探测")
        tag_str = " ".join(path_tags)

        if is_known or is_targeted:
            title = "🚨 <b>HTTP蜜罐 | 老攻击者探测回访！</b>" if is_known else "🕸️ <b>HTTP蜜罐 | 命中高危探测路径</b>"
            msg = (
                f"{title}\n"
                f"━━━━━━━━━━━━━━━\n"
                f"<b>威胁标注</b>: {esc(level)} ({esc(desc)})\n"
                f"<b>来源IP</b>: <code>{esc(src_ip)}</code>\n"
                f"<b>时间</b>: {cst} (<code>{utc}</code>)\n"
                f"<b>请求</b>: <code>{esc(self.command)} http://{esc(host)}{esc(self.path[:400])}</code>\n"
                f"<b>UA</b>: <code>{esc(ua[:180])}</code>"
            )
            if body:
                msg += f"\n<b>Body</b>:\n<pre>{esc(body[:400])}</pre>"
            msg += f"\n\n#HTTP蜜罐 {tag_str} {ip_tags}"
            path_key = self.path.split("?")[0][:30]
            send_tg_async(msg, dedup_key=f"http_hi_{src_ip}_{path_key}", cooldown=5)
        else:
            msg = (
                f"🌐 <b>HTTP蜜罐 | 陌生IP常规扫描</b>\n"
                f"<b>来源IP</b>: <code>{esc(src_ip)}</code> | <b>时间</b>: {cst}\n"
                f"<b>请求</b>: <code>{esc(self.command)} http://{esc(host)}{esc(self.path[:200])}</code>\n\n"
                f"#HTTP蜜罐 #普通扫描 {ip_tags}"
            )
            send_tg_async(msg, dedup_key=f"http_bg_{src_ip}", cooldown=900)

        resp = json.dumps({"status": "ok", "node": "edge-relay", "ts": int(time.time())}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(resp)

    do_GET = _trap
    do_POST = _trap
    do_PUT = _trap
    do_DELETE = _trap
    do_HEAD = _trap
    do_OPTIONS = _trap

if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", 18888), HoneyHTTPHandler)
    srv.serve_forever()
