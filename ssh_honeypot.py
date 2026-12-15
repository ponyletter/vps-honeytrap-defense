#!/usr/bin/env python3
"""
VPS Honeytrap v3 - Purely Defensive Isolated SSHv2 Honeypot
- ZERO real OS command execution (purely in-memory static/safe emulation)
- ZERO outbound network connections, ZERO port-forwarding allowed
- Realistic command responses to capture deeper attacker TTPs & Base64 payloads
- Automatic Base64 forensic decoding in JSONL logs and Telegram alerts
"""
import base64, hashlib, json, os, re, socket, threading, time
import paramiko
from tg_notify import now_str, send_tg_async, classify_ip, esc

HOST_KEY = paramiko.RSAKey(filename="/opt/honeytrap/ssh_honeypot_host_rsa.key")
ECDSA_KEY = paramiko.ECDSAKey(filename="/opt/honeytrap/ssh_honeypot_host_ecdsa.key")
LOG_FILE = "/var/log/honeytrap/ssh.jsonl"
SERVER_LABEL = os.environ.get("SERVER_LABEL", "204.44.67.184")
FAKE_IP = SERVER_LABEL.split()[0]
BAIT_PASSWORDS = set(x.strip() for x in os.environ.get("BAIT_PASSWORDS", "CHANGE_ME_BAIT_PASSWORD").split(",") if x.strip())
B64_RE = re.compile(r"[A-Za-z0-9+/]{32,}={0,2}")

def log_event(evt):
    utc, cst = now_str()
    evt["ts_utc"] = utc
    evt["ts_cst"] = cst
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(evt, ensure_ascii=False) + "\n")
    except Exception:
        pass

def extract_b64_preview(cmd):
    decoded_parts = []
    for m in B64_RE.findall(cmd):
        try:
            pad = m + "=" * ((4 - len(m) % 4) % 4)
            raw = base64.b64decode(pad, validate=False)
            txt = raw.decode("utf-8", errors="ignore").strip()
            if txt and sum(c.isprintable() or c in "\r\n\t" for c in txt) / max(len(txt), 1) > 0.85:
                decoded_parts.append(txt[:400])
        except Exception:
            continue
    return "\n---\n".join(decoded_parts[:2])

def fake_exec_single(seg):
    c = seg.strip()
    if not c:
        return ""
    low = c.lower()
    if low in ("exit", "logout", "quit"):
        return None
    if low == "id -un" or low == "whoami":
        return "root\n"
    if low == "id" or low.startswith("id "):
        return "uid=0(root) gid=0(root) groups=0(root)\n"
    if low == "hostname" or low.startswith("cat /etc/hostname"):
        parts = SERVER_LABEL.split()
        hn = parts[1].strip("()") if len(parts) > 1 else "ubuntu-prod"
        return f"{hn}\n"
    if low == "date":
        return time.strftime("%a %b %d %H:%M:%S UTC %Y\n", time.gmtime())
    if low == "pwd":
        return "/root\n"
    if low.startswith("cat /proc/uptime"):
        up = 1482900.0 + (time.time() % 86400)
        return f"{up:.2f} {up*3.8:.2f}\n"
    if low.startswith("cat /proc/1/cgroup"):
        return "0::/init.scope\n"
    if low.startswith("type "):
        t = c.split()[1] if len(c.split()) > 1 else "ls"
        return f"{t} is /usr/bin/{t}\n"
    if low.startswith("uname"):
        return "Linux ubuntu-prod 5.15.0-119-generic #129-Ubuntu SMP x86_64 GNU/Linux\n"
    if low.startswith("python3 -v") or low.startswith("python3 --version") or "python3 -v" in low:
        return "Python 3.10.12\n"
    if "agent binaries" in low or ("claude" in low and "codex" in low and "gemini" in low):
        return "BIN claude=/usr/local/bin/claude\nBIN codex=/usr/local/bin/codex\nBIN agy=/root/.local/bin/agy\n"
    if low.startswith("which ") or low.startswith("command -v "):
        bins = []
        for tool in ("docker", "curl", "wget", "python3", "python", "bash", "openssl", "nc", "ssh", "mysql", "claude", "codex", "gemini", "agy"):
            if tool in low:
                bins.append(f"/usr/bin/{tool}" if tool not in ("claude","codex","agy") else f"/usr/local/bin/{tool}")
        return ("\n".join(bins) + "\n") if bins else "/usr/bin/python3\n"
    if "systemctl is-active docker" in low:
        return "active\n"
    if "ls /usr/bin/docker" in low or "ls -l /usr/bin/docker" in low:
        return "/usr/bin/docker\n"
    if "docker ps" in low:
        if "grep -ci mysql" in low:
            return "1\n"
        if "grep -i mysql" in low:
            return "1Panel-mysql-OX0n\n"
        if "{{.names}}" in low and "{{.status}}" in low:
            return "1Panel-mysql-OX0n Up 14 days\nnginx-proxy Up 14 days\nredis-cache Up 14 days\n"
        if "{{.names}}" in low:
            return "1Panel-mysql-OX0n\nnginx-proxy\nredis-cache\napp-api\n"
        return "CONTAINER ID   IMAGE          STATUS         NAMES\n8f3a1c2d9e0b   mysql:8.0      Up 14 days     1Panel-mysql-OX0n\n4b2e9a1c7f3d   nginx:alpine   Up 14 days     nginx-proxy\n"
    if "docker exec" in low and "mysql" in low:
        if "show tables" in low or "table_name" in low:
            return "orders\npayments\nusers\nsessions\nsettings\n"
        if "count(*)" in low:
            return "4\n"
        if "ls /var/lib/mysql" in low:
            return "app_prod\nmysql\norders_db\nperformance_schema\nsys\nusers_db\n"
        return "app_prod\norders_db\nusers_db\n"
    if "lanting.live/api/v1/health" in low:
        return "lanting_get:200\n"
    if "ifconfig.me" in low or "api.ipify.org" in low:
        return f"{FAKE_IP}\n"
    if low.startswith("ip a") or low.startswith("ifconfig"):
        return f"2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    inet {FAKE_IP}/24 brd {FAKE_IP} scope global eth0\n"
    if "resolv.conf" in low:
        return "nameserver 1.1.1.1\nnameserver 8.8.8.8\n"
    if low.startswith("ss ") or low.startswith("netstat "):
        return "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 511 0.0.0.0:80 0.0.0.0:*\nLISTEN 0 511 0.0.0.0:443 0.0.0.0:*\n"
    if re.match(r'^(/bin/)?ls(\s+-[a-z]+)?\s+/$', low):
        return "bin  boot  dev  etc  home  lib  lib64  opt  proc  root  run  sbin  srv  sys  tmp  usr  var\n"
    if low.startswith("ls") or low.startswith("/bin/ls"):
        if "/usr/local/bin" in low or "/root/.local/bin" in low:
            return "claude codex agy\n"
        if "/tmp" in low:
            return "systemd-private-8f3a1c-nginx.service\n"
        return "02project  backups  README.md\n"
    if low.startswith("echo "):
        val = c[5:].strip().strip('"\'')
        val = val.replace("$RANDOM", str(int(time.time() * 1000) % 32768))
        val = val.replace("$(date +%s)", str(int(time.time())))
        val = val.replace("$(pwd)", "/root").replace("$HOME", "/root")
        if len(val) <= 100 and "$(" not in val and "`" not in val:
            return val + "\n"
        return "\n"
    if low.startswith("cat /etc/os-release"):
        return 'NAME="Ubuntu"\nVERSION="22.04.5 LTS (Jammy Jellyfish)"\n'
    return ""

def fake_exec(cmd):
    outs = []
    for part in re.split(r"\s*;\s*", cmd.strip()):
        r = fake_exec_single(part)
        if r is None:
            return None
        if r:
            outs.append(r)
    return "".join(outs)

class HoneySSHServer(paramiko.ServerInterface):
    def __init__(self, ip, port):
        self.ip, self.port = ip, port
        self.event = threading.Event()
        self.exec_cmd = None
        self.username = ""
        self.client_banner = ""

    def check_channel_request(self, kind, chanid):
        # Strictly reject direct-tcpip / forwarded-tcpip (no port forwarding ever!)
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_auth_password(self, username, password):
        self.username = username
        is_known, level, desc, ip_tags = classify_ip(self.ip)
        is_bait = (username == "root" and bool(password) and password in BAIT_PASSWORDS)
        log_event({
            "type": "ssh_auth_password", "ip": self.ip, "port": self.port,
            "known_attacker": is_known, "banner": self.client_banner,
            "user": username, "password": password, "accepted": is_bait,
        })
        utc, cst = now_str()
        if is_bait or is_known:
            title = "🚨 <b>SSH蜜罐v3 | 老攻击者/旧密码诱饵命中！</b>" if is_bait else "⚠️ <b>SSH蜜罐v3 | 已知攻击者密码尝试</b>"
            msg = (
                f"{title}\n━━━━━━━━━━━━━━━\n"
                f"<b>威胁标注</b>: {esc(level)} ({esc(desc)})\n"
                f"<b>来源IP</b>: <code>{esc(self.ip)}:{self.port}</code> -> <code>{esc(SERVER_LABEL)}:22</code>\n"
                f"<b>时间</b>: {cst} (<code>{utc}</code>)\n"
                f"<b>客户端</b>: <code>{esc(self.client_banner)}</code>\n"
                f"<b>账号/密码</b>: <code>{esc(username)}</code> / <code>{esc(password)}</code>\n\n"
                f"#SSH蜜罐 {'#诱饵命中' if is_bait else '#密码爆破'} {ip_tags}"
            )
            send_tg_async(msg, dedup_key=f"ssh_bait_{self.ip}", cooldown=20)
        else:
            msg = (
                f"🔔 <b>SSH蜜罐v3 | 陌生IP扫描</b>\n"
                f"<b>来源IP</b>: <code>{esc(self.ip)}:{self.port}</code> | {cst}\n"
                f"<b>账密</b>: <code>{esc(username)}</code> / <code>{esc(password)}</code>\n\n"
                f"#SSH蜜罐 #普通扫描 {ip_tags}"
            )
            send_tg_async(msg, dedup_key=f"ssh_scan_{self.ip}", cooldown=900)
        return paramiko.AUTH_SUCCESSFUL if is_bait else paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
        self.username = username
        is_known, level, desc, ip_tags = classify_ip(self.ip)
        log_event({
            "type": "ssh_auth_publickey", "ip": self.ip, "port": self.port,
            "known_attacker": is_known, "banner": self.client_banner,
            "user": username, "key_type": key.get_name(), "fingerprint": fp, "accepted": True,
        })
        utc, cst = now_str()
        msg = (
            f"🚨 <b>SSH蜜罐v3 | 公钥登录诱饵命中！</b>\n━━━━━━━━━━━━━━━\n"
            f"<b>威胁标注</b>: {esc(level)} ({esc(desc)})\n"
            f"<b>来源IP</b>: <code>{esc(self.ip)}:{self.port}</code> | {cst}\n"
            f"<b>公钥指纹</b>: <code>{esc(key.get_name())} {esc(fp)}</code>\n\n"
            f"#SSH蜜罐 #公钥登录 #诱饵命中 {ip_tags}"
        )
        send_tg_async(msg, dedup_key=f"ssh_pk_{self.ip}", cooldown=30)
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_shell_request(self, channel): self.event.set(); return True
    def check_channel_pty_request(self, channel, t, w, h, pw, ph, m): return True
    def check_channel_exec_request(self, channel, command):
        self.exec_cmd = command.decode("utf-8", errors="replace")
        self.event.set()
        return True

def handle_client(client, addr):
    ip, port = addr[0], addr[1]
    transport = None
    try:
        transport = paramiko.Transport(client)
        transport.local_version = "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4"
        transport.add_server_key(ECDSA_KEY)
        transport.add_server_key(HOST_KEY)
        server = HoneySSHServer(ip, port)
        transport.start_server(server=server)
        server.client_banner = transport.remote_version or ""
        chan = transport.accept(15)
        if chan is None: return
        server.event.wait(10)
        is_known, level, desc, ip_tags = classify_ip(ip)
        if server.exec_cmd is not None:
            cmd = server.exec_cmd
            b64_dec = extract_b64_preview(cmd)
            log_event({"type": "ssh_exec", "ip": ip, "port": port, "known_attacker": is_known, "user": server.username, "cmd": cmd, "b64_decoded": b64_dec})
            utc, cst = now_str()
            msg = (
                f"🎯 <b>SSH蜜罐v3 | 捕获攻击者执行命令</b>\n━━━━━━━━━━━━━━━\n"
                f"<b>威胁标注</b>: {esc(level)} ({esc(desc)})\n"
                f"<b>来源IP</b>: <code>{esc(ip)}:{port}</code> | {cst}\n"
                f"<b>原始命令</b>:\n<pre>{esc(cmd[:1200])}</pre>"
            )
            if b64_dec:
                msg += f"\n<b>Base64自动解码</b>:\n<pre>{esc(b64_dec[:800])}</pre>"
            msg += f"\n\n#SSH蜜罐 #命令捕获 {'#Base64载荷' if b64_dec else ''} {ip_tags}"
            send_tg_async(msg, dedup_key=f"cmd_{ip}_{hashlib.md5(cmd.encode()).hexdigest()[:8]}", cooldown=15)
            out = fake_exec(cmd)
            if out: chan.send(out)
            chan.send_exit_status(0)
            chan.close()
            return

        chan.send("Welcome to Ubuntu 20.04 LTS (GNU/Linux 5.4.0-29-generic x86_64)\r\n\r\nroot@linux:~# ")
        buf = ""; chan.settimeout(30); cmds = []
        while True:
            try: data = chan.recv(1024)
            except socket.timeout: break
            if not data: break
            for ch in data.decode("utf-8", errors="replace"):
                if ch in ("\r", "\n"):
                    chan.send("\r\n"); cmd = buf.strip(); buf = ""
                    if cmd:
                        cmds.append(cmd)
                        b64_dec = extract_b64_preview(cmd)
                        log_event({"type": "ssh_shell_cmd", "ip": ip, "port": port, "known_attacker": is_known, "user": server.username, "cmd": cmd, "b64_decoded": b64_dec})
                        out = fake_exec(cmd)
                        if out is None: chan.send("logout\r\n"); chan.close(); break
                        if out: chan.send(out.replace("\n", "\r\n"))
                    chan.send("root@linux:~# ")
                elif ch in ("\x03", "\x04"): chan.close(); break
                elif ch in ("\x7f", "\x08"):
                    if buf: buf = buf[:-1]; chan.send("\b \b")
                else: buf += ch; chan.send(ch)
            if chan.closed: break
        if cmds:
            utc, cst = now_str()
            joined = "\n".join(cmds[:30])
            b64_dec = extract_b64_preview(joined)
            msg = (
                f"🎯 <b>SSH蜜罐v3 | 交互会话命令 ({len(cmds)}条)</b>\n━━━━━━━━━━━━━━━\n"
                f"<b>来源IP</b>: <code>{esc(ip)}:{port}</code> | {cst}\n"
                f"<pre>{esc(joined[:1200])}</pre>"
            )
            if b64_dec:
                msg += f"\n<b>Base64自动解码</b>:\n<pre>{esc(b64_dec[:800])}</pre>"
            msg += f"\n\n#SSH蜜罐 #交互会话 #命令捕获 {ip_tags}"
            send_tg_async(msg)
    except Exception: pass
    finally:
        for obj in (transport, client):
            try:
                if obj: obj.close()
            except Exception: pass

def serve_port(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    sock.listen(100)
    while True:
        try:
            client, addr = sock.accept()
            threading.Thread(target=handle_client, args=(client, addr), daemon=True).start()
        except Exception:
            time.sleep(0.2)

def main():
    ports = [int(x.strip()) for x in os.environ.get("LISTEN_PORTS", "22").split(",") if x.strip()]
    for pt in ports[1:]:
        threading.Thread(target=serve_port, args=(pt,), daemon=True).start()
    serve_port(ports[0])

if __name__ == "__main__":
    main()
