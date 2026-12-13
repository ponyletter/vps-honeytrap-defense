# VPS Honeytrap Defense (v3)

> **定位声明**：本项目为**纯防御型轻量级多协议蜜罐套件**（SSHv2 + HTTP/OOB + Cloudflare Worker + Telegram 实时告警），专门用于**低配置 VPS 的入侵监测、攻击者命令与 Base64 载荷取证、扫描诱捕与横向移动监测**。绝不执行任何真实系统命令、绝不允许端口转发、绝不包含任何反向攻击或投毒逻辑。

## 一、核心特性（v3）

1. **纯沙箱拟真 SSHv2 蜜罐（`ssh_honeypot.py`）**：
   - 使用独立 RSA + ECDSA 主机密钥，兼容 OpenSSH 9.x 与旧版客户端，绝不触碰真实 `/etc/ssh/ssh_host_*`。
   - **绝对隔离**：零 `os.system` / `subprocess` 调用，拒绝一切 `direct-tcpip` / `forwarded-tcpip` 端口转发请求。
   - **高拟真静态回显**：模拟 `id`、`whoami`、`uname -a`、`which`/`command -v`、`python3 -V`、`ip a`、`cat /etc/resolv.conf`、`ss -ltnp`、`curl ifconfig.me`/`api.ipify.org`、`ls`、`echo` 等常用侦察命令，诱导自动化扫描器暴露更多后续载荷。
   - **Base64 自动取证解码**：自动识别攻击者发送的 Base64 脚本并在 JSONL 日志与 Telegram 告警中附带解码预览。
2. **HTTP / OOB / SSRF 蜜罐（`http_honeypot.py`）**：
   - 配合 Nginx 捕获针对直连 IP、`/proxy`、`/relay`、`/redirect`、`/oauth`、`169.254.169.254` 及 OOB 回调域名的探测请求。
3. **Cloudflare Worker 边缘蜜罐（`cloudflare_worker_honeypot.js`）**：
   - 替换被攻击者滥用的代理/探测 Worker，废除出站转发，实时捕获真实 IP、ASN、国家与请求详情。
4. **Telegram HTML 智能降噪告警（`tg_notify.py`）**：
   - 支持已知攻击者黑名单自动标红、陌生扫描 15 分钟合并降噪、以及 `#SSH蜜罐`、`#HTTP蜜罐`、`#CF蜜罐`、`#Base64载荷`、`#IP_x_x_x_x` 等 `#关键词` 检索标签。

## 二、主流开源防御蜜罐选型对比

| 开源项目 | 侧重协议/场景 | 内存需求 | 适用建议 |
| :--- | :--- | :--- | :--- |
| **本项目 (`vps-honeytrap-defense`)** | SSHv2 + HTTP/OOB + CF Worker + TG 实时告警 | **~30MB** | 适合 1C1G–2C4G 生产 VPS 与真实业务共存，零依赖、部署快、自带降噪与 Base64 解码 |
| **Cowrie** (`cowrie/cowrie`) | 中/高交互 SSH & Telnet 蜜罐（内置完整虚拟文件系统与文件下载捕获） | ~150–300MB | **最推荐作为进阶 SSH 蜜罐**：若您想捕获攻击者 `wget`/`curl` 下载的二进制样本，建议单独用 Docker 部署 Cowrie |
| **Beelzebub** (`mariocandela/beelzebub`) | **AI/LLM 拟真蜜罐**（支持 SSH / HTTP / TCP / MCP，用 LLM 动态生成逼真终端输出） | ~100MB + LLM API | 适合深度研究 AI 自动化扫描器与交互式攻击者，拟真度最高 |
| **Heralding** (`johnnykv/heralding`) | 低交互多协议凭据捕获（SSH/FTP/Telnet/HTTP/RDP/VNC/MySQL/PG） | ~100MB | 适合纯收集撞库账号密码字典 |
| **Dionaea** (`DinoTools/dionaea`) | SMB/HTTP/FTP/MSSQL/SIP 漏洞利用与恶意软件样本捕获 | ~256MB | 适合专门捕获蠕虫与二进制恶意样本 |
| **Conpot** (`mushorg/conpot`) | ICS/SCADA 工控协议（Modbus/S7/SNMP） | ~256MB | 仅适用于工控安全研究，普通 VPS 无需部署 |
| **T-Pot** (`telekom-security/tpotce`) | 全家桶集成平台（内置 Cowrie、Dionaea、Heralding、ELK 可视化大屏） | **8GB–16GB RAM** | 适合专用高配蜜罐机（不适合与生产业务混布） |
| **CHN** (`CommunityHoneyNetwork`) | 多节点分布式蜜罐集中管理平台 | 4GB+ | 适合拥有 10+ 节点统一汇总日志的团队 |

## 三、快速部署

```bash
apt-get update && apt-get install -y python3-paramiko
cp .env.example /etc/honeytrap.env && chmod 600 /etc/honeytrap.env
# 编辑 /etc/honeytrap.env 填入您的 TG_BOT_TOKEN 与 TG_CHAT_ID
# 生成独立主机密钥（勿覆盖 /etc/ssh/ssh_host_*）
ssh-keygen -m PEM -t rsa -b 2048 -f /opt/honeytrap/ssh_honeypot_host_rsa.key -N ""
ssh-keygen -m PEM -t ecdsa -b 256 -f /opt/honeytrap/ssh_honeypot_host_ecdsa.key -N ""
```
