# VPS Honeytrap Defense (v3.1) — 轻量级防御型 SSH / HTTP / Cloudflare Worker 蜜罐与 Beelzebub 联动方案

[English](./README.md) | [中文说明](./README_zh.md)

> **纯防御零执行架构**：绝不执行任何真实操作系统命令、绝不发起出站网络连接、严格拒绝一切 SSH 端口转发（`direct-tcpip` / `forwarded-tcpip`），内置 Base64 载荷自动解码与 Telegram 实时分级告警。

## 项目背景
本项目诞生于一次真实的多台 VPS 横向入侵应急实战（`2026-11-29` – `2026-12-15`）：攻击者利用窃取的高位端口 SSH 凭据植入 `chisel` 反向 SOCKS5 隧道、systemd 反向 SSH 后门、尝试拖取 MySQL 数据库并部署 18 个恶意 Cloudflare Worker 代理。与其单纯关闭旧端口，本项目将泄露的旧 SSH 端口（`22`、`39822`、`25822`、`47823` 等）与被劫持的 Worker 改造成零风险情报诱捕陷阱。

## 核心能力（v3.1）
- **多端口隔离 SSHv2 蜜罐（`ssh_honeypot.py`）**：
  - 通过 `.env` 灵活配置多端口监听（`LISTEN_PORTS=39822,22`）与自定义旧密码诱饵（`BAIT_PASSWORDS=...`）。
  - **严格拒登空密码 `""`**：彻底过滤 `SSH-2.0-Go` 等空密码扫描噪音，避免 Telegram 刷屏。
  - **逼真内存态拟真**：无害模拟 `id`、`hostname`、`uname`、`docker ps`、`systemctl is-active docker`、`command -v docker`、`docker exec ... mysql`、`curl https://ifconfig.me`、`ss -ltnp` 等输出，诱使攻击者持续下发二阶段脚本与 C2 地址。
  - **Base64 自动解码**：自动识别并解码攻击者下发的 Base64 载荷，同步写入 `/var/log/honeytrap/ssh.jsonl` 并推送至 Telegram。
- **HTTP / OOB SSRF 蜜罐（`http_honeypot.py`）**：专捕 `/proxy`、`/redirect`、`/relay` 与云元数据 `169.254.169.254` 探测。
- **Cloudflare Worker 边缘蜜罐（`cloudflare_worker_honeypot.js`）**：无缝替换攻击者上传的代理 Worker，彻底阻断流量中转并回传访问指纹至 Telegram。
- **Telegram 分级告警与 `#标签` 检索（`tg_notify.py`）**：自动标注已知高危攻击者 IP 与普通扫描，支持冷却去重与 `#SSH蜜罐`、`#诱饵命中`、`#命令捕获` 等关键词检索。

## 结合 [Beelzebub](https://github.com/beelzebub-labs/beelzebub)（AI / LLM 高交互拟真模式）
如果您希望在纯防御前提下引入 **大模型（LLM）动态拟真终端**（支持 OpenAI / Ollama / OpenRouter）来深度对抗人工或 AI 自动化攻击者，本仓库已在 [`beelzebub-profiles/`](./beelzebub-profiles/) 提供开箱即用的 Beelzebub YAML 配置模板：

| 方案 | 适用场景 | 资源占用 | 交互拟真方式 |
|---|---|---|---|
| **VPS Honeytrap v3.1 (Python)** | 9+ 台低配 VPS 24/7 全网轻量化部署 + Telegram `#标签` 秒推 + Base64 自动解码 | ~25 MB 内存 | 高速内存态确定性拟真（`docker`、`mysql`、`curl`、`ss`） |
| **[Beelzebub](https://github.com/beelzebub-labs/beelzebub) (Go + LLM)** | 专职诱捕节点深度对抗高水平人工/AI 攻击者（支持 `SSH` / `HTTP` / `TCP` / `MCP` YAML 协议配置） | ~50 MB + LLM API | 大模型实时生成逼真 Ubuntu 终端与 HTTP 响应 |
| **混合部署（推荐）** | 业务/边缘 VPS 跑 Honeytrap v3.1，专用诱饵机跑 Beelzebub | 低 | 兼顾零延迟告警与深度 AI 诱捕 |

## 真实捕获攻击命令样本
完整脱敏后的实战捕获命令（含 Base64 自动解码载荷、MySQL 查库命令、SOCKS5 转发与 `lanting.live` 滥用脚本）见：[`samples/captured_attacker_commands.md`](./samples/captured_attacker_commands.md)。

## 合规与安全声明
本项目仅用于**防御性威胁监测、入侵取证与运营商滥用举证（Abuse Reporting）**，严禁用于任何未授权渗透或反制攻击行为。
