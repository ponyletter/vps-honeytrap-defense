# VPS Honeytrap Defense (v3.1) — Lightweight Defensive SSH / HTTP / Cloudflare Worker Honeypot & Beelzebub Integration

[English](./README.md) | [中文说明](./README_zh.md)

> **Purely Defensive Architecture**: Zero real OS command execution, zero outbound network connections, zero SSH port-forwarding (`direct-tcpip` / `forwarded-tcpip` strictly rejected), and real-time Telegram threat alerting with automatic Base64 payload decoding.

## Why This Project Exists
Built during a real multi-VPS intrusion response (`2026-11-29` – `2026-12-15`), where attackers reused stolen high-port SSH credentials to deploy `chisel` reverse SOCKS5 tunnels, systemd reverse-SSH backdoors, MySQL dump commands, and Cloudflare Worker HTTP proxies. Instead of simply closing legacy ports, this project turns leaked ports (`22`, `39822`, `25822`, `47823`, etc.) and hijacked Cloudflare Workers into isolated, low-footprint intelligence traps.

## Key Features (v3.1)
- **Multi-Port Isolated SSHv2 Honeypot (`ssh_honeypot.py`)**:
  - Supports multiple listen ports (`LISTEN_PORTS=39822,22`) and custom leaked bait passwords (`BAIT_PASSWORDS=...`) via `.env`.
  - **Strict Empty-Password Rejection**: Blocks noisy `SSH-2.0-Go` empty-password scanners from triggering false bait alerts.
  - **Realistic Static Emulation**: Safely emulates `id`, `hostname`, `uname`, `docker ps`, `systemctl is-active docker`, `command -v docker`, `docker exec ... mysql`, `curl https://ifconfig.me`, `ss -ltnp`, etc. in memory so attackers reveal stage-2 payloads without ever touching the real OS.
  - **Automatic Base64 Forensic Decoding**: Automatically extracts and decodes Base64-encoded shell payloads in both JSONL logs (`/var/log/honeytrap/ssh.jsonl`) and Telegram alerts.
- **HTTP / OOB SSRF Honeypot (`http_honeypot.py`)**: Captures `/proxy`, `/redirect`, `/relay`, `/r/...`, and SSRF metadata probes (`169.254.169.254`).
- **Cloudflare Edge Worker Honeypot (`cloudflare_worker_honeypot.js`)**: Drop-in replacement for hijacked proxy Workers that logs headers/IPs/paths and pushes alerts to Telegram without relaying any traffic.
- **Threat-Tagged Telegram Notifier (`tg_notify.py`)**: Classifies known attacker IPs vs generic internet scans, deduplicates noisy scans, and appends searchable `#hashtags`.

## Integration with [Beelzebub](https://github.com/beelzebub-labs/beelzebub) (AI / LLM High-Interaction Mode)
If you want **LLM-powered dynamic shell responses** (using OpenAI / Ollama / OpenRouter) while keeping the same zero-execution safety model, this repository includes ready-to-use **Beelzebub YAML profiles** in [`beelzebub-profiles/`](./beelzebub-profiles/):

| Mode | Best For | Resource Footprint | Command Emulation |
|---|---|---|---|
| **VPS Honeytrap v3.1 (Python)** | Lightweight 24/7 fleet deployment on low-RAM VPSs (`512MB–1GB`) + instant Telegram `#hashtag` alerts + Base64 auto-decode | ~25 MB RAM | Fast deterministic static emulation (`docker`, `mysql`, `curl`, `ss`, `id`) |
| **[Beelzebub](https://github.com/beelzebub-labs/beelzebub) (Go + LLM)** | Deep engagement against interactive human/AI attackers using custom YAML protocol profiles (`SSH`, `HTTP`, `TCP`, `MCP`) | ~50 MB RAM + LLM API | Dynamic AI-generated Ubuntu terminal & HTTP responses |
| **Hybrid Deployment (Recommended)** | Run Honeytrap v3.1 on edge VPSs & Beelzebub on dedicated decoy hosts | Low | Combines instant TG alerting with deep AI deception |

### Quick Start: Beelzebub Profiles
```bash
git clone https://github.com/beelzebub-labs/beelzebub.git
cp beelzebub-profiles/beelzebub-config.yaml beelzebub/configurations/beelzebub.yaml
cp beelzebub-profiles/ssh-22.yaml beelzebub/configurations/services/ssh-22.yaml
cp beelzebub-profiles/http-80.yaml beelzebub/configurations/services/http-80.yaml
# Set your LLM provider & API key in ssh-22.yaml, then run Beelzebub in Docker or Go
```

## Quick Start: VPS Honeytrap v3.1
```bash
apt-get update && apt-get install -y python3-paramiko
mkdir -p /opt/honeytrap /var/log/honeytrap
cp ssh_honeypot.py tg_notify.py /opt/honeytrap/
ssh-keygen -t rsa -b 2048 -m PEM -N '' -f /opt/honeytrap/ssh_honeypot_host_rsa.key
ssh-keygen -t ecdsa -b 256 -m PEM -N '' -f /opt/honeytrap/ssh_honeypot_host_ecdsa.key
cp .env.example /opt/honeytrap/honeypot.env
# Edit /opt/honeytrap/honeypot.env with TG_BOT_TOKEN, TG_CHAT_ID, LISTEN_PORTS, BAIT_PASSWORDS
python3 -u /opt/honeytrap/ssh_honeypot.py
```

## Real-World Captured Attacker Commands
See [`samples/captured_attacker_commands.md`](./samples/captured_attacker_commands.md) for sanitized, real-world attacker TTPs captured by this honeypot fleet (including Base64-decoded payloads, Docker/MySQL enumeration, SOCKS5 relay commands, and HTTP SSRF probes).

## Comparison with Other Open-Source Honeypots
- **Cowrie**: Full Python fake filesystem SSH/Telnet honeypot; heavier setup, widely fingerprinted by modern bots.
- **Beelzebub**: Modern Go + LLM framework with YAML service definitions (SSH/HTTP/TCP/MCP) — **recommended upgrade path** integrated in `beelzebub-profiles/`.
- **T-Pot / Dionaea / Heralding**: Heavy all-in-one multi-container stacks (`8–16 GB RAM`), suited for dedicated research boxes rather than production VPSs.

## Security & Legal Notice
This repository is strictly for **defensive threat detection, incident forensics, and abuse reporting**. Do not use any component for unauthorized access or offensive counter-attacks.
