---
name: autossh-desk-ops
description: >-
  Operational runbook for AI agents managing AutoSSH Desk (WikiTunnel) via its
  local HTTP API, verifying OpenVPN direct reachability (bypassing HTTP_PROXY),
  discovering active SSH targets and free remote ports, creating/starting/stopping
  reverse SSH tunnels, and running end-to-end verification.
---

# AutoSSH Desk Agent 操作指南

本技能用于让 AI Agent 直接通过本地 API、SSH 诊断与网络探测完成隧道的查询、验证、创建、启动与排查，无需临时翻找源码或进程。

> **脱敏要求**：所有文档、提交、日志和回复示例不得包含真实 IP、内网域名、用户名、私钥路径或隧道 ID（对用户直接汇报当前操作结果时除外，但禁止写入仓库文件）。

---

## 1. 服务发现与 API 认证

AutoSSH Desk 后端默认监听本机 `http://127.0.0.1:8765`。

1. **检查服务是否运行**：
   ```bash
   curl -s http://127.0.0.1:8765/api/health
   ```
   若未运行，可检查仓库根目录 `run.sh` 或 `ps aux | grep app.py`。

2. **获取会话令牌（写操作必需）**：
   所有 `POST` / `PATCH` / `PUT` / `DELETE` 请求（`/api/*`）都必须在请求头携带 `x-autossh-desk-token`：
   ```bash
   TOKEN=$(curl -s http://127.0.0.1:8765/api/session | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")
   ```

3. **列出当前所有隧道**（用于复用已有 `ssh_target` 并避开已占用 `remote_port`）：
   ```bash
   curl -s http://127.0.0.1:8765/api/tunnels | python3 -c "
   import sys, json
   for t in json.load(sys.stdin):
       cfg, rt = t['tunnel'], t['runtime']
       print(f\"{cfg['id']} | {cfg['name']} | {cfg['ssh_target']} | {cfg['remote_bind_host']}:{cfg['remote_port']} -> {cfg['target_host']}:{cfg['target_port']} | {rt['state']}\")
   "
   ```

> **沙箱提示**：访问 `127.0.0.1:8765`、目标域名或执行 `ssh` 均涉及网络/本机服务，在沙箱受限环境下需要以非沙箱模式执行命令。

---

## 2. 新增反向转发隧道标准流程

### Step 1：验证 OpenVPN 直连可达性（关键：绕过 HTTP 代理）

终端环境常设置了 `HTTP_PROXY` / `HTTPS_PROXY`，但 `ssh -R` 是由**本机直接解析 DNS 并建立 TCP 连接**，不会走 HTTP 代理。

- **HTTPS / HTTP 目标**：必须使用 `--noproxy '*'` 测试真实 OpenVPN 直连能力：
  ```bash
  curl --noproxy '*' -I -m 8 https://target.example.com/
  ```
  只要能完成 DNS、TLS 握手并返回 HTTP 响应（如 `200`/`302`/`404`/`401` 等），即说明 OpenVPN 路由与 DNS 正常。若仅代理可达而 `--noproxy '*'` 超时，说明流量依赖代理，OpenVPN 直连不通，需先排查 VPN 路由/DNS。
- **非 HTTP TCP 目标**（如 PostgreSQL、Redis）：
  ```bash
  nc -z -w 5 target.example.com 5432
  ```

### Step 2：确定 `ssh_target` 与空闲 `remote_port`

1. 从 `GET /api/tunnels` 输出中查看现有隧道使用的 `ssh_target`（若已有同目标组，新隧道启动时会自动合并进同一个 `autossh` 进程）和已占用的 `remote_port`。
2. 若使用 `~/.ssh/config` 别名：
   - 先运行 `ssh -G <alias> | grep -E '^(hostname|user|port|identityfile) '`
   - 保持 `ssh_port: null`、`identity_file: null`，让 OpenSSH 配置生效。
3. 验证 SSH 免密认证并确认待选远端端口空闲（无输出表示空闲）：
   ```bash
   ssh -o BatchMode=yes -o ConnectTimeout=8 <ssh_target> "true && ss -ltnp 'sport = :<remote_port>'"
   ```
   若端口已被占用，切勿盲目 `kill`，先按 [docs/remote-port-conflict.md](../../../docs/remote-port-conflict.md) 核查或另选空闲端口。

### Step 3：通过 API 创建并启动隧道

`POST /api/tunnels` 字段说明（`TunnelInput`）：
- `name` (str): 显示名称
- `ssh_target` (str): SSH 目标或别名
- `ssh_port` (int | null): 使用别名且已配端口时填 `null`
- `remote_bind_host` (str): 默认 `"127.0.0.1"`
- `remote_port` (int): 远端空闲监听端口
- `target_host` (str): 目标主机/域名（不含协议与路径）
- `target_port` (int): 目标端口（HTTPS 为 `443`，HTTP 为 `80`）
- `identity_file` (str | null): 使用别名或 Agent 时填 `null`
- `server_alive_interval` (int): 默认 `30`
- `server_alive_count_max` (int): 默认 `3`
- `connect_timeout` (int): 默认 `10`
- `auto_reconnect` (bool): 建议 `true`
- `auto_start` (bool): 按需，默认 `false`
- `auto_clean_conflict` (bool): 默认 `false`（仅独占端口且明确授权时开启）

示例（创建并立即启动）：
```bash
python3 -c '
import json, urllib.request

base = "http://127.0.0.1:8765"
token = json.loads(urllib.request.urlopen(f"{base}/api/session").read())["token"]

payload = {
    "name": "Example Service",
    "ssh_target": "tunnel-host",
    "ssh_port": None,
    "remote_bind_host": "127.0.0.1",
    "remote_port": 10452,
    "target_host": "target.example.com",
    "target_port": 443,
    "identity_file": None,
    "server_alive_interval": 30,
    "server_alive_count_max": 3,
    "connect_timeout": 10,
    "auto_reconnect": True,
    "auto_start": False,
    "auto_clean_conflict": False,
}

req = urllib.request.Request(
    f"{base}/api/tunnels",
    data=json.dumps(payload).encode(),
    headers={"Content-Type": "application/json", "x-autossh-desk-token": token},
    method="POST",
)
created = json.loads(urllib.request.urlopen(req).read())
tid = created["tunnel"]["id"]

req2 = urllib.request.Request(
    f"{base}/api/tunnels/{tid}/start",
    data=b"",
    headers={"x-autossh-desk-token": token},
    method="POST",
)
print(urllib.request.urlopen(req2).read().decode())
'
```

### Step 4：端到端验证

1. **确认应用状态**：查询 `GET /api/tunnels`，确认目标隧道（及同 `ssh_target` 组内其他隧道）`runtime.state == "connected"`。
2. **确认远端监听与真实协议转发**：
   - HTTPS 目标（保留 SNI 与证书校验，不使用 `-k`）：
     ```bash
     ssh -o BatchMode=yes <ssh_target> "ss -ltnp 'sport = :<remote_port>' && curl --noproxy '*' --connect-to <target_host>:<target_port>:127.0.0.1:<remote_port> --max-time 8 -I https://<target_host>/"
     ```
   - 其他 TCP 目标：
     ```bash
     ssh -o BatchMode=yes <ssh_target> "ss -ltnp 'sport = :<remote_port>' && nc -z -w 4 127.0.0.1 <remote_port>"
     ```

---

## 3. 常用运维 API 速查

以下写接口均需携带 `x-autossh-desk-token` 请求头：

| 操作 | 方法与路径 | 说明 |
| --- | --- | --- |
| 启动/停止/重启单条 | `POST /api/tunnels/{id}/start\|stop\|restart` | 同 `ssh_target` 会合并管理 |
| 按 SSH 目标启停整组 | `POST /api/servers/start\|stop` | 请求体 `{"ssh_target": "..."}` |
| 运行诊断测试 | `POST /api/tunnels/{id}/test` | 返回 DNS、TCP、SSH、监听检查详情 |
| 修改配置 | `PATCH /api/tunnels/{id}` | 运行中会返回 `409`，需先 `stop` |
| 删除隧道 | `DELETE /api/tunnels/{id}` | 运行中会返回 `409`，需先 `stop` |
| 查看日志 | `GET /api/tunnels/{id}/logs` | 纯文本日志 |
| 预览端口冲突 | `POST /api/tunnels/{id}/conflict/preview` | 返回占用进程与一次性清理令牌 |
| 清理端口冲突 | `POST /api/tunnels/{id}/conflict/clean` | 仅在核对 PID 与进程为 `sshd` 后调用 |
