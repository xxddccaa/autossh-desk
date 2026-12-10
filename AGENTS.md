# AGENTS.md

## Agent 自动化操作入口

本项目主要由 AI Agent 操作维护。执行以下任务时，**先加载并遵循项目技能 [.agents/skills/autossh-desk-ops/SKILL.md](.agents/skills/autossh-desk-ops/SKILL.md)**：

- 检查 OpenVPN / 本机对目标服务的直连可达性
- 查询、新增、修改、启停、诊断或排查 AutoSSH Desk 隧道

核心速查：

- 本地服务默认监听 `http://127.0.0.1:8765`（先查 `GET /api/health` 与 `GET /api/tunnels` 获取现有 `ssh_target` 和已用端口）。
- 所有写接口（`POST` / `PATCH` / `PUT` / `DELETE` `/api/*`）需先通过 `GET /api/session` 获取令牌并放入请求头 `x-autossh-desk-token`。
- 测试 OpenVPN 对目标 HTTP/HTTPS 服务的连通性时，必须使用 `curl --noproxy '*'` 绕过终端 `HTTP_PROXY` / `HTTPS_PROXY`，因为 `ssh -R` 由本机直连目标。

## 隧道配置

新增、修改或排查 AutoSSH Desk 隧道前，先阅读 [docs/ssh-tunnel-setup.md](docs/ssh-tunnel-setup.md)。

必须遵守：

- 先验证 SSH 别名可用（`ssh -G <alias>`、`ssh <alias> true`），再在界面或 API 填写。
- 使用 SSH 别名时，“SSH 端口”和“私钥路径”留空，让 `~/.ssh/config` 生效；仅当别名未定义时填写。
- 区分 SSH 端口、远端监听端口和目标端口。
- 反向转发（`ssh -R`）的目标由运行 autossh 的本机解析和连接。
- 不要在文档、日志、提交或截图中写真实 IP、域名、用户名、密钥路径、隧道 ID 等敏感信息。

相关文档：

- [.agents/skills/autossh-desk-ops/SKILL.md](.agents/skills/autossh-desk-ops/SKILL.md)
- [docs/manual-testing.md](docs/manual-testing.md)
- [docs/remote-port-conflict.md](docs/remote-port-conflict.md)
