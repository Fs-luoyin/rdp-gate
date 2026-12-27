# rdp-gate

**RDP 账号门 / RDP Account Gate** — a small protocol-aware guard for exposing RDP through a public relay without letting scanners or unknown clients reach the real PC.

> ⚠️ 状态：可用的参考实现，仍在整理中。RDP 协议细节以实测为准，不要在没有测试的情况下暴露到新的生产环境。

## 它做什么

```
Windows App / mstsc ──TLS──▶ VPS rdp-gate :3389
                              ├─ scanner (32B NTLM TYPE1) → fake challenge / log / reject
                              └─ real client (40B TYPE1) → transparent byte relay
                                   └─ frps :13390 → frp tunnel → hinas FreeRDP proxy :3390 → PC :3389
                                        └─ SAM / CredSSP 校验 + 原样拨号
```

- **扫描器**：按 NTLM TYPE1 指纹识别，给出假挑战并记录 `reject`，不联系后端。
- **真实客户端**：字节级透传到 `upstream`，凭据校验由后端 FreeRDP proxy 的 SAM 完成。
- **`mode`**：当前实现中为 `learning`；门不会记录密码，日志只含用户名、来源 IP、判决等字段。
- 管理台（可选）：`admin/server.py` + `admin/static/index.html`，只读统计 + 口令保护的重启/白名单接口。

> 这不是通用防火墙、WAF 或“所有端口都能用”的代理。它目前只对 **RDP over NTLM/CredSSP** 的协议细节做过验证。

## 最小目录结构

```
src/gate.py              RDP 门（Python 3.8+，stdlib；证书解析需 cryptography）
examples/config.example.json
deploy/rdp-gate.service  systemd 示例
scripts/gen-cert.py      自签名证书生成
docs/                    架构说明、图解、规格
admin/                   可选内网管理台（server.py / stats.py / static/index.html）
tests/                   协议与单元自测、mock engine/PC
```

## 快速开始（只建议在本机/内网测试）

1. 准备 Python 3.8+：

```bash
python3 -m pip install cryptography   # 仅生成证书/证书公钥哈希时需要
```

2. 复制配置并生成证书：

```bash
cp examples/config.example.json config.json
python3 scripts/gen-cert.py .         # 写入 gate-cert.pem / gate-key.pem（key 权限 600）
```

3. 编辑 `config.json`。关键字段：

| 字段 | 作用 |
|---|---|
| `listen_port` | 对外监听端口（默认 3389）；也可用 `--listen-port` 覆盖 |
| `upstream` | 真客户端透传目标，格式 `host:port`（默认 `127.0.0.1:13390`，即 frps 到后端 proxy 的隧道端口） |
| `mode` | `learning`（当前验证模式）；协议逻辑见 `src/gate.py` |
| `whitelist` | 早期学习分支的账号名列表；**最终透传路径以 hinas FreeRDP proxy 的 SAM 为准** |
| `spn_host` | CredSSP EPA target name 用的主机名（生产用你的真实 RDP 主机名） |
| `engine_*` | 旧的自研凭据引擎字段；当前透传架构不使用，配置示例保留兼容位 |

4. 启动：

```bash
python3 src/gate.py --config ./config.json
```

5. 验证：先用扫描器/自测确认 `reject` 行为，再用真实客户端验证后端 proxy 和 SAM。

更多部署细节见 [docs/deployment.md](docs/deployment.md)。

## 端口与中转站需要什么

门的链路涉及 **四个不同的端口/机器**，改端口时要成对改，不是只改门配置：

| 环节 | 典型值 | 配置位置 |
|---|---|---|
| 门对外监听 | `3389` | 门 `listen_port` + 云安全组/NAT |
| 门 → 中转站（frps） | `13390` | 门 `upstream` + frps allowPorts |
| frps → hinas frpc | `13390` | frpc `remotePort`（公网侧转发） |
| hinas 本地 FreeRDP proxy | `3390` | frpc `localPort` |
| proxy → Windows PC | PC 局域网 `3389` | proxy `[Target] Host/Port` |

**关于独立服务器**：

- 门本身很轻（一个 Python asyncio 进程），可以跑在一台小 VPS 上；它需要公网可达的入口端口（或通过已有 NAT 映射）。
- 真实 RDP 字节透传需要后端 **FreeRDP proxy + SAM 校验**；原始部署里 proxy 在 hinas（玩客云）上，用打补丁的 FreeRDP 3.35。搬到独立服务器需要重新编译/适配，不是复制配置即可。
- 中转站（frp）必须有公网可达端口供 frpc 连入；没有公网 IP 时可用 frps/VPS 或其他隧道。
- 不建议把 Windows PC 的 3389 直接暴露公网；保持只让 proxy 在局域网内访问。

## 安全声明（请先读）

- **不要提交** `config.json`、证书私钥、`token`、真实日志、真实 IP/域名/账号；`.gitignore` 已覆盖常见文件。
- 仓库里的 `config.example.json` 使用占位值，不能直接当生产凭据。
- 门会记录被尝试的用户名和来源 IP（正常运维/审计需要），请按你的隐私政策设置日志保留。
- 现有实现兼容 Windows NLA/CredSSP 的实测路径，但协议细节（证书、SPN、TLS 版本等）对 Windows 版本敏感；上线前在你的客户端上实测。
- 本项目不包含 FreeRDP 源码；需要另行准备 FreeRDP proxy 3.35 + 相应补丁/配置。也不包含真实凭据引擎。

## 测试

```bash
python3 -m py_compile src/gate.py admin/server.py admin/stats.py
cd tests && python3 test_gate_v2.py        # 需要 tests/ 下的测试证书（本地生成的假证）
```

## 核心算法与两条转发路线

- **NTLM TYPE1 指纹**：门从第一个 NTLM TYPE1 检查 `NEGOTIATE_VERSION` 标志（`0x02000000`）。
  - 无 version 标志（常见 32 字节裸 TYPE1）→ 扫描器诱捕/学习模式 `reject`，不连后端。
  - 带 version 标志（典型 mstsc/Windows App 为 40 字节）→ 真实客户端，转发到 `upstream`。
  - 判据按标志位，不把长度当唯一硬判据。
  - 长度复核：日志中可完整判定的样本只有 32 字节（无 version）和 40 字节（带 version）；“36 字节”旧说法未找到原始样本，**在文档中列为待复核**，不当作已确认发现。
- **两条路线可配**（`config.json` 的 `route`）：
  - `direct`（默认）：FreeRDP proxy 开 GFX + `Microsoft::Windows::RDS::Graphics` passthrough，图形不解码不重编码，低延迟。
  - `reencode`：后端 proxy 关闭 GFX（`GFX=false` 并从 `Passthrough` 移除 Graphics），走传统位图更新（解码后重新编码）；兼容性备用，CPU 更高。
  - 用 `scripts/set_proxy_route.py` 切换后端 `config.ini`；可选 `upstream_reencode` 配第二个 proxy 端点。`reencode` 的 3.35 真机端到端显示**尚未回归验证**。
- 示例：`examples/config.example.json`（direct）、`examples/config.reencode.example.json`（reencode）；详见 [docs/algorithm-and-routes.md](docs/algorithm-and-routes.md)。

## FreeRDP 依赖与许可

- FreeRDP 是 **Apache License 2.0**（不是 MIT）；本项目是 MIT，两者兼容。来源：<https://github.com/FreeRDP/FreeRDP> / [LICENSE](https://github.com/FreeRDP/FreeRDP/blob/master/LICENSE)。
- 推荐作为**独立外部依赖**安装，引用官方下载链接（<https://github.com/FreeRDP/FreeRDP/releases> 或 `3.35.0` tag），固定版本并校验哈希；安装脚本/安装包保留其 LICENSE/NOTICE。
- 直接打包 FreeRDP 二进制/源码进安装包虽然可行，但必须随包附 Apache-2.0 许可证、NOTICE、版本/修改说明与源码获取方式；本项目生产用 3.35.0 有本地补丁，需一并发布补丁集。
- 若制作一体安装包，须同时带上 FreeRDP 许可证、版本与源码获取说明。

## 文档

- [docs/algorithm-and-routes.md](docs/algorithm-and-routes.md) — 算法、TYPE1 指纹、direct/reencode 两条路线
- [docs/deployment.md](docs/deployment.md) — 部署、端口、systemd、回滚
- [docs/rdp-architecture-original.md](docs/rdp-architecture-original.md) — 原始最终架构笔记（已脱敏；含内部主机路径，按需参考）
- [docs/illustrated-guide.md](docs/illustrated-guide.md) — 图解版原理
- [docs/phase2-spec.md](docs/phase2-spec.md) — 二期协议规格（历史设计，注意部分内容已被最终透传架构替代）

## License

MIT License — 详见仓库根目录的 [LICENSE](LICENSE)。
