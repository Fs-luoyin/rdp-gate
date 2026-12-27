# 算法、NTLM TYPE1 长度记录与两条转发路线

本文说明 `rdp-gate` 的核心算法、NTLM TYPE1 的字节长度观察，以及 `direct` / `reencode` 两条图形路线的配置方式。实现以 `src/gate.py` 和 `scripts/set_proxy_route.py` 为准。

## 1. 指纹算法

1. 客户端连到门（默认 `:3389`）。门处理 RDP 的 X.224 连接协商（TPKT + X.224 CR/CC），随后升级到 TLS。
2. 在 TLS 内，门读取第一个 NTLM `TYPE1` 消息（`NTLMSSP\0` + type=1），取 `NegotiateFlags` 中的 `NEGOTIATE_VERSION` 位（`0x02000000`）。
3. **只看标志位，不把长度当唯一判据**：
   - 无 `NEGOTIATE_VERSION` → 扫描器/爆破工具路径：门自己构造挑战 `TYPE2` 并写 `reject` 日志、关闭连接，**不连接后端**。
   - 有 `NEGOTIATE_VERSION` → 真实 RDP 客户端路径：字节级转发到配置的 `upstream`（frps / frp 隧道 / 后端 FreeRDP proxy，由 proxy 完成真正的凭据校验）。
4. 门只做透传，不持有用户密码、不解密客户端会话、不做 CredSSP 中间人；密码与账户校验由后端 FreeRDP proxy 的 SAM / NLA 完成。
5. 门写 JSON 日志（`ntlm_type3`、`reject`、`relay_t1`、`splice`、`splice_closed` 等）供管理台统计。

## 2. 36 字节与 40 字节：怎么理解、怎么复核

NTLM TYPE1（NegotiateMessage）的固定布局：

| 部分 | 字节 |
|---|---:|
| Signature（`NTLMSSP\0`）+ MessageType + NegotiateFlags | 16 |
| DomainName 安全缓冲字段（8 字节） | 8 |
| Workstation 安全缓冲字段（8 字节） | 8 |
| **无 Version（不带 `NEGOTIATE_VERSION`）的典型长度** | **32** |
| Version 字段（带 `NEGOTIATE_VERSION` 时存在） | 8 |
| **带 Version 的典型长度** | **40** |

**本次复核（2026-12-28）**：解析 `/var/log/rdp-gate.log` 与 `rdp-gate.log.1` 中 `dbg_in` 的原始十六进制，能完整判定的 TYPE1 样本为：

- 32 字节、无 `NEGOTIATE_VERSION`：72,695 条；
- 40 字节、带 `NEGOTIATE_VERSION`：843 条；
- 没有找到可复核的 36 字节 TYPE1 样本。

> 关于“36 字节”的记录：此前口头/文档中提过 36 字节，但当前可访问的日志、ops-log 和旧会话里没有找到可复核的原始样本，因此本文把它列为**待复核线索**，不写成已确认发现。如果你手上有那次抓包/日志的时间点或十六进制，请补到 issue 里；确认后会把样本摘要（不含凭据）补进本节。
>
> 注意不要把 TSRequest 的 `clientNonce [5]` 字段包装（约 36 字节的 DER 结构）与 NTLM TYPE1 长度混淆；二者不是同一个东西。
>
> **即使某个客户端发出 36 字节 TYPE1，只要带 `NEGOTIATE_VERSION` 标志，现有分流也会把它当作真客户端；反过来，不带该标志的 40 字节 TYPE1 会走扫描器学习路径。** 这就是为什么判据是标志位而不是长度。

日志里的 `dbg_in` 只保存每块前 128 字节的十六进制，不能完整还原所有流；以上统计仅覆盖可完整解析的样本。复核脚本见 `scripts/` 的测试与 `src/gate.py` 的 `ntlm_msg_length()`。

## 3. 两条技术路线（运行时可配置）

门自身对两条路线都保持 TCP/TLS 字节透传；区别在于**后端 FreeRDP proxy 是否解码并重新编码图形**。通过门配置 `config.json` 的 `route` 选择：

| route | 后端 `[Channels]` | 图形走向 | 适合 |
|---|---|---|---|
| `direct`（默认） | `GFX=true`；`Passthrough` 包含 `Microsoft::Windows::RDS::Graphics` | RDPGFX 数据由 proxy **原样透传**，不解码、不重编码 | 现代 Windows App / mstsc，流畅、低 CPU（已在生产链路实测） |
| `reencode` | `GFX=false`；并从 `Passthrough` 移除 `Microsoft::Windows::RDS::Graphics` | RDPGFX 不协商；proxy 使用传统 GDI/位图更新，需解码并重新编码画面 | 兼容/回退路线；CPU 更高、画面延迟更大（早期 3.16 时代很慢） |

依据 FreeRDP 3.35 proxy 源码：`pf_config.c` 仅在 `GFX=true` 时接受 `Microsoft::Windows::RDS::Graphics` 通道；`pf_utils.c` 的 channel mode 由 `Passthrough` / `Intercept` 列表决定。**GFX 关闭后不会变成“proxy 做 RDPGFX 重编码”**，而是回退到传统位图更新路径（画质/帧率都更弱）。请按实际需求选，不要默认用 `reencode`。

### 3.1 选择方式 A：一个 proxy，切换配置

```bash
# 查看将要改什么（默认 dry-run，不写文件）
python3 scripts/set_proxy_route.py reencode --config /opt/freerdp335/etc/config.ini
# 写入（备份到 config.ini.bak-route-YYYYmmdd-HHMMSS）
python3 scripts/set_proxy_route.py reencode --config /opt/freerdp335/etc/config.ini --apply
# 同时把门的 config.json 里 "route" 改为 "reencode"；然后重启 proxy：
systemctl restart freerdp-proxy
```

回到直转发：`python3 scripts/set_proxy_route.py direct --config /opt/freerdp335/etc/config.ini --apply`，把 `route` 改回 `direct`，再重启 `freerdp-proxy`。切换会断开现有 RDP 会话，重连即可。改前已有 `.bak-route-*` 备份，回滚时复制回去再重启。

### 3.2 选择方式 B：两个 proxy 端点，门按 route 选目标

`config.json` 可再配 `upstream_reencode`（`host:port`）：

```json
{
  "route": "direct",
  "upstream": "127.0.0.1:13390",
  "upstream_reencode": "127.0.0.1:13391"
}
```

- `route=direct` → 连 `upstream`（GFX passthrough 的 proxy）；
- `route=reencode` → 优先连 `upstream_reencode`（允许设 `GFX=false` 的另一 proxy 实例）；未设置该字段时回退到 `upstream`。

门在每个新连接读取 `config.json`，改 `route` 不需重启门。要运行两个 proxy 实例需在 hinas 上另配监听端口、frpc remotePort 与 systemd（例如 direct 仍为 3390→13390，reencode 为 3391→13391）；当前生产部署只有 3390 一个实例。日志的 `splice` 会记录 `route` 和实际使用的 `upstream`。

### 3.3 验证状态

- `direct`：2026-12-23 用 Windows App 经门→frp→3.35 proxy→PC 实测流畅显示；协议自测 48 项通过。
- `reencode`：配置切换脚本与 `upstream_reencode` 路由选择已实现，新增 11 项离线测试通过；**没有在本轮对 3.35 做真实 Windows 客户端端到端回归**。早期 3.16 配置（`GFX=false`）曾能出画面但很慢；选它前请先在测试端实测，不要断开唯一远程入口。

## 4. FreeRDP 依赖与许可（不是 MIT）

- FreeRDP 官方仓库：<https://github.com/FreeRDP/FreeRDP>，许可证文件：<https://github.com/FreeRDP/FreeRDP/blob/master/LICENSE>。**许可证是 Apache License 2.0**，不是 MIT（2026-12-27 通过 GitHub API `license.spdx_id=Apache-2.0` 核实）。
- 本项目自身是 MIT（见根目录 `LICENSE`）；MIT 项目调用 Apache-2.0 的外部程序是兼容的。但若分发时打包了 FreeRDP 的二进制/源码，就必须同时遵守 Apache-2.0：附带许可证文本、保留 NOTICE/版权、标明修改、并按 §6 提供相应源码获取方式。
- **下载链接 vs 打包进安装包**：优先在安装说明/脚本里引用**官方 GitHub Releases 固定版本**的下载链接，并校验版本/哈希；不要把 FreeRDP 源码或未声明的二进制直接塞进本 MIT 仓库。当前生产是打过本地补丁的 FreeRDP **3.35.0**（不是上游 stock 二进制）；仅给一个官方 release 链接并不能复现这些补丁，发布安装包时应另行提供补丁集与构建脚本，并保留 Apache-2.0 声明。
- 若做一体安装包：单独目录放 `THIRD_PARTY_LICENSES/FreeRDP-Apache-2.0.txt`、FreeRDP NOTICE、版本与源码 URL；不要用本项目 MIT 覆盖 FreeRDP 的许可。
- 参考下载入口：<https://github.com/FreeRDP/FreeRDP/releases>；源码 tag `3.35.0`：<https://github.com/FreeRDP/FreeRDP/tree/3.35.0>。

## 5. 参考实现位置

- 指纹与分流：`src/gate.py` 的 `handle()` 中 TYPE1 分支；`ntlm_msg_length()`。
- 透传：`handle_relay()`、`splice()`。
- 路由选择：`validate_config()`、`upstream_for_route()`、`main()`。
- 后端路线切换：`scripts/set_proxy_route.py`。
- 测试：`tests/test_gate_v2.py`（48 项协议自测）、`tests/test_route_config.py`（11 项路由配置测试）。
