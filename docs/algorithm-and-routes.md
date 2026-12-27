# 算法、NTLM TYPE1 指纹与两种转发路线

本文解释 `rdp-gate` 的核心算法，以及两条可配置的图形/数据转发路线。实现细节以 `src/gate.py` 为准。

## 1. 算法总览

1. 客户端连到门（默认 `:3389`）。门先做 RDP 的 X.224 连接协商（TPKT + X.224 CR/CC），随后升级到 TLS。
2. 在 TLS 内，门从第一个 NTLM `TYPE1` 消息（`NTLMSSP\0` + type=1）提取旗标，检查是否带 NEGOTIATE_VERSION 标志（`0x02000000`，带 version 字段的 TYPE1 体长通常为 40 字节）。
3. **指纹分流**：
   - 无 version 标志（常见为 32 字节裸 TYPE1）→ 扫描器/爆破工具路径：门自己构造挑战 TYPE2 并记录 `reject`，关闭连接，**不连后端**。
   - 有 version 标志（常见为 40 字节）→ 真实 RDP 客户端路径：透传到 `upstream`（frps/frp 隧道 → 后端 FreeRDP proxy）。
4. 门只做字节透传，不持有用户密码、不解密 TLS、不感知用户会话（密码/账户校验在后端 FreeRDP proxy 的 SAM 完成）。
5. 门的所有事件写 JSON 日志（`ntlm_type3`、`reject`、`relay_t1`、`splice`、`splice_closed` 等），供管理台统计。

> 说明：早期实测中记录过 32B/40B 典型包长，也曾观察到带 version 标志的 36B/40B TYPE1；不同客户端/库的长度可能不同。因此分流判据以 **NEGOTIATE_VERSION 标志位** 为准，不把包长作为唯一硬判据。最终版本请以你的 Windows App/mstsc 抓包实测为准。

## 2. 两种技术路线

门支持通过 `config.json` 的 `route` 字段选择两条路线：

| route | 含义 | 图形路径 | 性能 |
|---|---|---|---|
| `direct`（默认） | 门按哈希/字节透传，后端 FreeRDP proxy 开启 `GFX=true` 与 `Passthrough`（含 `Microsoft::Windows::RDS::Graphics` 等动态通道） | RDPGFX 通道数据在 proxy 内不解码、不重编码，直接转发 | 流畅、低 CPU |
| `reencode` | 门向 proxy 请求重编码路线；后端 FreeRDP proxy 关闭 GFX 通道 passthrough，由 proxy 解码并重新编码 RDPGFX/位图更新 | 经 FreeRDP 解码与重编码后再发给客户端 | 更稳定兼容；CPU 占用更高，延迟略高 |

两种路线的门侧传输都是纯转发（不修改 RDP 字节）；区别在于**是否在后端代理里解码/重编码图形数据**。门当前不会在运行中强制修改 proxy 配置，而是在日志中记录 `route_requested` 和 `mode=reencode`；要让重编码真正生效，需按 `docs/deployment.md` 调整后端 FreeRDP proxy 的 `GFX`/`Passthrough` 配置。

### 切换方法

- `direct`：`GFX=true`，`Passthrough=drdynvc,rdpdr,rdpsnd,cliprdr,Microsoft::Windows::RDS::Graphics,Microsoft::Windows::RDS::CoreInput,Microsoft::Windows::RDS::MouseCursor`
- `reencode`：将 `GFX=false`（或从 `Passthrough` 去掉 `Microsoft::Windows::RDS::Graphics`），重启后端 `freerdp-proxy`；门配置 `route=reencode`。

## 3. 依赖与许可：FreeRDP

- **FreeRDP 自身是 Apache License 2.0**（不是 MIT）。本项目自身是 MIT；MIT 与 Apache-2.0 是兼容的：使用/链接 FreeRDP（作为独立进程调用）时，应保留 Apache-2.0 的版权与许可声明，并遵守其中关于修改文件、NOTICE 等条款。
- 不要把 FreeRDP 的源码直接复制进 MIT 仓库而只标 MIT；如果只把 FreeRDP 作为**外部依赖运行时**（安装后单独调用 `freerdp-proxy` 二进制），本项目仍可保持 MIT，但发布包/文档必须同时附带 FreeRDP 的许可证与来源说明。
- 推荐：安装脚本读取上游官方 FreeRDP（GitHub releases 或 git tag `3.35.0`）并校验版本/哈希；源码仓库里不打包 FreeRDP 二进制或源码。若制作一体安装包，须把 FreeRDP 许可证、版本、源码获取方式（Apache-2.0 §4/§6）与 NOTICE 一起放入安装包和文档。
- 当前版本需要 FreeRDP 3.35.0 及本地补丁（详见 `docs/rdp-architecture-original.md`）；这些补丁的许可证/上游兼容性由维护者确认。

## 4. 参考实现位置

- 指纹与分流：`src/gate.py` 的 `handle()` 中 TYPE1 分支
- 透传：`handle_relay()`、`splice()`
- 配置校验与 route 字段：`validate_config()`、`main()`
- 测试：`tests/test_gate_v2.py`（48 项协议自测）
