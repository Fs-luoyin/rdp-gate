# RDP 账号门 · 最终技术文档（v2 FINAL）

> 状态：**已上线运行**（2026-12-23 01:45 用户实测：Windows App 经门 → PC，桌面流畅）
> 作者：AI-Sandbox 工程会话（lead）
> 本文是**唯一权威**的最终架构文档。历史方案见 §9，旧文档 `PHASE2-SPEC.md` / `PHASE2-决策笔记.md` 中与本文冲突处以本文为准。

---

## 1. 目标与最终结论

**目标（二期）**：用户用自己的 MS 账号远程桌面到自己的 Windows PC，中间经过一台 VPS 门；门的价值 = 拦住扫描器/爆破流量 + 校验白名单用户 + 凭据留在海纳丝（玩客云）。

**最终结论（一句话）**：

```
Windows App → VPS 门:3389（T1 指纹分流）→ frp 隧道 → 玩客云 freerdp-proxy 3.35.0（凭据校验 + 原生拨号）→ PC
```

- 门不再手搓 CredSSP，而是**纯字节透传**真客户端的连接（识别依据：NTLM TYPE1 带 version 字段 = 40B）。
- 扫描器（裸 TYPE1 无 version，32B）被门**诱捕/假响应/记日志/拒绝**，永远到不了代理。
- 凭据校验发生在**玩客云 freerdp-proxy 的 server 腿**：用本地 SAM 文件做 NTLM 认证——密码永远不出玩客云。
- 真正拨通 PC 的是 proxy 的 **client 腿**：FreeRDP 原生客户端（libfreerdp），与 Windows PC 的 EPA/CredSSP 完全兼容。
- 图形走 **RDPGFX 图形管道 passthrough**（proxy 不解码不重编码），用户体感**流畅不卡**。这是升级到 FreeRDP **3.35.0** 后才生效的（3.16 的 GFX passthrough 坏，见 §8）。

---

## 2. 拓扑与数据流

```
                       ┌─────────────── VPS (203.0.113.10) ───────────────┐
Windows App (W600D/PC) │  rdp-gate (python, systemd) :3389                  │
 ──TLS#1──────────────▶│    ├─ T1 指纹：32B 扫描器 → 学习模式诱捕+拒绝     │
                       │    └─ 40B 真客户端 → 透传（字节级无损）           │
                       │        upstream = 127.0.0.1:13390 (frps)          │
                       │  frps (docker frps-main, bindPort 6070)           │
                       │    allowPorts: 10800-10810, 3399, 3389, 13389,13390│
                       └──────────────────────┬────────────────────────────┘
                                              │ frp 隧道 13390 → frpc
                       ┌──────────── 玩客云 hinas (192.0.2.63) ─────────┐
                       │  frpc (systemd) rdp-proxy-13390 → 127.0.0.1:3390  │
                       │  freerdp-proxy 3.35.0 (systemd) :3390             │
                       │    ├─ server 腿：对客户端 NLA —— SAM 文件校验     │
                       │    │   (/opt/freerdp335/etc/sam, 只含白名单账号)  │
                       │    └─ client 腿：libfreerdp 原生 NLA 拨 PC，       │
                       │        [Target] User/Password（存 config 600）   │
                       │  credengine (可选, :9900) 原密码引擎（已不参与门）│
                       └──────────────────────┬────────────────────────────┘
                                              │ 局域网 3389
                                    PC 192.0.2.190:3389 (Windows 11)
                                    EPA/CredSSP 保持系统默认强制
```

**端口/服务一览**

| 主机 | 服务/路径 | 说明 |
|---|---|---|
| VPS | `rdp-gate.service` → `/opt/rdp-gate/gate.py`，**监听 :3389** | 对外入口；systemd active |
| VPS | `/opt/rdp-gate/config.json`：`listen_port=3389, upstream=127.0.0.1:13390, whitelist=[user@example.com], mode=learning, engine_url=https://127.0.0.1:10809, pubkey_hash_mode=raw, spn_host=127.0.0.1` | 白名单/上游配置（token 敏感，不抄入文档）|
| VPS | `frps-main` docker，frps :6070；监听 13389（旧直连 PC 隧道）、**13390（→hinas proxy）**、10809（→hinas credengine）等 | allowPorts 见上 |
| hinas | `freerdp-proxy.service` → `/opt/freerdp335/bin/freerdp-proxy /opt/freerdp335/etc/config.ini`，监听 **127.0.0.1:3390** | 3.35.0 补丁版，systemd active/enabled |
| hinas | `frpc.service` → `frpc -c /etc/frp/frpc.toml`；其中 `[[proxies]] name="rdp-proxy-13390"`：localPort 3390 → remotePort 13390 | 隧道 |
| hinas | `credengine.service` :9900 | 历史密码引擎（已不参与门，仍 active）|
| hinas | `/opt/freerdp335/etc/sam`：单行 `user@example.com:::<NTLM哈希>:` | proxy server 腿 SAM 校验名单 |
| hinas | `/opt/freerdp335/etc/config.ini`（600）：见 §3.2 | 代理配置（含 Target 密码）|
| PC | Windows 11 :3389 RDP 服务；EPA 强制默认（见 §6①）| |

> 说明：`13389`（旧：VPS 直接隧道到 PC）**仍在 frps 监听**，当前门不用它。若要彻底减暴露面可关/移，见 §10。

---

## 3. 组件细节

### 3.1 VPS 门 `gate.py`（v2，最终形态：T1 指纹 + 真客户端透传）

- 文件：`/opt/rdp-gate/gate.py`（本地镜像 `rdp-gate/dev/g师傅ate.py` 可能滞后，**以 VPS 为准**）。
- 逻辑：
  1. 监听 3389，TLS（用 `/opt/rdp-gate/gate-cert.pem/gate-key.pem`；**与 PC 的 RDP 证书同一张**（CN=Fansh，SHA1 `0D:30:8D:79:88:44:24:8B:83:E1:36:8F:45:FE:CF:79:CD:47:D8:20`，有效期至 2031-12-21）——门(3389)与 proxy server 腿(3390)以及 PC 监听器是同一张）。
  2. 读客户端第一个 NTLM TYPE1：
     - **32B 无 version 字段 = 扫描器** → 学习模式：假 TYPE2/拒绝 + 日志 `ntlm_type3 verdict=reject` → 关闭。零透传。
     - **40B 带 version 字段 = 真 RDP 客户端** → 直接 `upstream`（127.0.0.1:13390）**纯 TCP 字节透传**（日志 `relay_t1 forwarded`、`splice mode=passthrough`、`splice_closed`）。
  3. 不做任何 CredSSP/会话解密；连接由 proxy 端到端处理。
- 历史遗留代码（`whitelist_flow` 等/调用引擎 `/client-verify`）仍在文件里，但**最终透传路径不调用引擎**。不要依赖那些死路径。

### 3.2 hinas freerdp-proxy 3.35.0（核心）

- 版本/路径：`/opt/freerdp335/{bin,lib,etc}`；源码 `/root/freerdp-335/src`（浅克隆 `3.35.0` build tag）构建 `/root/freerdp-335/build`。
- systemd：`/etc/systemd/system/freerdp-proxy.service`：
  ```
  Environment=LD_LIBRARY_PATH=/opt/freerdp335/lib
  Environment=HOME=/root
  ExecStart=/opt/freerdp335/bin/freerdp-proxy /opt/freerdp335/etc/config.ini
  Restart=on-failure / RestartSec=5
  ```
  旧 3.16 unit 备份 `/etc/systemd/system/freerdp-proxy.service.bak-316`。
- **config.ini 最终形态**（关键项；密码不展示）：
  ```ini
  [Server]
  Host=127.0.0.1
  Port=3390
  SamFile=/opt/freerdp335/etc/sam        # 3.35 的键；要在 [Server] 段！
  [Target]
  FixedTarget=true
  CertificatePolicy=allow               # 3.35 新增：信任 PC 自签证书（否则 certificate not trusted）
  Host=192.0.2.190
  Port=3389
  User=user@example.com
  Password=<真实 MS 密码>                # 600 权限
  Domain=
  [Security]
  ServerNlaSecurity=true ; ServerTlsSecurity=true ; ServerRdpSecurity=false
  ClientNlaSecurity=true ; ClientTlsSecurity=false ; ClientRdpSecurity=false
  ClientAllowFallbackToTls=false
  [Certificates]
  PrivateKeyFile=/opt/freerdp/etc/server-key.pem      # PC/门同款证书（0D:30:8D:…:D8:20，与门共用）
  CertificateFile=/opt/freerdp/etc/server-cert.pem
  [Channels]
  Passthrough=drdynvc,rdpdr,rdpsnd,cliprdr,Microsoft::Windows::RDS::Graphics,Microsoft::Windows::RDS::CoreInput,Microsoft::Windows::RDS::MouseCursor
  GFX=true
  …其他 channels 布尔项…
  ```
- 行为：
  - server 腿：NLA（CredSSP）用 `SamFile` 做 NTLMv2 校验（用户名为白名单邮箱；哈希=NTLM 密码哈希）→ 凭据对才过。
  - client 腿：用 `[Target]`（含密码）原生 NLA 拨 PC（CredSSP server 侧是 PC，EPA 兼容，无需门介入）。
  - 图形：`GFX=true` + Passthrough 里含 `Microsoft::Windows::RDS::Graphics` 等 → Windows App 的图形走动态虚拟通道 **passthrough**（不解码/不重编码），所以流畅。`drdynvc` 与 `rdpdr/rdpsnd/cliprdr` 也须在 Passthrough 列表里（proxy `pf_utils_get_channel_mode`：不在列表=ignored）。
- **已打补丁（3.35 源码已改并编译进 `/opt/freerdp335/lib/`）**：
  1. `server/proxy/pf_channel.c` — **CHIDFIX**：`channelTracker_flushCurrent(tracker, … toBack=TRUE)` 里 `ev.channel_id` 用 **`channel->back_channel_id`**（原代码用 `front_channel_id`——发给 PC 的错误通道号）。
  2. `libfreerdp/core/gcc.c` — **REQPROTO0B**：`gcc_write_server_core_data` 里 SC_CORE 的 `clientRequestedProtocols` 写定 **0x0000000b**（Windows App 的 CS_CORE 值；否则客户端报 `Negotiation flags mismatch: Sent: 0xb, Received: 0x3` → 0x609）。
  3. `server/proxy/pf_server.c` — settings 块（`GATE_335_PATCHES_APPLIED`）：`FreeRDP_ServerLicenseRequired=FALSE`、`FreeRDP_NetworkAutoDetect=FALSE`、`FreeRDP_SupportEdgeActionV2=TRUE`、`FreeRDP_SupportDynamicTimeZone=FALSE`、`FreeRDP_RdpVersion=RDP_VERSION_10_12`。
  - 3.35 自带的与我们 3.16 补丁对应的能力：`SamFile`（3.35 官方配置项，不用再打补丁）；autodetect 对 CONTINUOUS RTT 不再因 NetworkAutoDetect=FALSE 失败（不需要 3.16 的 AUTODETECT_IGNORE 补丁）。
- 构建命令（复现用）：
  ```
  git clone --depth 1 --branch 3.35.0 https://github.com/FreeRDP/FreeRDP.git src
  cmake -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/freerdp335 \
    -DWITH_PROXY=ON -DWITH_CLIENT=ON -DWITH_SERVER=ON -DWITH_CHANNELS=ON \
    -DWITH_FUSE=ON -DWITH_FFMPEG=OFF -DWITH_OPENH264=OFF -DWITH_JPEG=OFF -DWITH_CAIRO=OFF -DWITH_SWSCALE=OFF \
    -DWITH_X11=OFF -DWITH_WAYLAND=OFF -DWITH_ALSA=OFF -DWITH_PULSE=OFF -DWITH_CUPS=OFF -DWITH_PCSC=OFF \
    -DWITH_KRB5=OFF -DWITH_GSSAPI=OFF -DWITH_LIBRESSL=OFF -DWITH_MBEDTLS=OFF \
    -DWITH_SAMPLE=OFF -DWITH_SHADOW=OFF -DWITH_CLIENT_SDL=ON -DWITH_SDL2=OFF -DWITH_SDL3=OFF \
    -DWITH_MANPAGES=OFF -DWITH_DOCUMENTATION=OFF \
    -DWITH_URBDRC=OFF -DWITH_URIPARSER=OFF -DWITH_AAD=OFF -DCHANNEL_URBDRC_CLIENT=OFF ../src
  make -j2 && make install
  ```
  （`CHANNEL_URBDRC_CLIENT=OFF` 是绕过 3.35 urbdrc 需要 libusb 的关键；ARMv7 上整编约 30-40 分钟。）

### 3.3 门与 proxy 的证书关系（重要）

- 门 TLS 证书（`/opt/rdp-gate/gate-cert.pem`）与 proxy server 腿证书（`/opt/freerdp/etc/server-cert.pem`，3.35 config 引用它）**是同一张** PC 同款自签证书（CN=Fansh，密钥相同）。
- 为什么：CredSSP/EPA 的双向 pubKeyAuth 校验中，客户端与 proxy 的 server 腿必须“看到同一张证书”；统一证书是让 Windows App 接受 proxy 的前提。详见 §8 历史。
- 门的证书文件与私钥权限 600；**不放进公共文档/仓库**（本地 `rdp-gate/dev/` 下有副本，注意保密）。

### 3.4 hinas credengine（`/opt/credengine/`，历史）

- 一期/二期早期：自研“密码引擎”无状态服务（:9900，X-Token，`/client-verify`、`/pc-type3`、`/pc-authinfo` 等）。
- **最终架构不使用它**（门已不做手搓 CredSSP）。仍在运行（systemd），可停/可留。
- 密码保存位置：`/etc/credengine/config.json`（600，含真实 MS 密码）——**这是明文密码落盘点之一**；另有 `/opt/freerdp335/etc/config.ini` 的 `[Target] Password`。两处均为 600，**密码不出玩客云**。

### 3.5 门日志 & 学习模式（回归红线）

- 日志 `/var/log/rdp-gate.log`（JSON 行）：每次连接一条事件流水（`dbg_in/out`、`ntlm_type3`、`relay_t1`、`splice`、`splice_closed` 等）。
- 非白名单/扫描器行为（学习模式）：诱捕+拒绝，**零透传**——回归必测。今日实测大量 `verdict: reject` 的 ADMINISTRATOR 尝试均未到达 proxy。
- 日志字段可含用户名，**绝不记录密码**。

---

## 4. 一次连接的全过程（最终链路）

1. 客户端（mstsc/Windows App）→ `:3389` 门：X.224 + TLS#1 + CredSSP 的 T1（40B，含 version）。
2. 门验指纹（40B）→ 纯 TCP 透传到 frp 13390 → hinas :3390 freerdp-proxy **server 腿**。
3. proxy server 腿 与客户端完成 CredSSP/NLA：发 TYPE2，客户端 TYPE3 用白名单邮箱+密码 → **SAM 文件 NTLMv2 校验**通过（凭据错误 → server 拒）。
4. server 腿同时“后端”即 **client 腿**：libfreerdp 用 `[Target]` 的 User/Password 原生 NLA 拨 PC（PC 看它就是一个普通 RDP 客户端；EPA 强制下也通）。
5. PC 给 client 腿的桌面图形 = RDPGFX(图形 DVC) 数据 → `Passthrough`（`Microsoft::Windows::RDS::Graphics`）**不解码直接转发** → 客户端（Windows App）原生解码显示。**流畅**。
6. 断开/重连：proxy server/client 腿 teardown；门 `splice_closed` 记录字节数。

---

## 5. 部署与运维手册

### 5.1 日常检查（hinas）
```
systemctl is-active freerdp-proxy frpc credengine
systemctl status freerdp-proxy --no-pager | head -5
ss -tln | grep -E ':3390|:9900'
journalctl -u freerdp-proxy --no-pager -n 30
```
### 5.2 日常检查（VPS）
```
systemctl is-active rdp-gate
ss -tlnp | grep -E ':3389|:13390|:13389'
tail -n 20 /var/log/rdp-gate.log
docker ps --filter name=frps
docker exec frps-main cat /etc/frp/frps.toml | grep allowPorts
```
### 5.3 改 MS 密码时同步两处（都是 600）
```
# hinas 上：
# 1) /etc/credengine/config.json 的 users["user@example.com"]
# 2) /opt/freerdp335/etc/config.ini 的 [Target] Password
# 3) /opt/freerdp335/etc/sam 里该用户的 NTLM 哈希（=MD4(UTF-16LE(新密码))；可用 winpr-hash -u user@example.com -p '新密码' -f nt）更新后：
systemctl restart freerdp-proxy
```
（注意：SAM 里哈希是“**服务器侧校验白名单登录**”用，不是发往 PC 的密码；PC 的登录密码是 config [Target]。）
### 5.4 白名单增删
- 最终透传模式的白名单真正把关在 **SAM 文件**（只含白名单用户才能过 NLA）。`gate config.json whitelist` 是早期字段，透传路径不再拦截（**以 SAM 为准**）。
### 5.5 重启/回滚
- 重启：`systemctl restart freerdp-proxy`（会断当前会话，客户端重连即可）、`systemctl restart rdp-gate`。
- 回滚 3.35→3.16：`cp /etc/systemd/system/freerdp-proxy.service.bak-316 /etc/systemd/system/freerdp-proxy.service; systemctl daemon-reload; systemctl restart freerdp-proxy`（3.16 旧装仍在 `/opt/freerdp`，但 3.16 的 GFX 会黑屏，回滚只在 3.35 出大问题时考虑；3.16 的 GFX=false 配置见 `/root/freerdp-good-202612221743/config.ini`）。
- 成功态备份（**重要**）：hinas `/root/freerdp-good-20261223-0145/` —— 3.35 成功时刻的 `config.ini`（含密码，600）、`sam`、`server-cert/key.pem`、`freerdp-proxy` bin、`libfreerdp3.so.3.35.0`、`libfreerdp-server-proxy3.so.3.35.0`、`src-good-335.tar.gz`（打过补丁的源码文件）。
- 其它历史备份：`/root/freerdp-good-202612221743/`（3.16 + 0xb 修复版）、`/opt/freerdp/…/*.bak*` 多处。
### 5.6 关键文件清单
| 位置 | 内容 |
|---|---|
| VPS `/opt/rdp-gate/gate.py`（+`.good-20261222`）| 门（透传版）|
| VPS `/opt/rdp-gate/config.json`（+`.good-20261222`）| 门配置 |
| hinas `/opt/freerdp335/{bin,lib,etc}` | 3.35 proxy |
| hinas `/etc/systemd/system/freerdp-proxy.service`（+.bak-316）| systemd |
| hinas `/etc/frp/frpc.toml`（备份 .bak-*）| rdp-proxy-13390 隧道 |
| VPS frps docker 配置 | allowPorts 含 13390 |
| 本地 `rdp-gate/dev/` | 调试脚本、日志样本、证书等（**含密钥/密码类敏感文件，勿外传**）|
| 本地 `ops-log/2026122*.md` | 全部变更/试验记录 |
| 本地 `rdp-gate/PHASE2-SPEC.md` | 旧手搓规格（已被本文档取代，仅历史参考）|

---

## 6. 安全说明 / 不变量现状

1. **PC 的 EPA/CredSSP 保持系统默认（强制）**。用户（2026-12-21）曾同意降级但随后**已恢复**；最终方案不需要动 PC 的任何安全设置。**不要**为任何目的再关 PC 的 EncryptionOracleRemediation。
2. **密码不落 VPS**：明文 MS 密码只在 hinas（`/etc/credengine/config.json` 与 `/opt/freerdp335/etc/config.ini`，600）以及用户输入处。VPS 门只透传字节。
3. 门不做中间人 MITM（无法完成 EPA 下的 CredSSP）；审计/白名单校验由 proxy SAM 完成；“校验前的连接被接受/拒绝”由 NLA 完成。
4. **已知暴露**：MS 密码在本项目对话中曾明文出现（建议用户改密码，改后按 §5.3 同步）。`rdp-gate/dev/` 本地开发目录含证书私钥、config 副本等，按敏感资料对待。
5. **待决策的旧建议（未做）**：Windows 账户锁定策略、公网 3389、NAT 映射清理等（见 `PHASE2-决策笔记.md`）。

---

## 7. 验证与证据（最终成功）

- **用户实测（2026-12-23 01:45）**：W600D Windows App → 门 → proxy 3.35 → PC，画面显示流畅、不卡（此前 3.16 慢如“一格一格”，GFX=true 时黑屏）。
- **systemd journal**（hinas）：`pf_server_config_print: FreeRDP version: 3.35.0`；`SamFile: /opt/freerdp335/etc/sam`；`active (running)`；drdynvc tracker `DynvcTracker[B->F]`/`[F->B]` 数据流动。
- **门日志**：`relay_t1 forwarded`、`splice mode=passthrough ok`；扫描器 `verdict=reject` 零透传。
- **门→frp→proxy**：proxy 能收到门透传的连接、完成 NLA 并与 PC 建立会话（用户实测通过）。
- **说明**：xfreerdp 测试客户端在 3.35 上仍会在连接后断开（`rdp_recv_deactivate_all() fail`）——仅影响 xfreerdp 自测/回归脚本；Windows App（mstsc 同类原生客户端）正常。不要用 xfreerdp 判断成败。

---

## 8. 开发历程与关键问题（供后人避坑）

时间线（详见 `ops-log/2026122*.md`）：
1. **一期**：VPS 门（T1 识别 + 学习模式诱捕），已上线。
2. **二期早期（手搓协议）**：门自己做 CredSSP：门↔客户端 TLS#1 + 引擎构建 NTLM/CredSSP blob + 门↔PC TLS#2。踩坑：NTLM MIC 的密钥（ESK 而非 SessionBaseKey）、TARGET_INFO 标志（0x00800000）、pubKeyAuth 哈希（原始公钥 DER 270B，i2d_PublicKey；非 SPKI 整体/预哈希）、TSRequest version 回显、channel binding AV、MSA 身份形式等。**最终遇到协议/安全设计边界：Windows CredSSP EPA（CVE-2018-0886 修复）通过“client 把服务端证书公钥哈希封进 pubKeyAuth”防中间人——TLS 终结式 MITM 无论怎么修都过不了**。手搓路线放弃。
3. **转向 FreeRDP proxy 架构**：门做 T1 指纹 + 透传；hinas 装 freerdp-proxy 3.16.0（原装），门/代理证书统一（同 PC 证书）+ SAM 校验 + 原生 client 腿。解决了：证书统一（否则 “Could not verify server's hash”）、`NetworkAutoDetect=FALSE`（connect-time auto-detect 卡死客户端）、`ServerLicenseRequired=FALSE`（licensing 请求客户端不会应答）、`RdpVersion 10_12`、earlyCaps（EdgeActionV2=true, DynamicTimeZone=false → 0x4，对齐真实 Win11 服务器）、GCC 块缺失（SC_MCS_MSGCHANNEL 0x0C04、SC_MULTITRANSPORT 0x0C08 必须无条件写）、**`clientRequestedProtocols` 回 0xb（Windows App 的 CS_CORE 值；否则 “Negotiation flags mismatch: Sent 0xb, Received 0x3”→0x609）**、autodetect CONTINUOUS RTT 在 NetworkAutoDetect=FALSE 时不能 STATE_RUN_FAILED（3.16 需要 IGNORE 补丁）。
4. **3.16 的 GFX**：开 `GFX=true`+Passthrough 后 GFX 数据确实流（`RDS::Graphics` 通道），但 Windows App（及 xfreerdp）**黑屏**。修了 `pf_channel.c` 的 channel-id bug（toBack 应 back_channel_id）后数据更多但仍黑屏/停在 ack。判定 3.16 的 GFX passthrough 有深层 bug。
5. **升级 3.35.0（2026-12-22 晚 → 12-23 凌晨）**：克隆 tag 3.35.0 → 编译（约 30-40 分钟）→ 装 `/opt/freerdp335` → 移植补丁（§3.2）→ 适配配置（`SamFile` 键在 `[Server]` 段、`CertificatePolicy=allow`）→ 切 systemd。**用户实测流畅成功**。3.35 的 GFX passthrough 是修好的（或行为不同），问题解决。
6. **xfreerdp 客户端**在 3.16/3.35 上连接 proxy 都不稳（“rdp_recv_deactivate_all fail”），不影响 Windows App。若需要回归测试工具，别指望 xfreerdp /auth-only 全过。
7. **性能结论**：玩客云是 Amlogic S805（meson8b），无 `/dev/video*`、无 vpu/mpp 驱动/库 → **没有可用硬解芯片**；之前“一个格一格的”= 走普通位图更新（proxy 软解码/编码），GFX passthrough 后流畅。**不要指望玩客云做转码**（CPU 也弱）。
8. **丢弃的错误方向**：`nego.c` 硬编码 RCG flags（0x8）→ client 腿走 Kerberos RCG 失败；`RemoteCredentialGuard=TRUE`（同样问题）；把 SC_NET 通道数改 0（xfreerdp 挂了）；“整包牌”等。

**教训**
- 3.16→3.35 之间 drdynvc/proxy 代码改动很大，移植补丁要重定位锚点；`SamFile` 配置键名、所在 section、`CertificatePolicy` 都是新的。
- wlog stdout 全缓冲问题（3.16 前期）：DEBUG/INFO 写 stdout 被文件重定向时按 4KB 缓冲，日志会“凭空消失”——用 `WLOG_LEVEL=…` 输出到终端或 `stdbuf` 行缓冲；3.35 systemd 默认 journal 即可。
- 部署三件套混淆：bin + `libfreerdp-server-proxy3.so` + `libfreerdp3.so` 必须同版本（改 core 时 `libfreerdp3.so` 要一起更新）——我们的脚本用 `for f in …*.so.3.16.0/.3.35.0 cp …` 方式全量同步，谨慎只拷一个文件。

---

## 9. 历史文档索引
- `PHASE2-SPEC.md`：**已废弃**（手搓 CredSSP 规格 v1.0，2026-12-21）。
- `PHASE2-决策笔记.md`：决策过程笔记（历史）。
- `回来后两步操作.md`：早期操作草稿。
- `ops-log/20261221-*.md`、`ops-log/20261222-*.md`、`ops-log/20261223-*.md`：逐日记录（含大量踩坑细节、数据）。

## 10. 待办 / 遗留（可选）
- [ ] 用户重连验证（systemd 重启后）：Windows App 连 `rdp.example.com`。
- [ ] 清理：旧 `/opt/freerdp`（3.16，作回滚保留）；`/opt/freerdp335/etc` 有冗余证书文件（config 引用 `/opt/freerdp/etc/server-*.pem` 同一张）；可改指向 335 自己目录，先不动。
- [ ] VPS 上 13389（旧直连 PC 隧道的 frp 出口）仍在监听；如果不再需要可关（改 frpc/frps/allowPorts）。
- [ ] credengine 服务仍在（不再被门使用）——可停（systemctl disable --now credengine）保留代码。
- [ ] 建议用户改 MS 密码并同步两处（§5.3）；密码曾在聊天中明文出现。
- [ ] `rdp-gate/dev/` 里敏感文件（证书私钥/config 副本）勿外传，考虑移到受限目录或清理。

## 注（公开版）

本文是从原运维文档整理并脱敏后的公开版：原始主机名、IP、账号与域名已替换为保留示例（`203.0.113.x` / `192.0.2.x` / `rdp.example.com` / `user@example.com`）。文中的内部路径、端口与历史时点仅作复现参考；请按 `docs/deployment.md` 使用自己的主机与端口。
