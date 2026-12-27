# RDP 账号门 · 图解详解

> 配图版通读材料。文字权威版见 [`FINAL-ARCHITECTURE.md`](./FINAL-ARCHITECTURE.md)。
> 图用 Mermaid 语法（GitHub/VSCode/Obsidian/Typora 等可直接渲染）。

---

## 0. 一张图看懂（总览）

```
你（Windows App / mstsc）
        │  ① 连接 rdp.example.com:3389（照常输 MS 账号密码）
        ▼
┌──────────────────── VPS 203.0.113.10 ────────────────────┐
│  门 rdp-gate.py  :3389                                     │
│     │  ② 看第一包识别：32B=扫描器 → 诱捕拒绝               │
│     │                    40B=真客户端 → 纯字节透传         │
│     ▼                                                      │
│  frps :13390  ──frp 隧道──▶ （回到你家的玩客云）           │
└────────────────────────────────────────────────────────────┘
                     │
                     ▼
┌───────────── 玩客云 hinas 192.0.2.63 ───────────────────┐
│  frpc → 127.0.0.1:3390                                     │
│  freerdp-proxy 3.35.0                                      │
│    ├─ server 腿：Authentic       ← 校验你（SAM 文件里的白名单账户密码）│
│    │   （看到的就是一个 RDP 服务器）                       │
│    └─ client 腿：libfreerdp 原生拨号 ───────┐              │
└─────────────────────────────────────────────┼──────────────┘
                                              │ ③ 局域网 3389
                                              ▼
                                 你的 PC 192.0.2.190
                                 Windows 11 RDP（EPA 强制开）
                                 → 桌面图像经 GFX 图形管道回传给你
```

**一句话**：你照常连“门”，门认出你是真人后把连接放行到玩客云上的 RDP 代理，代理用海纳丝存的凭据替你登录 PC——扫描器在门口就被诱捕掉，PC 不用动任何设置。

---

## 1. 三类流量，三种待遇

```mermaid
flowchart LR
    A[随便谁连接<br/>rdp.example.com:3389] --> G{门：看第一个包}
    G -- "32 字节裸 TYPE1<br/>= 扫描器/爆破工具" --> X[学习模式：<br/>假 TYPE2 诱捕 → 记录 → 拒绝]
    G -- "40 字节带 version<br/>= 真 RDP 客户端" --> P[纯 TCP 字节透传<br/>（不解密、不改写）]
    X --> X2[❌ 到不了代理和 PC]
    P --> H[玩客云 freerdp-proxy]
```

| 流量 | 第一包形状 | 门做什么 | 结果 |
|---|---|---|---|
| 扫描器（hydra 等）| 32 字节，TYPE1 无 version 字段 | 假响应 + 记录 + 关连接 | 零透传，PC 无感 |
| 你的 Windows App / mstsc | 40 字节，带 version 字段 | 原样字节转发 | 进代理认证 |
| 其他（未识别）| — | 按学习模式处理 | — |

---

## 2. 一整条连接的旅程（时序图）

```mermaid
sequenceDiagram
    autonumber
    participant C as 你的客户端<br/>Windows App / mstsc
    participant G as VPS 门<br/>:3389
    participant F as frp 隧道<br/>:13390
    participant P as 玩客云 freerdp-proxy<br/>:3390
    participant PC as 你的 PC<br/>:3389
    C->>G: TCP 连接 + TLS + T1 (40B)
    G->>G: 指纹：真客户端 ✔
    G->>F: 透传（字节不动）
    F->>P: 送到 proxy
    Note over P,C: proxy 的 server 腿与你的客户端完成 NLA/CredSSP<br/>客户端 TYPE3 → proxy 用 SAM 文件做 NTLMv2 校验<br/>（密码正确才过；不对就拒）
    P->>PC: client 腿：用海纳丝存的凭据<br/>原生 NLA 拨 PC（PC 看它就是普通 RDP 客户端）
    PC-->>P: 桌面图像（走 GFX 图形管道）
    P-->>C: 图形数据不解码、不重编码，原样转发
    Note over C: 屏幕流畅显示 PC 桌面
```

### 2.1 认证细节：为什么“密码不出玩客云”

```mermaid
flowchart TB
    subgraph CLIENT["你的客户端"]
      A1["MS 账号 + 密码<br/>user@example.com"]
    end
    subgraph HINAS["玩客云（密码只在这里）"]
      S1["server 腿<br/>跟客户端做 NTLM 校验"]
      SAM[("SAM 文件<br/>白名单用户 + NTLM 哈希<br/>权限 600")]
      T1["client 腿<br/>替你去登录 PC"]
      CFG[("config.ini 的 Target 段<br/>User + Password<br/>权限 600")]
    end
    subgraph PCZ["PC"]
      PC1["Windows 11 RDP 服务"]
    end
    A1 -->|"密码只到这一步"| S1
    S1 --> SAM
    T1 --> CFG
    T1 -->|"发起标准 RDP 登录"| PC1
    PC1 -->|"桌面图形"| T1
```

- 你的密码**只到玩客云**（hinas），不会出到 VPS。
- 门（VPS）只看包长识别指纹，**不知道密码、也解不开内容**（纯透传）。
- SAM 和 config.ini 都是 root 600。

---

## 3. 为什么要“透传 + 真代理”，而不能让门自己做中间人

```mermaid
flowchart LR
    subgraph 试过的旧方案["❌ 试过的方案：门自己充当认证中间人"]
      direction TB
      U1[客户端] <--TLS#1--> M1[门终结 TLS<br/>自己尝试做 CredSSP]
      M1 --TLS#2--> P1[PC]
      M1 -. "EPA 校验失败<br/>Windows 直接静默断开" .-> X1[✗]
    end
    subgraph 最终方案["✅ 最终方案：门纯透传，终点是 proxy"]
      direction TB
      U2[客户端] <--TLS 端到端--> R2[flerdp-proxy<br/>真正的 RDP 实现]
      R2 --TLS--> P2[PC]
    end
```

**EPA（CredSSP 的防中间人机制）**：客户端会把“它看到的服务器证书哈希”封进认证里，服务器核对——中间人转接的两段 TLS 证书不一致就断。所以任何“门来终结 TLS”的做法都会失败，与实现无关。这就是后来“别手搓协议，用成熟代理”的原因。

---

## 4. 为什么是 FreeRDP 3.35，而不是 3.16

```mermaid
flowchart TB
    A[3.16 时代：开 GFX passthrough] --> B[日志里图形通道数据在流<br/>但屏幕黑屏]
    B --> C[修了 CHIDFIX 等 bug<br/>能多走一点，仍黑]
    C --> D[换 xfreerdp 也一样失败<br/>→ 是 3.16 GFX 透传本身的问题]
    D --> E[✅ 升级 3.35.0 + 移植补丁]
    E --> F[Windows App 流畅显示]
```

**同一批补丁在 3.35 上生效**（3.35 里位置要重新对）：

| 补丁 | 解决什么 |
|---|---|
| `pf_channel.c` CHIDFIX | 发给后端的通道号用错字段（front→back），导致图形/动态通道确认丢失 |
| `gcc.c` REQPROTO0B | SC_CORE 里 clientRequestedProtocols 要回 0xb，否则 Windows App 报 “Negotiation flags mismatch: Sent 0xb, Received 0x3” → 0x609 |
| `pf_server.c` settings 块 | 许可免检、关 auto-detect、earlyCaps 对齐 Win11（0x4）、RdpVersion 10.12 |
| 3.35 自带 `SamFile` | 官方支持用 SAM 文件校验客户端凭据（3.16 是我们自己补的） |
| 3.35 要求 `[Target] CertificatePolicy=allow` | 信任 PC 的自签证书 |

---

## 5. 端口与组件关系图

```mermaid
flowchart LR
    internet((互联网)) -->|3389| gate
    subgraph VPS["VPS 203.0.113.10"]
      gate["rdp-gate.service<br/>:3389"]
      frps["frps (docker)<br/>:6070 控制口"]
      frps ---|allowPorts:<br/>13390| t13390((:13390))
      frps ---|旧:13389| t13389((:13389))
      frps ---|10809| t10809((:10809))
    end
    subgraph HINAS["玩客云 192.0.2.63"]
      frpc["frpc.service<br/>rdp-proxy-13390"]
      proxy["freerdp-proxy.service<br/>3.35.0 :3390"]
      ce["credengine.service :9900<br/>(历史，已不参与)"]
    end
    subgraph LAN["你家局域网"]
      pc["PC 192.0.2.190<br/>:3389"]
    end
    gate -->|upstream 127.0.0.1:13390| t13390
    t13390 -.->|frp 隧道| frpc
    frpc --> proxy
    proxy -->|原生 RDP| pc
    t10809 -.->|旧：调引擎| ce
```

| 组件 | 主机 | 端口 | 作用 | 状态 |
|---|---|---|---|---|
| rdp-gate | VPS | 3389 | 指纹分流+透传 | active |
| frps | VPS | 6070 控制 / 13390 隧道 | 穿透隧道 | docker |
| frpc | hinas | — | 建立隧道 | active |
| freerdp-proxy | hinas | 3390（本机）| 凭据校验 + 原生拨号 | active |
| credengine | hinas | 9900（本机）| 历史自研密码引擎 | active 但不参与 |
| PC RDP | PC | 3389 | 真正的桌面 | 你本人的 |

---

## 6. 项目时间线（两天三夜）

```mermaid
flowchart LR
    A[一期<br/>扫描器拦截门<br/>已上线] --> B[二期尝试 1<br/>门手搓 CredSSP]
    B --> B2[踩坑：MIC 密钥、pubKeyAuth 哈希、<br/>TARGET_INFO…全修]
    B2 --> B3[❌ 撞上 EPA 设计边界<br/>TLS 终结式中间人不可能]
    B3 --> C[二期尝试 2<br/>换 FreeRDP proxy 3.16]
    C --> C2[统一证书、SAM、GCC 对齐…<br/>认证全通]
    C2 --> C3[❌ GFX 黑屏 / 位图模式慢]
    C3 --> D[最终<br/>升级 3.35.0 + 移植补丁]
    D --> E[✅ 流畅成功<br/>2026-12-23 01:45]
```

**结论**：关键转折是——**别手搓协议，用成熟库；让门只做擅长的事（认指纹、拦扫描器），让真代理（freerdp-proxy）去干 RDP 的活。**

---

## 7. 安全不变量（现状）

- ✅ **PC 的 CredSSP/EPA 防护保持系统默认强制**——不动任何注册表
- ✅ **密码不出玩客云**：只有 hinas 上两份 600 权限的文件知道它（SAM、config.ini）；VPS 门只透传字节
- ✅ **扫描器在门口就被诱捕**、零透传（回归必测）
- ✅ 门与 proxy 用**同一张证书**（PC 同款，CN=Fansh）
- ⚠️ 提醒：MS 密码在开发过程对话里出现过——建议改掉

---

## 8. 一图式总结

```
你想：          在家外，用手机/Windows App 连自己的电脑
为什么加门：    电脑不直接暴露在公网给爆破/扫描器
怎么实现：      门（认指纹）→ frp 隧道 → 玩客云代理（凭据校验+原生登录）→ PC
为什么流畅：    图形走 GFX 图形管道 passthrough（不解码不重编码）
为什么密码安全：密码只在玩客云，门不知道
为什么不用自己写协议：Windows EPA 防中间人，只有成熟的真代理（FreeRDP 3.35）能过
最终证据：      2026-12-23 01:45，用户实测流畅显示桌面
```

## 注（公开版）

本文为图解版原理说明，已脱敏；示例地址仅作示意。
