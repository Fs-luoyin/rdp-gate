# 【已废弃 · 仅作历史参考】RDP 账号门二期实施规格（2026-12-21 v1.0）

> **2026-12-23**：本文件描述的是“门自己做 CredSSP 客户端 + 密码引擎构建 blob”的手搓方案，**已被放弃**——Windows CredSSP EPA（防中间人）使 TLS 终结式方案在协议设计上不可行。
> **最终架构见 [`FINAL-ARCHITECTURE.md`](./FINAL-ARCHITECTURE.md)**：门只做 T1 指纹 + 纯透传 → frp → 玩客云 freerdp-proxy 3.35.0（SAM 凭据校验 + 原生 client 腿 + GFX passthrough）→ PC。

---

> 本文档是实现依据。参考实现：`rdp-gate/ref/FreeRDP-2.6.1/`（FreeRDP 2.6.1 官方源码）。
> 架构已获用户批准：MS 密码存海纳丝、永不出海纳丝（引擎只返回成品 blob，门不持有任何密码/密钥）。

## 0. 组件与数据流

```
mstsc ──TLS#1──→ VPS门(3389) ──TLS#2──→ PC真RDP(经frps 127.0.0.1:13389 → frpc → 192.0.2.190:3389)
                    │
                    └─HTTPS(frp 10809, token)→ hinas密码引擎(:9900)
                        持有 MS 密码明文（永不返回）
                        职责：校验客户端TYPE3、构建两侧全部认证blob
```

- 门 = 协议框架 + TLS 终结/发起 + 字节拼接；**不持有**：密码、客户端侧会话密钥。
- 门持有：PC 侧 verify 用的密钥（仅保护 PC↔门 通道，VPS 被黑无额外暴露）。
- 引擎 = 无状态（每次调用携带全部上下文），密码存 `/etc/credengine/config.json`（root 600）。

## 1. 海纳丝密码引擎（engine-dev 实现）

- 位置：hinas `/opt/credengine/`（python3 标准库 + hashlib；hinas 为 Ubuntu 20.04/OpenSSL 1.1，hashlib 可用 MD4；**仍需内置纯 Python MD4 备份**）。
- 监听 127.0.0.1:9900，systemd `credengine.service`；经 frpc 新代理暴露到 VPS `remotePort 10809`（frps allowPorts 已含 10800-10810 ✓；ufw 未放行 10809 = 外部不可达，仅 VPS 回环可达 ✓）。
- 鉴权：X-Token（生成 64hex，存引擎配置与门配置）。
- 密码录入：`/opt/credengine/setpass.sh`（read -s 提示，写入 JSON），**由用户 SSH 上 hinas 亲自执行**，密码不经过任何对话/中间人。键名 `user@example.com`（lowercase）。
- API（全部 POST JSON，字段 hex 编码）：

### 1.1 POST /client-verify
输入：`{username, domain, challenge, type3, server_pubkey_hash}`
- username/domain：门从 TYPE3 提取的明文（domain 可为空）
- challenge：门 TYPE2 的 8 字节挑战
- type3：客户端 TYPE3 完整消息（NTLMSSP\0 起）
- server_pubkey_hash：门 TLS 证书 SubjectPublicKey 的 SHA256（32B）

处理：
1. NTLMv2 验证（MS-NLMP 3.3.2）：`NTLMHash=MD4(UTF16LE(password))`；`NTLMv2Hash=HMAC-MD5(NTLMHash, UTF16LE(upper(username)+domain))`；从 TYPE3 的 NtChallengeResponse（偏移 20，len@20）取出前 16 字节 = NtProofStr，其余 = blob；`NtProofStr' = HMAC-MD5(NTLMv2Hash, challenge+blob)` 比对。
2. `SessionBaseKey = HMAC-MD5(NTLMv2Hash, NtProofStr)`；若 TYPE3 flags 含 KEY_EXCH：`ExportedSessionKey = RC4_decrypt(KeyExchangeKey=SessionBaseKey, TYPE3 偏移 52 的 EncryptedRandomSessionKey)`；否则 ExportedSessionKey = SessionBaseKey。
3. 派生门=服务器侧密钥（MS-NLMP 3.4.2/3.4.3，KeyMaterial 为 ExportedSessionKey）。**魔法串以 MS-NLMP 3.4.3 原文为准（"session key to ..." 系列，实测 ntlm_compute.c:43-50 与 xfreerdp 签名校验一致）；本文档早期草稿写的 "NTLMSSP ... magic constant" 是错的**：
   - ServerSignKey = MD5(ExportedSessionKey + b"session key to server-to-client signing key magic constant\x00")
   - ServerSealKey = MD5(ExportedSessionKey + b"session key to server-to-client sealing key magic constant\x00")，取前 16 字节（128 位）
   - ClientSign/SealKey 同理（client-to-server 方向）
   - **勘误（2026-12-21）**：NEGOTIATE_TARGET_INFO = 0x00800000（0x00400000 是 non_nt_session_key 旧标志——pyspnego 权威表确认）；MIC 回填切片 = msg[:72]+mic+msg[88:]（不是 88/104）；MIC 公式 = HMAC-MD5(SessionBaseKey, TYPE1+TYPE2+置零MIC的TYPE3)，需要门提供裸 type1/type2
4. 构建客户端侧 pubKeyAuth（nla.c:1186-1273，本门= CredSSP server）：
   - hash = SHA256(ServerClientHashMagic[38B 含尾 0x00] + ClientNonce[32B，从客户端 TSRequest [5] 提取——**实测 mstsc v6 携带非空 clientNonce**，早期草稿"HYBRID 下为空"不成立] + server_pubkey[原始公钥 DER 字节，i2d_PublicKey 口径，270B RSA——**不做预哈希**，早期草稿"传公钥哈希"是双重哈希错误])
   - blob = NTLM 消息签名(16B：版本 01000000 + HMAC-MD5(ServerSignKey, SeqNum_le32 + hash32)，SeqNum=0) 与 RC4(ServerSealKey, hash32) 拼接（nla.c:1237-1244 的 trailer+data 结构）
   - **实测确认（gate-v2-dev）**：预哈希口径被客户端拒（SEC_E_MESSAGE_ALTERED），原始字节口径立即通过
5. 客户端校验注意：mstsc 用它视角的 server 证书公钥（=门证书）算同样的哈希并解密比对——**实测结论：正确口径=原始公钥 DER 字节（i2d_PublicKey=PKCS#1 RSAPublicKey，270B）；SPKI 整体口径被客户端拒绝**。引擎字段名 server_pubkey_hash 保留（语义=原始字节，不预哈希）。
6. SeqNum 从 0 开始；HYBRID 流中 ClientNonce 来自客户端 TSRequest [5]（mstsc v6 携带 32B 非空值）。
7. **真引擎联测已通过（2026-12-21 14:00，生产 3389）**：xfreerdp→门→引擎→PC 全链路走通，PC 返回 0xC000006D STATUS_LOGON_FAILURE（测试密码被 PC 真实凭据校验拒绝）= 门↔引擎↔PC 三方协议完全对齐。剩余 pc_pubkeyauth 验证与 pc_authinfo 发送两步仅在真实密码录入后可达（门侧已单元验证）。

输出：`{verified: bool, pubkeyauth_hex}`（verified=false 时不含 pubkeyauth）。

### 1.2 POST /pc-type3
输入：`{username, domain, pc_challenge, pc_target_info}`
处理：以 username=输入值（`user@example.com`）、domain=空、密码=存储值，对 PC 的挑战构建完整 NTLM TYPE3（含 KEY_EXCH 随机会话键 RC4 加密、MIC 省略、域名空、工作站名 FANSH-GATE、flags 回显 PC TYPE2 并含 UNICODE|OEM?仅 UNICODE|NTLM|KEY_EXCH|128|TARGET_INFO|VERSION|56）。
输出：`{type3_hex, client_sign_key, client_seal_key, client_seqnext=0}`（这些密钥仅保护门↔PC 通道，允许返回给门）。

### 1.3 POST /pc-authinfo
输入：`{username, domain, pc_challenge}`（门重放同一挑战，引擎重算同密钥——无状态等价）
处理：构建 TSCredentials DER（nla.c:1636-1739，credType=1 TSPasswordCreds：domainName=""/userName=输入/密码=存储值）→ 以门=客户端侧 SealKey RC4 加密 + 签名(16B，SeqNum=1——TYPE3 后 client 的第 2 条 seal 消息……**注意**：TYPE3 本身不是 seal 消息，authInfo 是首条 → SeqNum=0；签名输入为 SeqNum+明文)。输出 `{authinfo_hex}`。

### 1.4 POST /pc-verify-pubkey（可选，也可门本地验证）
输入：`{pc_challenge, client_sign_key, client_seal_key, pc_pubkey_hash, pubkeyauth_blob}` → `{ok}`（解密比对 SHA256(ServerClientHashMagic+ClientNonce空+pc_pubkey_hash)）。
实现建议：引擎返回 PC 侧 seal/sign 密钥（1.2 已含），门本地验证——少一次往返。

## 2. 门 v2（gate-v2-dev 实现，VPS /opt/rdp-gate/gate.py）

### 2.1 学习模式（非白名单）保持一期行为
非白名单 TYPE3 → 记日志 → 关闭。

### 2.2 白名单路径状态机
1. T1 → T2（已有忠实版 TYPE2）→ T3 → 提取 username/domain → 白名单命中：
2. 调引擎 `/client-verify`（带 challenge/type3/门证书公钥哈希）。verified=false → 关闭（密码错，日志 verdict=password_fail）。
3. 发 pubKeyAuth blob（引擎构建）给客户端（DER TSRequest：version 回显 + [3] pubKeyAuth）。
4. 收客户端下一条：若为 TSRequest(authInfo)（30 xx a0 03 02 01 0X + [2] authInfo）→ 丢弃，CredSSP 完成；若为 TPKT(03 00) → 也算完成（保守兼容）→ 进入下一步。
5. 缓冲客户端后续字节；建立上游：connect 127.0.0.1:13389 → 发 X.224 CR（`030000130ee000000000000100080003000000`，HYBRID）→ 收 CC → TLS 客户端（CERT_NONE，取 PC 证书 SubjectPublicKey SHA256）→ 发门自己的 T1（mstsc 同款 raw NTLM，version=6 回显自 PC 的 TSRequest——**必须解析 PC 的 TSRequest version 并回显**，Win11 PC 为 v6）→ 收 PC TYPE2 → 调引擎 `/pc-type3` → 发 TYPE3 → 收 PC pubKeyAuth → 本地验证（用 1.2 返回的 PC 侧密钥）→ 调 `/pc-authinfo` → 发 authInfo。
6. 拼接：清空缓冲的客户端字节（客户端在步骤 4-5 期间可能已发出 MCS Connect）→ 双向管道（TLS#1 解密→TLS#2 加密；TLS#2 解密→TLS#1 加密），直至任一侧关闭。
7. 任何一步失败：关闭两侧，日志 verdict=fail_<stage>。

### 2.3 线索与已有代码
- X.224/TLS/TYPE2 构建/TYPE3 解析/版本回显/学习模式全部沿用一期 gate.py。
- 引擎调用用 urllib（https，CERT_NONE 或引擎自签 token），地址 `https://127.0.0.1:10809`，X-Token 从 config.json。

## 3. 部署与配置

- VPS：/opt/rdp-gate/config.json 增加 `{"engine_url":"https://127.0.0.1:10809","engine_token":"<64hex>","whitelist":["user@example.com"]}`。
- hinas：/etc/credengine/config.json `{"token":"<同 token>","users":{"user@example.com":"<密码占位，由用户 setpass.sh 录入>"}}`；frpc 追加代理 `[[proxies]] name="credengine-10809" remotePort=10809 localIP=127.0.0.1 localPort=9900`（改动前备份；frpc.toml 此前已有 .bak-gate-20261221）。
- **测试期引擎存测试账号** `testuser/testpass123!`（占位），链路打通后由用户 setpass 录入真实密码并删除测试账号。

## 4. 测试计划（分级验收）

1. 引擎单元：NTLMv2/密钥派生/RC4 拼装——用 MS-NLMP 规范测试向量或 FreeRDP TestNTLM.c 的向量比对。
2. 门↔引擎联调：xfreerdp /u:testuser /p:testpass123! → 门 → 引擎(测试账号) → PC：**预期 = PC 返回登录失败**（PC 无 testuser 账号）——但失败发生在 PC 凭据校验处即证明全链路协议正确（TYPE3 已被 PC 受理）。
3. 真 mstsc（本机）：同上，mstsc 应显示"凭据不正确"而非"会话已结束/卡死"。
4. 用户验收：用户 setpass 录入真实密码 → 真 mstsc user@example.com → 桌面登录成功。
5. 防护回归：非白名单用户名（ADMINISTRATOR）仍拒绝；非白名单+错密码仍拒绝。

## 5. 安全不变量

- 密码明文：仅存在于 hinas /etc/credengine/config.json 与用户输入设备；门日志禁止记录 password 字段（Info PDU 丢弃不解析）。
- 门进程内存：不含客户端侧会话密钥（authInfo 丢弃不解密）；含 PC 侧密钥（无额外暴露）。
- 引擎无状态：不缓存会话；token 鉴权；10809 仅回环可达。
- 所有 blob 构建失败 → 门关闭连接，绝不降级透传。

## 6. 参考

- FreeRDP 2.6.1 源码（已解压 rdp-gate/ref/FreeRDP-2.6.1/）：
  - libfreerdp/core/nla.c：pubKeyAuth（1186-1273/1275-1470）、authInfo（1636-1781）、TSRequest 编解码（1884-2100）、ClientNonce（2372）
  - winpr/libwinpr/sspi/NTLM/ntlm_compute.c：NTLMv2/密钥派生
  - winpr/libwinpr/sspi/NTLM/ntlm_av_pairs.c：AV 对
- MS-NLMP/MS-CSSP 规范要点已内联上文。
- 一期代码：VPS /opt/rdp-gate/gate.py（本地镜像 rdp-gate/dev/gate.py）

## 注（公开版）

本文是早期规格的历史整理版，已脱敏；最终以透传架构（gate 按 NTLM TYPE1 分流 → FreeRDP proxy + SAM）为准，见 `docs/rdp-architecture-original.md`。
