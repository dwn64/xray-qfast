# 接口契约 — `qfast` 极速 0-RTT + 自适应 FEC 代理协议

> 本文件定义 `qfast` 在 `Xray-core`、`3x-ui`、`AndroidLibXrayLite`、`v2rayNG`、`v2rayN` 各端共享的线协议、自适应 FEC × 拥塞控制协同策略、JSON Schema 与分享 URI 格式。

---

## 1. 设计目标与架构隔离

- **冷启动 0-RTT**：跳过 TLS 握手与 HTTP/3 认证，客户端用 `PSK + 20B ConnID` 瞬时派生 1-RTT 密钥，首个 UDP 短包头即携带 `[目标地址 + 首个业务载荷]`；服务端拦截未知短包头并瞬时解密建连。
- **多用户 PSK 与单密码兼容**：客户端保持极简单密码（`qfast://<psk>@host:port`），任意 UTF-8 字符串或 Base64 经 HKDF-SHA256 归一化；服务端同时支持**多用户 `settings.clients`**（每用户独立唯一 `password`/`psk`/`auth` + `email` + `level`，原生支持按用户路由分流 `user`、流量统计、在线 IP、`limitIP` 与 gRPC `UserManager` 热增删/即时踢断）与**旧版单密码 `settings.psk`**（零破坏兼容，无需升级客户端）。
- **硬件加速 AEAD**：默认 `aegis-128l`（`TLS_AEGIS_128L_SHA256 = 0x1307`，约比 `aes-128-gcm` 快 2×），可选 `aes-128-gcm`、`aes-256-gcm`、`chacha20-poly1305`，复用 QUIC RFC 9001 头部保护与 `updatableAEAD`。
- **物理隔离 `quic-go`**：裁剪重命名 `apernet/quic-go@v0.61.1` 至 `third_party/Xray-core/internal/quicpsk`（移除 `http3/`、`interop/`、`integrationtests/`、`metrics/`、`fuzzing/` 等无用目录），**完全不改动** `github.com/apernet/quic-go`，原版 Hysteria2 / MASQUE / XHTTP / DoQ 零回归，且消除 `Xray-core`（v0.61.1）与 `AndroidLibXrayLite`（v0.63.1）的版本分裂。

---

## 2. 0-RTT 线协议与 `ConnID`

### 2.1 20 字节固定 `ConnID`
```
 0       4                             16        20
+-------+-----------------------------+---------+
| ts_4B |           rand_12B          | tag_4B  |
+-------+-----------------------------+---------+
```
- `ts_4B`：客户端建连时刻 Unix 秒（uint32 BE）。
- `rand_12B` + `tag_4B`：96-bit CSPRNG 随机盐值 + 4 字节 PRF 盲化用户提示（`AES-128(cidTagKey, ts_4B || rand_12B)[:4]`，无 `psk` 观察者与 16B 真随机数不可区分；旧服务端直接把完整 20B 作为不透明 HKDF 盐值 100% 向前兼容，新服务端先以单条预展开 AES 指令 `~2ns/user` 定位用户，未命中时无缝回退同包 `cid` HMAC-SHA256 midstate 慢路径以 100% 兼容旧客户端）。
- 双向复用同一 20B `ConnID` 路由；禁用 `NEW_CONNECTION_ID` 轮换。

### 2.2 密钥派生（HKDF-SHA256）
```
prk          = HKDF-Extract(salt = connID, ikm = "qfast-psk-v1|" || psk)
clientSecret = HKDF-Expand(prk, "qfast-c2s-v1", secretLen)
serverSecret = HKDF-Expand(prk, "qfast-s2c-v1", secretLen)
resetToken   = HKDF-Expand(prk, "qfast-rst-v1", 16)
```
其中 `secretLen = 32`（`aegis-128l` / `aes-128-gcm` / `chacha20-poly1305` / `aes-256-gcm` 在 RFC 9001 `updatableAEAD` 中均为对应哈希长度：SHA-256 为 32B，SHA-384 为 48B）。

### 2.3 服务端 0-RTT 建连与边界处理
- 仅拦截 QUIC 短包头（`byte0 & 0xC0 == 0x40`）且 `ConnID` 不在 `packetHandlerMap` 中的包。
- 解密前先校验时间窗：当 `replayWindowSec > 0`（默认 `300` 秒）时，要求 `|now - ts_4B| <= replayWindowSec`；**已建长连接不再校验时间戳**。
- 校验 `seenCID` 双缓冲去重表（TTL = `2 * replayWindowSec`，内存有界）。
- 派生 `clientSecret` 尝试解包头与 AEAD 解密（多用户模式下遍历无锁快照 `KeyRing` 并对失败探测做令牌桶限速；匹配后将用户身份写入连接上下文并绑定撤销上下文，支持 `RemoveUser` 立即以应用错误码 `0x4152` 断开该用户活跃连接）：
  - 仅当 `0 <= decodedPN < 256`（`PSKDefaultInitPNWindow`）且首帧非 ACK 帧时允许自动建连（容忍首轮乱序与丢包，同时阻止重启后半截流生成僵尸连接）。
  - 原子 `GetOrInsert` 写入 `packetHandlerMap`，确保重复首包严格只建连一次。
  - 若单密码模式下 `ts` 超窗、`cid` 已关闭或 `decodedPN` 越界，回发确定性 Stateless Reset（尾部 16B = `resetToken`）；多用户模式下仅对通过某用户密钥 AEAD 解密的过期/已关闭包回发该用户的确定性 Stateless Reset（零反射给未知探测者），让客户端立刻换新 `ConnID` 0-RTT 重建。
  - 解密通过即置 `addressValidated = true`（跳过 3× 放大限制，首 RTT 即可返回完整 TLS 证书链）。
- **NAT 重绑定**：开启 `DisablePathManager = true`，但**仅在 AEAD 解密通过且 `pn > largestRcvdAppData` 时**切换 `remoteAddr`。
- **静态传输参数 Profile（v1）**：双端固化一致的 `TransportParameters`（流控窗口默认 Stream 8 MiB / Conn 20 MiB，`MaxIncomingStreams = 1024`，`MaxIncomingUniStreams = 16`，`EnableDatagrams = true`），绑定至密钥派生版本 `v1`。

### 2.4 应用层帧格式（免握手、无 padding）
- **无状态 0-RTT 控制单向流（客户端首包携带，固定 20 字节 v4 帧）**：
  - `[version=0x04][flags 1B][cc|bbr 1B][fecMode|fecProfile 1B][downBps 8B][fecMaxOH 1B][D 1B][P 1B][flushMs 1B][smallThresh 2B][outerMTU 2B]` → 服务端在 0-RTT 首包即同步客户端下行倾向、FEC/拥塞参数并**严格校验 `outerMTU == server.EffectiveMTU()`**（不一致立即返回应用错误码 `0x4d54` `"mtu mismatch"` 断开连接）。
- **TCP 双向流**：
  - 客户端首帧（**与首个业务载荷合并单次写入**）：`[addrType 1B][addr...][port 2B BE]`
    - `0x01`：IPv4（4B）
    - `0x02`：Domain（`1B len + len bytes`）
    - `0x03`：IPv6（16B）
  - 服务端**不发**前置 `TCPResponse` 状态头，直连目标后直接双向转发（连接失败直接 `ResetStream` / `Close`），节省字节与延迟。
- **UDP 数据报（QUIC Datagram）**：
  - `[sessionID 4B][pktID 2B][fragID 1B][fragCount 1B][addrType 1B][addr...][port 2B BE][payload...]`
  - 接收端采用 **64 槽位按 `pktID` 索引的重组器**，避免高并发大包乱序丢帧。

---

## 3. 自适应 FEC × QUIC × Brutal/BBR 协同策略

### 3.1 零冲突包头复用（支持双端独立开关）
`qfast` 永不发送 QUIC 长包头（`bit7=1`），因此用首字节高两位直接区分：
- `byte0 & 0xC0 == 0x40`：裸 QUIC 1-RTT 短包头（**0 字节 FEC 开销**，`fec.mode = "off"`）。
- `byte0 & 0xC0 == 0xC0`：`qfast` FEC v1 帧（**12 字节定长头**，对 1200B MTU 仅 1.0% 开销）：

```
Byte 0:      [11 (2b)] [Type (2b)] [Flags (4b)]
               Type: 0=Data, 1=Parity, 2=Feedback, 3=RawSeq (P=0 零冗余测损)
               Flags: bit0=SmallBucket, bit1=FirstPktDup
Byte 1:      D (uint8: Parity 包为实际 finalized actualD; Data 包为 0)
Byte 2:      P (uint8: Parity 包为实际 finalized actualP; Data 包为 0)
Byte 3:      ShardIdx (uint8: Data 为 0..D-1, Parity 为 D..D+P-1)
Bytes 4..7:  SessionID (uint32 BE, 客户端每 socket 随机生成)
Bytes 8..11: GroupID (uint32 BE; Type=3 时为单调递增 32-bit 序号)
```
> 原包直发时不补零、不写 `OrigLen`；编码/解码内存缓冲中为每个原包加 `2B origLen (BE)` 前缀并零填充至组内 `maxLen`，因此仅 `Parity` 包长度为 `2 + maxLen`，完美支持**动态超时提前结算**（`actualD < plannedD`）。

**Feedback v2 帧（`Type=2`，总长 40 字节，周期 100ms；首次新丢包/突发跃变或未恢复丢包时事件驱动即时触发，最小节流 20ms）**：
```
[Header 4B][SessionID 4B][rawLossBps uint16][maxBurst uint8][flags uint8]
[rxTotal uint16][lostTotal uint16][recovered uint16][unrecovered uint16]
[rxWireBytes uint32][deliveryBps uint32][reorderPkts uint16][reorderAgeMs uint16]
[owdDeltaMs uint16][lossRuns uint16][reserved 4B]
```
> `deliveryBps` 为 `uint32` 字节/秒（单连接覆盖至 `34.36 Gbps`），尾部 `[36:40]` 保持 `0` 作为未来协议扩展保留字段。

### 3.2 四大核心协同机制

1. **三档尺寸分桶 + 零等待原包直发 + 块交错抗突发 + 超时结算 + 首包双发**
   - `ModeAuto` 下启用三档分桶（小包桶 `<= smallThreshold`、中包桶按当前 MTU 载荷 `56%` 动态定界、大包桶为满载荷包），杜绝小 ACK 或中等包与满 MTU 大包混桶引起的 `maxLen` 校验膨胀（`ModeFixed` 保持双桶确定性分组）。
   - 当实测突发长度 `meanBurst >= 1.6` 且高 PPS 满足低延迟约束时，发送端大包桶自动启用 `2` 或 `4` 路并行块交错（Block Interleaving，零线协议变更），将连续突发丢包均摊到多个独立 FEC 分组。
   - 原包收到即刻 `WriteTo`（0ms 等待）；满 `D` 或触发 `flushMs`（默认 `8ms`）时以 `actualD` 结算生成校验包。
   - **极速编码快路径 & 批量收发**：`D == 1` 直接拷贝（零矩阵运算）；`P == 1` 纯 XOR（接收端就地复用校验缓冲零分配）；`P >= 2` 复用无锁 `atomic.Pointer` 缓存的 `[33][33]rsEntry`（含预提取生成子矩阵）+ `WritePacketGSO` 锁外零池化延迟分片折叠（`P <= 3` 通过单栈缓冲流式 `EncodeIdx` 免分片池拷贝，接收端 `1/2` 包丢包走闭合 $\text{GF}(2^8)$ Cramer 法则零堆分配恢复并配合每对端热分片缓存），接收端采用 per-`rxPeer` 细粒度锁将 RS 解码移出全局 `rxMu`，并用单调环指针 `unsettledOff` 将未结算组扫描降至均摊 $O(1)$。Linux（含 Android）下启用 `recvmmsg`（32 包批量收）；零丢包（`P == 0` / `mode=off`）启用 `UDP_SEGMENT` GSO 单次系统调用发送，开启 FEC 丢包保护（`P > 0`）时切换 **`sendmmsg`（`WriteBatch`）** 独立 `sk_buff` 批量发送，并将周期性 OWD 时间戳探针（`Startup`/`ProbeUp` 探测期自动加密至 `25ms`，巡航期 `100ms`）同批附着在 `sendmmsg` 尾部，避免独立小包在 `fq_codel`/`CAKE` 中插队失真。
   - **`firstPktDup`（默认开启）**：新连接前 3 个包或空闲 `> 2s` 后的首个包直接双发（带 `Dup` 标志，接收端按位图去重，不重复解密），把冷启动首包丢包惩罚压到 0ms。
   - 超时提前结算的尾部小分组（`actualD <= 6`）按小包桶档位适度补强校验，兼顾小文件/RPC 尾延迟与满组大流带宽效率。

2. **连续公式驱动动态 FEC（`fec.mode = "auto"`，上下行独立）**
   - 默认仅暴露两个**连续优化倾向**（`priority`，标量权重 `bias ∈ [0, 1]`，而非静态分档查表）：
     - **`zero-retx`（`bias = 0.25`，默认）**：在保持高吞吐前提下尽可能压低重传与自排队。
     - **`bandwidth`（`bias = 0.85`）**：尽可能拉满可用带宽，仅在边际有效吞吐划算时注入少量冗余。
   - **实时求解模型（`fec/dynamic.go`）**：
     - **同窗物理丢包与拥塞丢包分离**：反馈处理严格先更新 CC 再求解 FEC，使 `QueueExcessFrac()` 与当前窗口完全同步，并直接信任 CC 扣除外部共享队列底噪后的拥塞度（避免硬编码原始 OWD 门限绕过 `extQueueFloorMs`）。
     - **贝叶斯物理丢包后验 + 精确线序 Markov MLE + 单次 `(I, D, P)` 联合零分配 DP**：接收端优先以抗交错打散的物理线序 `dataSeq` 统计精确丢包段数 `lossRuns`（兼容旧端 `maxBurst` 退回），并将 `160ms`（高速快窗）/`300ms`（弱网窗，覆盖 `>= 200 Kbps` 连续流，遇到 `>= 250ms` 空闲停顿立即清零避免稀疏交互包造假低速）双尺度交付速率采样环与 `20ms` 紧急丢包重置解耦；发送端按 $\hat{\mu}_B = \text{lostTotal} / \text{lossRuns}$ 无偏估计平均突发长度，单次栈上 Gilbert-Elliott DP 以无量纲 BDP 包数与刷新周期上界替代固定 PPS/档位硬截断，跨可行交错步长 $I \in \{1, 2, 4\}$ 代入子抽样特征值衰减 $\rho^I$ 联合优化 $(I, D, P)$ 最大化 $U(I, D, P) = \ln(\text{eff}) - \lambda \cdot E_{\text{retx}} - \text{delayPen}$，消除交错与校验双重冗余及小 `D` 量化悬崖；自动模式大流默认施加务实安全帽（`zero-retx` `50%`、`bandwidth` `30%`、`balanced` `40%`，小包交互流及显式 `maxOverhead` 不受大流限额压制），持续干净大流自然衰减至 **`P = 0`（0% 冗余 + `UDP_SEGMENT` GSO）**；小包桶（`≤256B`）复用同一求解器（动态跟随流速、`D ≤ 6`）。
     - **RTT 比例动态结算间隔**：`flushMs = 0` 时连续计算 `clamp(srtt · lerp(0.045, 0.065, bias), 3ms, 12ms)`。
   - **旧版静态 profile（仅高级配置兼容保留）**：`balanced`（别名 `eco`，默认上限 `50%`）、`extreme`（全档位强保护）、`fixed`（`D:P`）与 `off`。
   - **接收端隔离与安全**：服务端按 peer 彻底隔离 RTT 采样、乱序阈值、`RawLossBps`、`txPeer` / `rxPeer` 细粒度锁与 $O(1)$ 抽样 LRU 淘汰（支持 NAT 端口重绑定原地迁移）；未认证 RX 状态受独立配额限制（默认 `2 MiB`，通过 PSK AEAD 后晋升至按需池化配额：客户端 `64 MiB` / 服务端 `128 MiB`）；客户端 FEC GC、UDP 会话清理与 Dialer 连接回收均为事件驱动/按需挂起，无活跃业务时零后台轮询唤醒；多用户 0-RTT PSK 探测通过 `ConnID` 盲化 4B AES 标签前置 `~2ns/user` 定位（回退路径共享同包 `cid` HMAC midstate + Header Protection 保留位 75% 剪枝）+ 按源网段 `/24`（IPv6 `/48`）独立令牌桶抗扫描隔离 + $O(1)$ 哈希索引 MRU；`quicpsk` 在 `pskMode` 下启用连续包号（关闭随机跳号）与自适应 `ACK` 聚合频率（`2..16` 包动态合并，`6ms` 上界）；Stateless Reset 绕过 FEC 包装并令牌桶限速。

3. **交错单次 `sendmmsg` 与动态 QUIC 包/时间双维度乱序容忍**
   - `P > 0` 时 `WritePacketGSO`（批缓冲 `48 KiB`）通过 scatter-gather `sendmmsg` 在每个满组后立刻交错插入校验片（零中间拷贝，`P == 1` 走零 `shardPool` 单缓冲 XOR）；实时结合块交错深度与 `ReorderPkts`/`ReorderAgeMs` 设置 QUIC 包乱序阈值与时间乱序偏移（BBR `pktRing` 保留窗口同步动态放宽，且即便 `P == 0`，QUIC `sentPacketHandler` 也会根据已验证虚假丢包自适应放宽 `adaptiveReorderPkt` 与 `adaptiveReorderTime`）。

4. **彻底无状态化：闭环连续动态 Brutal、硬性外层 IP MTU 与动态 BDP 窗口**
   - **彻底无状态设计**：不分配/不使用 `deviceId`，不落盘或内存缓存任何客户端配置或历史链路状态；每次建连仅依赖 0-RTT 首包携带的 20 字节控制帧与实时反馈闭环。
   - **连续动态 Brutal（默认 `auto` / `auto-bandwidth`）**：单一控制器由连续权重 `bias`（`0.25` / `0.85`）与实测信道量驱动（无固定带宽上限硬编码，覆盖 `200 Kbps` 弱网至多 Gbps 宽带及 `1ms` 机房至 `500ms` 地面/移动跨境 RTT，服务端下行按 MTU 比例更快冷启动）：接收端 OWD 追踪内置有界线性时钟频偏（`<= 500 ppm` OLS）补偿且发送端跳过对已滤波 OWD 的二次中值以削减相位滞后，所有 EWMA、短窗紧急反馈交付速率合成与拥塞 streak 均按连续时间/RTT 归一化（抵御 20ms 紧急反馈引发的漂移与 Policer 盲区），并维护 RTT 对齐的 `sentBps` 历史环以消除 1-RTT 发送/交付相移；Startup 遇到 `effQueueMs >= qHigh` 立即回撤至交付速率避免二次过冲，仅当扣除外部共享队列后的有效自建队列持续显著高于 `qLow` 超过 20s 时触发一次轻量诊断 Drain 防 OWD 基线漂移；Pacer 采用按时间自定标的突发窗（常规 `2ms`、Policer 下 `1ms` + `2*MDS` 紧缩下限，取消固定字节上限）与 `500µs` 细粒度 pacing，并对持续的 OS 定时器唤醒粗糙度（`<= 3ms`）平滑双向自适应（过滤 `> 3ms` 应用停顿，正常唤醒时自动回落），彻底消除微突发字节硬顶导致的吞吐锁死；同时保留 `extQueueFloorMs` 外部共享队列识别、带时间窗交付增量自校验的物理丢包补偿及乱序 `cwndMultiplier` 放大。
   - **按需 KeepAlive 与移动端零空载唤醒**：客户端 `KeepAliveOnlyWhenActive` 默认启用——仅在当前连接存在活跃 TCP 流或活跃 UDP 会话时才发送心跳 `PING`；当所有业务流关闭后立即停止心跳，避免每 10s 打断手机 4G/5G RRC 尾定时器与 Doze 休眠，连接在 `idleTimeoutSec` 后静默关闭并由事件驱动回调自动回收 socket/FEC 资源，下次业务到来时通过 0-RTT 瞬时重建。
   - **硬性外层 IP MTU（`mtu = 0` 默认 `1280`）**：完全移除主动 MTU 探测（PMTUD）、带宽 chirp 探测与黑洞回退。外层 IP 包 MTU 默认 `1280`（RFC 8200 IPv6 最小保证路径 MTU，扣除最坏 60B 外层开销 `40B IPv6 + 8B UDP + 12B FEC` 后内层 QUIC 载荷固定 `1220B`），支持显式配置 `860..1500`（对应 QUIC 载荷 `800..1440B`）。两端解析后的 MTU 必须**严格一致**，否则服务端在首包校验时直接以 `0x4d54` (`mtu mismatch`) 断开连接。
   - **动态 BDP 接收窗口（`streamReceiveWindow = 0` / `connReceiveWindow = 0`，默认）**：启用 `quicpsk` 内置 RTT/吞吐自动扩容：初始保持 `8 / 20 MiB`（零空闲内存浪费，与 0-RTT 静态参数对齐），高 BDP 大流自动翻倍至客户端 **`64 / 160 MiB`**（服务端 **`48 / 128 MiB`**），`quicpsk` 单连接 CWND 上限设在兼顾多 Gbps 吞吐与小内存 VPS/Android 安全的 `65536` 包；高级配置显式填写时固定为 `Initial == Max`。
   - **静态 Brutal / BBR（高级配置兼容保留）**：静态 Brutal（`upMbps`/`downMbps > 0`）按 `max(计划比, 实测发出字节比)` 折算线速；BBR 保留 `aggressive`/`standard`/`conservative`；可选环境变量 `QFAST_STATS_FILE=/path/to/stats.json` 输出聚合调试统计。

---

## 4. 统一 JSON Schema

### 客户端 Outbound（极简默认 — 客户端未动高级配置时实际生成）
```json
{
  "tag": "proxy",
  "protocol": "qfast",
  "settings": {
    "address": "example.com",
    "port": 443,
    "psk": "your-password"
  },
  "streamSettings": {
    "network": "qfast",
    "security": "none",
    "qfastSettings": {
      "cipher": "aegis-128l",
      "priority": "zero-retx"
    }
  }
}
```
> 未配置的 `congestion`、`fec`、`mtu`、`streamReceiveWindow`、`connReceiveWindow` 与超时等字段均**省略**，完全交由内核按 `priority`（`"zero-retx"` 或 `"bandwidth"`）连续探测与计算；仅在「高级配置」中显式覆盖时才输出对应字段。

### 服务端 Inbound（多用户默认，3x-ui 推荐）
```json
{
  "tag": "qfast-in",
  "port": 443,
  "protocol": "qfast",
  "settings": {
    "clients": [
      {
        "email": "alice@example.com",
        "password": "alice-unique-psk-password",
        "level": 0
      },
      {
        "email": "bob@example.com",
        "psk": "bob-unique-psk-password",
        "level": 0
      }
    ]
  },
  "streamSettings": {
    "network": "qfast",
    "security": "none",
    "qfastSettings": {
      "cipher": "aegis-128l"
    }
  }
}
```
> - 每个用户条目接受 `psk`、`password` 或 `auth` 作为该用户的独立 PSK（同一入站内不允许重复 PSK；`email` 非空时大小写不敏感唯一）。`clients` 也可写作别名 `users`；`clients: []` 合法（监听启动但拒绝所有连接，直至通过 gRPC `AddUser` 热添加用户）。
> - **单密码向后兼容**：若未提供 `clients`/`users`，仍支持旧版 `"settings": { "psk": "your-password" }`（或 `qfastSettings.psk`），行为与历史版本完全一致。

### 默认值规则
| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `cipher` | `"aegis-128l"` | 可选 `"aegis-128l"`（默认）/ `"aes-128-gcm"` / `"aes-256-gcm"` / `"chacha20-poly1305"`（双端须一致） |
| `priority` | `"zero-retx"` | 连续优化倾向（非静态 profile）：`"zero-retx"`（`bias=0.25`，尽可能零重传且保持高吞吐）/ `"bandwidth"`（`bias=0.85`，尽可能拉高可用带宽）；两者干净大流均自动 `0%` 冗余 GSO，显式 `congestion`/`fec` 仅作高级覆盖 |
| `mtu` | `0`（默认外层 IP `1280`） | 硬性静态外层 IP 包 MTU：未配置/`0` 默认 `1280`（内层 QUIC 载荷 `1220B`），可显式配置 `860..1500`；两端须严格一致，否则直接断连 |
| `congestion` | `"auto"` | 高级覆盖：`"auto"`（`zero-retx` 连续动态 Brutal）/ `"auto-bandwidth"`（别名 `"dynamic-brutal"`，`bandwidth` 连续动态 Brutal）/ `"brutal"`（`>0` 固定线速，`0` 退回动态 Brutal）/ `"bbr"` / `"reno"` |
| `bbrProfile` | `"aggressive"` | 仅 `bbr` 生效，可选 `"standard"` / `"conservative"` / `"aggressive"` |
| `upMbps` / `downMbps` | `0` | `auto`/`auto-bandwidth` 下为可选上限（`0` = 不限速，支持别名 `maxUpMbps`/`maxDownMbps`）；`brutal` 下 `>0` 为固定线速 |
| `brutalLossComp` | `false` | 仅静态 `brutal` 生效；连续动态 Brutal 内置自校验物理丢包补偿 |
| `fec.mode` | `"auto"` | 高级覆盖：`"auto"` / `"fixed"` / `"off"`（兼容别名 `"eco"` → `auto + balanced`） |
| `fec.profile` | `"zero-retx"` | `zero-retx` / `bandwidth` 走连续公式求解器；旧版静态 profile `balanced`（别名 `eco`）/ `extreme` 仅作高级兼容保留 |
| `fec.maxOverhead` | `0`（效用自动求解） | 全局硬上限百分比（`0..100`；`0` 时由效用函数连续求解，旧版静态 `balanced` 默认 `50`） |
| `fec.dataShards` | `8` | `fixed` 模式原包数（`1..32`） |
| `fec.parityShards` | `2` | `fixed` 模式校验包数（`0..32`） |
| `fec.flushMs` | `0`（动态 RTT 自动） | `0` 为按 RTT 连续自动（`3..12ms`）；也可固定 `1..100` ms |
| `fec.firstPktDup` | `true` | 冷启动前 3 包 / 空闲 > 2s 首包双发 |
| `fec.smallThreshold` | `256` | 小包桶字节阈值（`64..600`） |
| `replayWindowSec` | `300` | 时间戳防重放窗口秒数（`0` 关闭时间戳校验，仅用内存去重） |
| `idleTimeoutSec` | `30` | 本端 QUIC 空闲超时秒（静态 PSK v1 不截断 `>30` 的配置，双端各自按本端值执行；非对称场景下先超时一端清理后会通过 Stateless Reset 1-RTT 恢复） |
| `keepAliveSec` | `10` | 按需 QUIC 心跳秒（仅在存在活跃 TCP 流或 UDP 会话时发送，完全空闲时自动静音释放；`0` 完全关闭） |
| `udpIdleTimeoutSec` | `60` | UDP 会话空闲超时秒（服务端默认 60s 清理；客户端显式 `>0` 时同步启用本地清理） |
| `streamReceiveWindow` / `connReceiveWindow` | `0`（动态 BDP 自动） | `0` 或省略时启用 `quicpsk` 自动扩容：初始 `8 / 20 MiB`，客户端最高 `64 / 160 MiB`（服务端 `48 / 128 MiB`）；显式填写时固定 |

---

## 5. 统一分享 URI 格式

```text
# 极简默认（aegis-128l + 零重传优先、默认外层 IP MTU 1280、全自动 flush/窗口）：
qfast://<urlenc-psk>@<host>:<port>#备注

# 带宽优先（aegis-128l + 激进动态 Brutal + 轻量动态 FEC）：
qfast://<urlenc-psk>@<host>:<port>?priority=bandwidth#备注

# 手动调优示例：
qfast://<urlenc-psk>@<host>:<port>?cipher=aes-128-gcm&cc=brutal&up=50&down=200&fec=auto&fec_profile=extreme&fec_max=40&flush=6&mtu=1180&dup=0&rw=120#备注
```

| 参数 | 含义 | 示例 |
| --- | --- | --- |
| userinfo | URL 编码后的 `psk` | `my%20pass` |
| `cipher` | 加密套件 | `aegis-128l`（默认可省）/ `aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305` |
| `priority` | 单旋钮优先策略（匹配纯 `zero-retx` 默认可省；匹配 `bandwidth` 导出时省略冗余 `cc`/`fec`/`fec_profile`） | `zero-retx` / `bandwidth` |
| `cc` | 拥塞控制（自定义组合时导出） | `auto` / `auto-bandwidth`（别名 `dynamic-brutal`）/ `brutal` / `bbr` / `reno` |
| `bbr` | BBR 档位（仅 `cc=bbr` 导出） | `aggressive` / `standard` / `conservative` |
| `up` / `down` | 可选带宽上限（`auto*`）或固定线速（`brutal`）Mbps，`0` 可省 | `50` / `400` |
| `loss_comp` | 静态 Brutal 丢包补偿 | `0` / `1` |
| `fec` | FEC 模式或固定比 | `auto`（默认）/ `off` / `8:2`（fixed）/ `eco`（兼容别名） |
| `fec_profile` | `auto` 策略档位 | `zero-retx`（默认）/ `bandwidth` / `balanced` / `extreme` |
| `fec_max` | `auto` 最大冗余 % | `0`（按档位自动） / `20` / `50` / `100` |
| `flush` | 超时结算 ms（`0` = 动态 RTT 自动 `3–12ms`，默认可省） | `6` |
| `small` | 小包分桶阈值 Bytes（`64–600`，默认可省） | `256` |
| `dup` | 首包双发 | `1`（默认）/ `0` |
| `mtu` | 外层 IP MTU（`0` = 默认 `1280` 可省；手动 `860–1500`，须与服务端严格一致） | `1400` |
| `rw` | 防重放窗口秒 | `300` |
| `keepalive` | 心跳秒 | `10` |
| `idle` | 连接空闲超时秒（`5–3600`，默认 `30` 可省） | `60` |
| `udp_idle` | UDP 会话空闲超时秒（`5–3600`，默认 `60` 可省） | `120` |
| `swin` | 单流接收窗口 MiB（`0` = 动态 BDP `8→64M`，默认可省；手动 `8–256`） | `32` |
| `cwin` | 连接接收窗口 MiB（`0` = 动态 BDP `20→160M`，默认可省；手动 `20–512` 且 `≥swin`） | `64` |

客户端枚举统一使用保留值 **`EConfigType = 901`**（`v2rayNG`：`EConfigType.QFAST(901, "qfast://")`；`v2rayN`：`EConfigType.QFast = 901`，强制 `ECoreType.Xray`）。
