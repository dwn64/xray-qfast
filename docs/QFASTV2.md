# 接口契约 — `qfastv2` 极速 0-RTT + QUIC 原生滑动窗 FEC 代理协议（QFAST V2）

> 本文件定义 **QFAST V2（`qfastv2`）** 在 `Xray-core`、`3x-ui`、`AndroidLibXrayLite`、`v2rayNG`、`v2rayN` 各端共享的线协议、QUIC 原生双轨滑动窗 $\text{GF}(2^8)$ FEC × BBRv3-QFast 拥塞控制协同架构、TLV v2 前向兼容控制帧、JSON Schema 与 `qfastv2://` 分享 URI 格式。
>
> **与 V1 完全隔离并存、互不兼容**：QFAST V2 是独立的新协议，从协议标识（`qfastv2`）、配置键（`qfastv2Settings`）、分享链接（`qfastv2://`）、HKDF 域分离标签（`qfast-psk-v2|`）到内部原生帧格式均与旧版 QFAST V1（`qfast` / `qfastSettings` / `qfast://`，见 [`docs/QFAST.md`](QFAST.md)）彻底隔离、绝不互通。原版 V1 保留在独立包与配置命名空间中，V2 自身不包含任何 V1 兼容或回退路径。

---

## 1. 设计目标与核心架构

- **彻底打破 V1 外层 FEC 黑盒**：移除外层 `fec.PacketConn`，将 `*net.UDPConn` 直接接入 `internal/quicpsk`，自动恢复原生 Linux `UDP_SEGMENT` GSO、`DF` 位 DPLPMTUD 与 `ECN`；所有 FEC 保护、恢复反馈、OWD 延迟遥测均为加密 1-RTT QUIC 内部原生帧。
- **全链路冷启动 0-RTT + 极速首屏启动**：
  - 跳过 TLS 握手与 HTTP/3 认证，客户端以 `PSK + 20B ConnID` 经 HKDF-SHA256 瞬时派生 1-RTT 密钥；默认硬件加速 `aegis-128l`（可选 `aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305`）。
  - 服务端首轮发包 `64` 包（~80 KB）平滑发送窗口、客户端 `48` 包（~58 KB），配合 `flightID` ACK-Train 弥散测速（消除高 RTT 首轮与空闲后 `+RTT` 稀释，容忍常规抖动并避免首轮 `1.35×` 死锁）、低速复用连接突发满载即时重进 `Startup`、`2.77×`（`bandwidth` `2.89×`）BBRv3 Startup 增长（对非拥塞物理丢包免疫）、前 64 包主动冷启动护航 + 尾包快速补发（Tail Repair）以及双端纯内存 **Careful Resume** 温启动（服务端按 `(用户身份, 客户端 IP)` 30 分钟 TTL 隔离记忆 + 客户端 15 分钟 TTL）。
- **双轨严格隔离 + 零误杀重传**：
  - `TrackStream = 0`（可靠 STREAM/控制帧）与 `TrackDatagram = 1`（不可靠 UDP DATAGRAM）各自独立滑动编码窗、独立 $\text{GF}(2^8)$ RREF 增量解码器与独立冗余率控制。
  - QUIC `sentPacketHandler` 精确持有每个在途源包与覆盖校验包元数据：能被在途校验包恢复时短暂等待 `QFAST_FEEDBACK` 取消重传，不可恢复时立即触发标准快速重传；收端恢复后立即发回重复确认位图，彻底消除虚假重传与 1-RTT 等待。
- **轻量 DPLPMTUD + 前向兼容 TLV v2**：
  - 所有连接从安全值 `1200` 起步（外层 IPv6/UDP ≤ 1248B ≤ 1280B），内置 DPLPMTUD 快速探测至 `1452`（或可选 `maxMTU` 上限），无需双端严格一致 MTU 断连，正常 1200–1380B UDP 包不再被迫拆片。
  - 0-RTT 控制单向流采用自描述 TLV v2 编码，未知 TLV Type 自动跳过不断连，彻底解决 V1 扩展困难问题。
- **物理隔离 `quic-go`**：裁剪隔离在 `third_party/Xray-core/internal/quicpsk`，不改动上游 `github.com/apernet/quic-go`，原版 Hysteria2 / MASQUE / XHTTP / DoQ 零回归。

---

## 2. 0-RTT 线协议与 QUIC 原生 V2 帧

### 2.1 20 字节固定 `ConnID` 与 HKDF-SHA256 V2 域分离
```
 0       4                             16        20
+-------+-----------------------------+---------+
| ts_4B |           rand_12B          | tag_4B  |
+-------+-----------------------------+---------+
```
- `ts_4B`：客户端建连时刻 Unix 秒（uint32 BE）。
- `rand_12B` + `tag_4B`：96-bit CSPRNG 随机盐值 + 4 字节 PRF 盲化用户提示（`AES-128(cidTagKey, ts_4B || rand_12B)[:4]`，多用户 `~2ns/user` 定位）。
- **V2 HKDF 域分离**（确保 V1/V2 流量密码学完全隔离）：
```
ikm          = "qfast-psk-v2|" || psk
prk          = HKDF-Extract(salt = connID, ikm)
clientSecret = HKDF-Expand(prk, "qfast-c2s-v2", secretLen)
serverSecret = HKDF-Expand(prk, "qfast-s2c-v2", secretLen)
resetKey     = HKDF-Expand(HKDF-Extract(salt = "qfast-reset-key-v2", ikm), "qfast-reset-key-v2", 32)
resetToken   = HMAC-SHA256(resetKey, connID)[:16]
cidTagKey    = HKDF-Expand(HKDF-Extract(salt = "qfast-cid-tag-v2", ikm), "qfast-cid-tag-v2", 16)
```

### 2.2 加密 1-RTT 内部 4 个 QFAST V2 原生帧
全部位于 QUIC 1-RTT 加密载荷内（1 字节帧类型，经 `FrameParser.EnableQFastV2()` 启用）：

| Type | 名称 | Ack-Eliciting | 格式 | 作用 |
| --- | --- | --- | --- | --- |
| `0x3c` | `FEC_SRC_META` | 是 | `[track:1B][symID:varint]` | 标记同一包内紧随其后的受保护业务载荷（`padding` 置前，字节级精确一致） |
| `0x3d` | `FEC_REPAIR` | 是（计入线损与 `bytesInFlight`，永不重传、不触发 PTO） | `[track:1B][firstSym:varint][count:1B][seed:2B][len:varint][data]` | 滑动窗 Extended-Cauchy $\text{GF}(2^8)$ 校验符号 |
| `0x3e` | `QFAST_FEEDBACK` | 否（置 `ACK` 帧之前序列化） | `[flags:1B][owdDeltaMs?][streamRecBase+64bMask?][dgramRecBase+64bMask?][safeRateBps?]` | 捎带单向排队延迟、FEC 恢复确认位图（取消源包重传，3 次幂等重发抗反向丢包）及 `ProbeBW` 安全带宽 |
| `0x3f` | `OWD_TS` | 否 | `[sendMonoUs:4B BE]` | 零额外探针相对单向延迟（OWD）时间戳（探测期 25ms / 巡航期 50ms） |

### 2.3 0-RTT 控制单向流（前向兼容 TLV v2）
客户端建连即在首个单向流发送 `[0x51 ('Q'), 0x02]` + 若干 `[Type:varint][Len:varint][Val]`，上限 `1024` 字节；服务端遇到未知 `Type` 自动跳过不断连：

| TLV Type | 名称 | 载荷格式 | 说明 |
| --- | --- | --- | --- |
| `0x01` | `Priority` | 1B (`0=zero-retx`, `1=bandwidth`) | 全局优化倾向 |
| `0x02` | `Congestion` | 1B (`0=auto`, `1=brutal`, `2=reno`) | 拥塞控制模式 |
| `0x03` | `DownBps` | varint (B/s) | 可选下行线速上限 / Brutal 目标速率 |
| `0x04` | `BrutalLossComp` | 1B (`0/1`) | 可选 Brutal 丢包补偿 |
| `0x05` | `FECMode` | 1B (`0=auto`, `1=off`) | 原生滑动窗 FEC 开关 |
| `0x06` | `FECMaxOverhead` | 1B (`0..200`) | 可选最大冗余上限（`0` = 跟随 `priority` 默认） |
| `0x07` | `MaxMTU` | varint (`1200..1452`) | DPLPMTUD 上限提示（绝不因不一致断连） |
| `0x08` | `HintDownBps` | varint (B/s) | Careful Resume 记忆的下行安全速率 |
| `0x09` | `HintMinRTTUs` | varint (µs) | Careful Resume 记忆的最小 RTT |
| `0x0A` | `Caps` | varint bitmask | 能力协商位图（`bit0=NativeFECv2`, `bit1=OWDv2`, `bit2=CarefulResume`） |

### 2.4 应用层地址帧（免握手）
- **TCP 双向流**：首帧 `[addrType 1B][addr...][port 2B BE]` 与首个业务载荷合并单次写入；服务端直连目标双向转发，无前置 `TCPResponse`。
- **UDP 数据报（QUIC DATAGRAM）**：`[sessionID 4B][pktID 2B][fragID 1B][fragCount 1B][addrType 1B][addr...][port 2B BE][payload...]`，`udpWriter` 动态读取随 DPLPMTUD 增长的 `MaxDatagramSize()`，发送队列 256 / 接收队列 1024，64 槽位跨目标防碰撞重组。

---

## 3. 核心算法体系（Dual-Layer SIMD FEC × Hybrid BBRv3-Brutal）

1. **双层滑动窗 + 硬件 SIMD $\text{GF}(2^8)$ Extended-Cauchy FEC（`internal/quicpsk/internal/fec/`）**
   - **硬件 SIMD 加速**：`seed = 0` 走纯 XOR SIMD（`subtle.XORBytes`）；`seed = 1..127` 采用 4-bit split-nibble 查表算法（`amd64` **AVX2 `VPSHUFB` 32B/指令** + **SSSE3 `PSHUFB` 16B/指令**，`arm64` **NEON `VTBL` 16B/指令**，其他架构纯 Go 标量回退），扩展 Cauchy 矩阵 $c(s, i) = \text{inv}\big((i \bmod 128) \oplus (0x80 \mid (s - 1))\big)$ 任意 $k$ 个校验与丢失组合 100% 满秩可逆（MDS）。
   - **双层滑动窗调度（零线协议变更）**：在统一增量 $\text{GF}(2^8)$ RREF 解码器上按实时突发与冗余比自动交错两层校验——**Layer 1 极速局部窗**（覆盖最新 $\max(\lceil 1/r\rceil + \lceil B\rceil,\ \lceil 2.5B\rceil)$ 个未确认符号，面向网页小文件与实时 UDP 零等待就地恢复并级联消元）与 **Layer 2 宽宏突发窗**（Stream `W=32` / Datagram `W=24`，重突发期占 `75%` 校验预算以桥接 10–15 包连续丢包）；发送端动态扩缩容在途元数据环（`512..65536` 槽）与在途校验环（`256..32768` 槽）支持超高 BDP 不回卷。
   - 打包优先级严格隔离：`TrackDatagram` 校验 > `DATAGRAM`（最多 8 包连续，不因 `ACK` 竞争静默丢包）> `TrackStream` 校验 > `STREAM`；零丢包（`0%` 冗余）启用完整 Linux `UDP_SEGMENT` GSO 单次系统调用合包，开启 FEC 保护时自动切换单次 `sendmmsg` 独立 `sk_buff` 批量发送，彻底消除 GSO 整批丢包放大。
   - **速率感知动态冗余控制器（最高 1:2 = 200% / 3× 发包，干净链路自动归 0%）**：双时间窗 Wilson 上界物理丢包估计 + 128-bit 位图 Gilbert-Elliott 突发长度 EWMA + 实时线速 `ewmaWirePPS` 感知：
     $$N = W + R,\quad \mu = Np,\quad \sigma = \sqrt{Np(1-p)\cdot\text{VIF}},\quad R = \max(\mu + k\sigma,\ \lceil B\rceil),\quad r = \min(R/W,\ r_{\max})$$
     - 高速轻损区间保持紧凑带宽效率；当链路低速（`<14 Mbps`）或遭遇严重高丢包（`>=20%`）时动态放开 `rMax` 至最高 **`200%`（1:2 = 三倍发包，Stream/Datagram 独立求解）**（`bandwidth` 倾向最高 `150%`），配合首 16 包加强冷启动护航（`35%`/`18%`）与 2–3 包 Tail Repair，将网页小文件与恶劣公网的 0-RTT 恢复率推至接近 100%；干净链路仍迅速衰减至 **`0%` + 全速 GSO**。
     - 仅在 CC 确认为单流自建拥塞尾丢包 / 干净 Policer 限速时过滤超额拥塞丢包；确认存在共享公网外部队列（`extQueueFloorMs > 5ms`）时保持 FEC 开启，避免公网共享 AQM/RED 丢包引发 1-RTT 重传停顿。

2. **Hybrid BBRv3 + Dynamic Brutal 拥塞控制 + Careful Resume 温启动（`transport/internet/qfastv2/congestion/bbrv3/`）**
   - 直接基于 QUIC 真实在线字节（天然包含原包与 `FEC_REPAIR`），无外层黑盒换算，在途发包环动态扩缩容至 `65536` 槽并配备 `O(1)` 交付检查点兜底，排队阈值、探测周期、`ProbeRTT` 与 `CarefulResume` 均按无量纲 RTT/BDP 尺度不变缩放，无硬编码速率或延迟上限。
   - **极速冷启动 & 网页小文件提速**：服务端首轮 64 包平滑窗口以 `20ms`/`16ms`（`33–42 Mbps`，大于典型 WAN 抖动且平滑兼容 20 Mbps 浅桶 Policer）起步，ACK-train 追踪真实飞行跨度抵抗抖动乱序，仅在 Round-0 实测已建队或高丢包时启用 `1.35×` 保护，好线路 Round-1 不限速并在 Round-2+ 干净阶段将 Startup CWND 增益抬升至 `2.50×`/`2.77×` 消除中途 CWND 空转；复用连接空闲 `>=500ms` 后遇大流量立即清零 `probeAt` 瞬时探测并升级回 `Startup`；`CarefulResume` 以 `0.80×safeBW` 起步，小包/握手期间保持记忆不提前消耗也不因 10 轮滑窗过期。
   - **外部共享队列分离（`extQueueFloorMs`）+ Little's Law CWND 防塌陷**：降速排空（`Drain`/`subDown`/`bloatTrim` 满 2 轮）后若队列未回落而交付与降速匹配，确认外部共享路由驻留队列 `extQueueFloorMs`，以自建净排队 `effQueueMs = max(0, queueMs - 0.75·extQueueFloorMs)` 驱动拥塞判定，同时用 `effectivePipeRTTLocked` 将 `CWND` 与 `inflightHi`（下限 `>=1.25·effBDP`）对齐真实在途 RTT，彻底根除高驻留队列下 `inflightHi × minRTT × overDriving` 指数死锁塌陷。
   - **Dynamic Brutal 抢网稳速 + 升级探测 + 公网 AQM 防误锁 Policer**：
     - 确认外部共享队列且自建排队偏低（`effQueueMs < targetQ/2`）时在 `Cruise` 保持 `1.04×`/`1.08×` 竞争稳速底座与自校验共享丢包补偿（最高 `1.25×`/`1.38×`），在单流无外部队列链路维持精确 `1.0×` 线速（配合 `wireLoss` 重建，不向 1-BDP FIFO 重复过冲）；单轮温和退避封顶 `12%`（突降瓶颈时仍 1 轮速收）。
     - `ProbeBW_UP` 采用动态升级增益（`1.30×→1.65×` / `1.40×→1.85×`）与更紧凑探测间隔，吸收增长即重入 `Startup`，且探顶不惩罚基准带宽。
     - Policer 判定在 `Startup` 阶段对比相位对齐的上一轮**真实发包速率**（`prevRoundSentRate`）而非未达成的 `2.77×` 理论 pacing，彻底消除公网 6–18% 丢包在 Startup 阶段误锁 `inPolicer` 跌至 `2 MB/s` 的问题；即使因短暂丢包风暴或重排误入 `inPolicer`，在出现真实队列（`>=highQ`）、持续物理/AQM 丢包或连续清洁爬升后都会迅速退出 Policer 锁，同时保留对真正浅桶零丢包 Policer 的 `95–96%` 亚毫秒微块平滑锁速与阶跃降速跟随。
   - **双端纯内存 Careful Resume 缓存**：服务端按 `(用户身份, 客户端 IP)`（IPv4 精确 `/32`、IPv6 `/64`）缓存 30 分钟 TTL；客户端按服务端地址缓存 15 分钟 TTL（仅在真实 RTT 测量完成后写入，本地 IP 前缀变化自动失效），双端均绝不落盘。

---

## 4. 统一 JSON Schema

### 客户端 Outbound（极简默认）
```json
{
  "tag": "proxy",
  "protocol": "qfastv2",
  "settings": {
    "address": "example.com",
    "port": 443,
    "psk": "your-password"
  },
  "streamSettings": {
    "network": "qfastv2",
    "security": "none",
    "qfastv2Settings": {
      "cipher": "aegis-128l",
      "priority": "zero-retx"
    }
  }
}
```

### 服务端 Inbound（多用户默认，3x-ui 推荐）
```json
{
  "tag": "qfastv2-in",
  "port": 443,
  "protocol": "qfastv2",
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
    "network": "qfastv2",
    "security": "none",
    "qfastv2Settings": {
      "cipher": "aegis-128l"
    }
  }
}
```
> 若未提供 `clients`/`users`，也支持单密码 `"settings": { "psk": "your-password" }`。

### 字段与默认值表
| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `cipher` | `"aegis-128l"` | `"aegis-128l"`（默认）/ `"aes-128-gcm"` / `"aes-256-gcm"` / `"chacha20-poly1305"`（双端一致） |
| `priority` | `"zero-retx"` | 单旋钮倾向：`"zero-retx"`（尽可能零重传、低延迟、UDP 强保护）/ `"bandwidth"`（更高带宽效率） |
| `maxMTU` | `0`（默认 `1452`） | 可选 DPLPMTUD QUIC 载荷上限：`0` 默认 `1452`，或显式 `1200..1452`（双端均从安全 `1200` 起步探测，无需双端严格一致） |
| `congestion` | `"auto"` | `"auto"`（BBRv3-QFast，默认）/ `"brutal"`（需 `upMbps`/`downMbps > 0`）/ `"reno"` |
| `upMbps` / `downMbps` | `0` | `auto` 下为可选线速上限（`0` = 不限速，支持别名 `maxUpMbps`/`maxDownMbps`）；`brutal` 下 `>0` 为固定线速 |
| `brutalLossComp` | `false` | 仅 `congestion = "brutal"` 生效 |
| `fec.mode` | `"auto"` | `"auto"`（原生双轨滑动窗 FEC，默认）/ `"off"` |
| `fec.maxOverhead` | `0`（按 `priority` 自动） | 可选最大冗余上限百分比（`0..200`，最高 1:2 三倍发包） |
| `replayWindowSec` | `300` | 时间戳防重放窗口秒数（`0` 关闭时间戳校验，仅内存去重） |
| `idleTimeoutSec` | `30` | 连接空闲超时秒 |
| `keepAliveSec` | `10` | 按需心跳秒（仅在存在活跃 TCP 流或 UDP 会话时发送，完全空闲时静音释放；`0` 关闭） |
| `udpIdleTimeoutSec` | `60` | UDP 会话空闲超时秒 |
| `streamReceiveWindow` / `connReceiveWindow` | `0`（动态 BDP 自动） | `0` 或省略启用自动扩容（初始 `8 / 20 MiB`，客户端上限 `64 / 160 MiB`，服务端 `48 / 128 MiB`） |
| `maxIncomingStreams` | `2048` | 最大并发入站双向流数 |
| `strictAntiAmplification` | `false` | 是否强制保留 3× 首包放大限制（默认 `false`，认证通过即解除） |

> V1 专属字段（`mtu`、`bbrProfile`、`fec.profile`、`fec.dataShards`、`fec.parityShards`、`fec.flushMs`、`fec.smallThreshold`、`fec.firstPktDup`）及 V1 枚举值（`bbr`、`auto-bandwidth`、`dynamic-brutal`、`fixed`、`eco`、`balanced`、`extreme`）仅属于独立的 `qfast`（V1，`qfastSettings`），在 `qfastv2Settings` 中不接受。

---

## 5. 统一分享 URI 格式（`qfastv2://`）

```text
# 极简默认（aegis-128l + zero-retx + BBRv3-QFast + 原生滑动窗 FEC + DPLPMTUD 1200..1452）：
qfastv2://<urlenc-psk>@<host>:<port>#备注

# 高带宽倾向：
qfastv2://<urlenc-psk>@<host>:<port>?priority=bandwidth#备注

# 手动高级调优示例：
qfastv2://<urlenc-psk>@<host>:<port>?cipher=aes-128-gcm&cc=brutal&up=50&down=200&loss_comp=1&fec=auto&fec_max=40&max_mtu=1360&rw=120#备注
```

> `qfast://` 仅解析为独立的 V1 协议（`qfast`），`qfastv2://` 仅解析为 V2 协议（`qfastv2`），两端与面板严格隔离，绝不混用或回退。

| 参数 | 含义 | 默认（导出时省略） | 示例 |
| --- | --- | --- | --- |
| userinfo | URL 编码后的 `psk` | 必填 | `my%20pass` |
| `cipher` | 加密套件 | `aegis-128l` | `aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305` |
| `priority` | 单旋钮优化倾向 | `zero-retx` | `bandwidth` |
| `cc` | 拥塞控制 | `auto` | `brutal` / `reno` |
| `up` / `down` | 上下行限速 / Brutal 目标速率 (Mbps) | `0`（不限速） | `50` / `200` |
| `loss_comp` | Brutal 丢包补偿 | `0` | `1` |
| `fec` | 原生滑动窗 FEC 模式 | `auto` | `off` |
| `fec_max` | 最大 FEC 冗余上限 (%) | `0`（按倾向默认） | `40` |
| `max_mtu` | DPLPMTUD 最大 QUIC 载荷上限 (`1200..1452`) | `1452` | `1360` |
| `rw` | 防重放窗口秒（`0` 关闭时间戳） | `300` | `120` / `0` |
| `keepalive` | 按需心跳秒（`0` 关闭） | `10` | `15` / `0` |
| `idle` | 连接空闲超时秒 | `30` | `60` |
| `udp_idle` | UDP 会话空闲超时秒 | `60` | `120` |
| `swin` | 单流接收窗口 MiB | `0`（动态 BDP） | `32` |
| `cwin` | 连接接收窗口 MiB | `0`（动态 BDP） | `64` |

客户端枚举统一保留值 **`EConfigType = 902`**（`v2rayNG`：`EConfigType.QFASTV2(902, "qfastv2://")`；`v2rayN`：`EConfigType.QFastV2 = 902`，强制 `ECoreType.Xray`；原 V1 保持 `901` 不变）。
