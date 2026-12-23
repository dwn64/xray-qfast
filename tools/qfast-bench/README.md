# `qfast-bench` — 按单变量划分的 QFast 内核 `netem` 基准套件

通过临时隔离的 Linux `ip netns` + `veth` + `tc netem`（真实 `UDP_SEGMENT` GSO / `sendmmsg` / `recvmmsg` / `gemodel` 突发丢包 / `nft` 静默黑洞）测试 `xray-qfast` 的 `qfast` 协议。

- **严格控制变量**：每个 `--suite` 只扫一个维度，其余参数固定，避免组合爆炸。
- **任意按需二维切片**：任何 `--suite` 都可叠加 `--rate`、`--rtt`、`--loss`、`--buf-ms`、`--modes`、`--cipher` 覆盖固定基线。
- **零侵入宿主机**：每次运行均在独立临时 `netns` 中执行，退出自动按 `ip netns pids` 清理进程与命名空间，**绝不改动**宿主机网卡、网桥、`sysctl` 或线上服务；且每条用例前 `tc qdisc del` 重置内核丢包计数（不累计）。

---

## 1. 测试套件分类（14 个单变量维度 + `smoke`）

| 套件 (`--suite`) | 变化变量（唯一扫频轴） | 默认固定基线 | 默认扫频值 |
| --- | --- | --- | --- |
| `smoke` | 4 项快速回归冒烟 | 混合典型值 | `5M/100ms/2%`、`200M/120ms/5%`、`1G/20ms/35ms buf`、`500M GE burst=3` |
| `rtt` | **延迟 RTT**（ms，20ms 步进） | `rate=500M`, `loss=0%`, `buf=150ms` | `10 20 40 60 80 100 120 140 160 180 200 220 240 250` |
| `bw` | **下行带宽**（Mbps） | `rtt=80ms`, `loss=0%`, `buf=180ms` | `2 5 10 20 50 100 200 500 1000 2000` |
| `bw-ul` | **上行带宽**（Mbps） | `rtt=40ms`, `loss=0%`, `buf=180ms` | `5 15 50 100 300 500 1000` |
| `loss` | **随机丢包率**（i.i.d. %） | `rate=200M`, `rtt=120ms`, `buf=180ms` | `0 0.3 0.5 1 2 3 5 8 10 15 20` |
| `burst` | **突发连丢长度**（GE `meanBurst`） | `rate=500M`, `rtt=120ms`, 稳态 `loss=5%` | `1 2 3 4 6`（自动反推 `netem gemodel p r`） |
| `jitter` | **单向抖动 / 乱序**（±ms） | `rate=200M`, `rtt=120ms`, `loss=0%` | `0 5 10 20 35 50` |
| `buffer` | **路由器队列缓冲深度**（ms） | `rate=1000M`, `rtt=20ms`, `loss=0%` | `0(硬 Policer) 10 20 35 60 120 250` |
| `step` | **运行期带宽跳变**（`t=3s`） | `rtt=80ms`, `loss=0%`, `buf=180ms` | `50:200 100:500 100:800 300:80 800:150` |
| `asym` | **窄上行 ACK 通道**（Mbps） | `dl=1000M`, `rtt=40ms`, `loss=0%` | `5 10 15 30 100` |
| `duplex` | **全双工双向并发**（`DL:UL` Mbps） | `rtt=60ms`, `loss=0%`, `buf=180ms` | `200:50 500:100 500:500` |
| `compete` | **真实 TCP CUBIC 竞争流数** | `rate=300M`, `rtt=100ms`, `buf=200ms` | `1 2 4` |
| `mtu` | **中间跳 MTU / 静默半黑洞** | `rate=300M`, `rtt=40ms`, 端 `MTU=1500` | `1500 1400 1320 1280 blackhole:1280` |
| `cache` | **跨重启 0-RTT 热缓存** | `rate=500M`, `rtt=120ms`, `dur=3s` | `ipv4 ipv6`（冷连 vs 重启后热连） |
| `max` | **无上限裸机吞吐 / 算法对比** | `rtt=2ms`, `streams=6` | `--ciphers`（默认 `aegis-128l`） |

---

## 2. 常用命令示例

```bash
# 查看所有套件与默认参数
./tools/qfast-bench/bench.sh --list

# 预览将执行的用例（不实际跑）
./tools/qfast-bench/bench.sh -s rtt --rate 300 --loss 3 --dry-run

# 1) 固定 500M 干净链路，只扫 RTT（10..250ms 每 20ms）
sudo ./tools/qfast-bench/bench.sh -b ./xray-qfast -s rtt

# 2) 固定 300M + 3% 丢包，只扫 RTT
sudo ./tools/qfast-bench/bench.sh -b ./xray-qfast -s rtt --rate 300 --loss 3

# 3) 固定 120ms RTT，只扫下行带宽（2M..2G）
sudo ./tools/qfast-bench/bench.sh -b ./xray-qfast -s bw --rtt 120

# 4) 固定 500M / 80ms，只扫丢包率，并同时对比 bbr / fec-off
sudo ./tools/qfast-bench/bench.sh -b ./xray-qfast -s loss --rate 500 --rtt 80 \
  --modes "zero-retx bandwidth bbr fec-off"

# 5) 组合多套测试并导出 CSV
sudo ./tools/qfast-bench/bench.sh -b ./xray-qfast -s burst,buffer,mtu --csv /tmp/qfast.csv

# 6) 自定义子集扫频（只测 100M/500M/1G 与 20/80/160ms）
sudo ./tools/qfast-bench/bench.sh -b ./xray-qfast -s rtt --rtts "20 80 160" --rate 1000

# 7) 对比不同 AEAD 加密套件裸机吞吐上限
sudo ./tools/qfast-bench/bench.sh -b ./xray-qfast -s max \
  --ciphers "aegis-128l aes-128-gcm aes-256-gcm chacha20-poly1305"
```

## 3. 在无 Go 环境的远端 Linux 宿主机（如 PVE）上运行

```bash
# 本地静态编译 pump（和 xray-qfast 一起拷过去即可）
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" \
  -o /tmp/pump ./tools/qfast-bench/pump.go

# 上传到远端临时目录执行，用完直接删除该目录：
scp /tmp/pump ./xray-qfast ./tools/qfast-bench/bench.sh root@<host>:/tmp/qfbench/
ssh root@<host> 'chmod +x /tmp/qfbench/* && /tmp/qfbench/bench.sh -b /tmp/qfbench/xray-qfast -s smoke && rm -rf /tmp/qfbench'
```

依赖：`ip`、`tc`（含 `sch_netem`、`act_police`）、`python3`；`mtu` 套件的 `blackhole:*` 需 `nft` 或 `iptables`。
