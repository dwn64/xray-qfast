# xray-qfast

> 自用 **Xray-core + 3x-ui + v2rayN / v2rayNG** 一体化 Monorepo，统一构建产出 `xray-qfast` 命名的 Linux/Windows Xray 核心、定制 `3x-ui` 服务端面板、Android AAR/APK 与 Windows 桌面客户端，全部更新均直接对接本仓库 GitHub Releases。

本仓库内置两套完全独立、互不兼容的极速代理协议 **`qfast`（V1）** 与 **`qfastv2`（V2）**，**不破坏任何 Xray 原生协议**（VLESS、VMess、Trojan、Shadowsocks、WireGuard、原版 Hysteria2、MASQUE 等）：

- **`qfastv2`（推荐，新一代弱网极速协议）**：全链路 0-RTT PSK（独立 `qfast-*-v2` 密钥域）+ **原生 QUIC 内部双轨滑动窗口 GF(2⁸) FEC**（消除外层 FEC 与 QUIC 重传黑盒冲突，零重传护航）+ **BBRv3-QFast & Careful Resume** 极速冷/温启动 + TLV v2 前向兼容控制流 + DPLPMTUD（`1200..1452`），分享链接 `qfastv2://`。
- **`qfast`（V1，完整保留）**：全链路冷启动 0-RTT PSK（`qfast-*-v1` 密钥域）+ 外层连续自适应 FEC × 动态 Brutal/BBR + 静态外层 IP MTU，分享链接 `qfast://`。与 `qfastv2` 在线协议、密钥域、配置字段与分享链接上完全隔离、互不兼容。
- **内置定制 `3x-ui` 面板**：在 `third_party/3x-ui` 中直接打补丁同时支持 `qfast`（V1）与 `qfastv2`（V2）可视化配置、分享链接/订阅导出，并将面板与 Xray 核心升级源全部指向本仓库 GitHub Releases。
- **全端 GitHub Releases 自动更新**：Windows（`v2rayN`）、Android（`v2rayNG`）、Linux 服务端（`3x-ui` 面板及内置核心）均直接通过 `dwn64/xray-qfast` GitHub Releases 拉取更新，开箱即用。

### 文档索引

| 文档 | 说明 |
| --- | --- |
| [`docs/QFASTV2.md`](docs/QFASTV2.md) | **`qfastv2`（V2）完整契约**：原生 In-QUIC 双轨滑窗 FEC、BBRv3-QFast + Careful Resume、TLV v2、JSON Schema、`qfastv2://` |
| [`docs/QFAST.md`](docs/QFAST.md) | **`qfast`（V1）完整契约**：0-RTT 线协议、外层自适应 FEC × 动态 Brutal/BBR、JSON Schema、`qfast://` |
| [`docs/BUILD.md`](docs/BUILD.md) | 工具链、环境变量、本地/CI 构建、Android 签名、tag 发布与排障 |
| [`docs/upstream.lock`](docs/upstream.lock) | `third_party/` 上游 commit pin（Xray-core / 3x-ui / AndroidLibXrayLite / v2rayNG / v2rayN） |
| [`NOTICE.md`](NOTICE.md) | 上游来源、许可证与第三方依赖声明 |

> **使用提示**
>
> `qfast` 以极限传输性能为唯一目标，**不提供**流量伪装与抗检测能力；请仅在合法授权的网络范围内使用。

---

## 一、快速配置与分享链接

**服务端（`server.json`，支持 `qfastv2` 与 `qfast` 独立并存）**：

```json
{
  "log": { "loglevel": "warning" },
  "inbounds": [
    {
      "listen": "0.0.0.0",
      "port": 443,
      "protocol": "qfastv2",
      "settings": { "psk": "change-me-strong-password" },
      "streamSettings": {
        "network": "qfastv2",
        "security": "none",
        "qfastv2Settings": {
          "cipher": "aegis-128l"
        }
      }
    }
  ],
  "outbounds": [{ "protocol": "freedom" }]
}
```

**统一分享链接（`3x-ui` / `v2rayNG` / `v2rayN` 三端互通，V1 与 V2 各自独立）**：

```text
# QFAST V2 — 零重传优先（默认）
qfastv2://change-me-strong-password@your.server.ip:443#MyQFastV2
# QFAST V2 — 高带宽优先
qfastv2://change-me-strong-password@your.server.ip:443?priority=bandwidth#MyQFastV2-BW

# QFAST V1（保留原协议，与 V2 互不兼容）
qfast://change-me-strong-password@your.server.ip:443#MyQFastV1
```

---

## 二、服务端一键部署（定制 3x-ui）

可直接在 Linux VPS 上执行定制版 `3x-ui` 安装脚本（自动拉取本仓库带 `qfast` 的静态链接 `3x-ui` 与 `xray-qfast`）：

```bash
bash <(curl -Ls https://raw.githubusercontent.com/dwn64/xray-qfast/main/third_party/3x-ui/install.sh)
```

超纯净 Alpine Linux 默认未预装 `bash` 与 `curl`，先安装这两个前置依赖再执行即可（无需开启 `community` 源或安装 `gcompat`）：

```sh
apk add --no-cache bash curl && bash <(curl -Ls https://raw.githubusercontent.com/dwn64/xray-qfast/main/third_party/3x-ui/install.sh)
```

---

## 三、仓库布局

```text
README.md                                     本文件
NOTICE.md                                     上游来源、许可证与依赖
Makefile                                      顶层构建入口（make help）
docs/
  QFASTV2.md                                  qfastv2（V2）协议与多端 Schema/URI 契约
  QFAST.md                                    qfast（V1）协议与多端 Schema/URI 契约
  BUILD.md                                    构建、CI、签名与发布说明
  upstream.lock                               上游 commit pin
scripts/
  fetch-geo.sh                                下载 geoip/geosite/geoip-only-cn-private
  build-xray.sh                               编译 Xray（linux/windows amd64/arm64）
  build-3xui.sh                               编译打包定制 3x-ui（含 qfast 支持）
  build-android.sh                            gomobile AAR + v2rayNG APK
  build-v2rayn.sh                             v2rayN win-x64 自包含包 → zip
tools/
  qfast-bench/                                Linux netns/netem 单变量基准测试套件
  verify-release.sh                           发布资产校验脚本
third_party/
  Xray-core/                                  含 internal/quicpsk、transport/internet/{qfast,qfastv2}、proxy/{qfast,qfastv2}、TUN/DNS 优化
  3x-ui/                                      定制 3x-ui（同时支持 qfast 与 qfastv2 协议、分享链接与本仓库更新源）
  AndroidLibXrayLite/                         gomobile bind → libv2ray.aar
  v2rayNG/V2rayNG/                            Android 客户端（内置 qfast / qfastv2 与 GitHub Releases 更新检查）
  v2rayN/v2rayN/                              Windows 客户端（内置 qfast / qfastv2、Smart Split FakeDNS、GitHub Releases 自更新）
```

---

## 四、构建与测试

```bash
make geo                 # 下载 geoip / geosite 数据
make test                # 全量单测（Xray-core / AndroidLibXrayLite / 3x-ui / v2rayN）
make xray                # dist/xray-qfast-{linux,windows}-{amd64,arm64}
make 3xui                # dist/xray-qfast-3x-ui-linux-amd64.tar.gz
make android-debug       # AAR + 免签名 debug APK（本地验证）
make android             # 需要 ANDROID_KEYSTORE_* secrets，产出签名 release APK
make v2rayn              # 自动构建 Windows 核心并打包 dist/xray-qfast-win-x64.zip
make lint                # shellcheck + actionlint
make checksums           # 生成 dist/SHA256SUMS
```

---

## 五、Release 资产

| 资产 | 说明 |
| --- | --- |
| `xray-qfast-linux-amd64` / `arm64` | Linux 静态 Xray 核心（含 `qfast`） |
| `xray-qfast-windows-amd64.exe` / `arm64.exe` | Windows Xray 核心 |
| `xray-qfast-3x-ui-linux-amd64.tar.gz` / `arm64.tar.gz` | 定制 `3x-ui` 服务端面板包（内置 `qfast` 支持与对应架构 Xray 核心） |
| `xray-qfast-libv2ray.aar` | Android 核心库（4 ABI） |
| `xray-qfast_<ver>-fdroid_<abi>.apk` / `universal.apk` | Android 客户端（包名 `com.v2ray.ang.qfast.fdroid`） |
| `xray-qfast-win-x64.zip` | Windows 桌面客户端自包含包（主程序 `xray-qfast.exe`，内置 `bin/xray/xray.exe`、`wintun.dll`、geo） |
| `SHA256SUMS` | SHA-256 校验清单 |

---

## 六、许可证

- `third_party/Xray-core`：MPL-2.0
- `third_party/Xray-core/internal/quicpsk`、`github.com/klauspost/reedsolomon`：MIT
- `third_party/3x-ui`、`third_party/AndroidLibXrayLite`、`third_party/v2rayNG`、`third_party/v2rayN`：GPL-3.0
