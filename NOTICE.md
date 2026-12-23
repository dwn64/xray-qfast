# NOTICE

本仓库是 `xray-qfast`（自用 Xray-core + 3x-ui + v2rayN / v2rayNG 一体化仓库）：将 Xray-core、3x-ui、v2rayNG、v2rayN、AndroidLibXrayLite 的源码快照整合在同一仓库中，并内置独立高性能 UDP 代理协议 **`qfast`**（冷启动 0-RTT PSK + 自适应系统码 FEC + 线速耦合动态 Brutal/BBR）。

## 上游来源

`third_party/` 下的项目均按 `docs/upstream.lock` 中的 commit 拉取源码快照，保留其原始目录结构与许可证文件。构建脚本直接编译快照，不临时 clone 上游。

| 目录 | 上游 | commit | 许可证 |
| --- | --- | --- | --- |
| `third_party/Xray-core` | https://github.com/XTLS/Xray-core | `676eaf66f8f05d4d558ee7a74b4736623d3feeb9` (`v26.11.9`) | MPL-2.0 |
| `third_party/3x-ui` | https://github.com/MHSanaei/3x-ui | `1f3de90838ca39a4194cbace3133afa79b79afc7` | GPL-3.0 |
| `third_party/AndroidLibXrayLite` | https://github.com/2dust/AndroidLibXrayLite | `00cddceb64d03d36f872528a10138a11906456ff` (`v26.12.2`) | GPL-3.0 |
| `third_party/v2rayNG` | https://github.com/2dust/v2rayNG | `57907cf354d9769200ed4717b4430d605abe0952` (`2.3.15`) | GPL-3.0 |
| `third_party/v2rayN` | https://github.com/2dust/v2rayN | `57f17d5939e88c8e643ab49b90869d637765e75a` | GPL-3.0 |
| `third_party/Xray-core/internal/quicpsk` | https://github.com/apernet/quic-go | `v0.61.1-0.20260806010916-184d081eef3e`（裁剪重命名，专供 `qfast`） | MIT |
| `github.com/klauspost/reedsolomon` | https://github.com/klauspost/reedsolomon | `v1.14.2`（系统码 FEC 编解码） | MIT |

嵌套子模块源码同样保留在上游快照路径内，许可证随各自目录：

- `third_party/v2rayNG/hev-socks5-tunnel`：`c5584fe`（`2.19.3`），含 `src/core`、`third-part/lwip`、`third-part/yaml`、`third-part/hev-task-system`。
- `third_party/v2rayN/v2rayN/GlobalHotKeys`：`162d401`。

## 二进制依赖

- Geo 数据（`geoip.dat`、`geosite.dat`、`geoip-only-cn-private.dat`）在构建时从 [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) 下载，不提交进源码仓库。
- Windows TUN 驱动封装 `third_party/v2rayNG/hev-socks5-tunnel/third-part/wintun/bin/wintun.dll` 为 WireGuard LLC 官方签名发布的 Wintun `0.14.1`（x86_64，SHA-256 `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`），许可证见 `third_party/v2rayNG/hev-socks5-tunnel/third-part/wintun/LICENSE.txt`，随 `xray-qfast-win-x64.zip` 打包至 `bin/xray/wintun.dll`。
- Android 发布包使用仓库 Secrets 中的 release keystore 签名。
