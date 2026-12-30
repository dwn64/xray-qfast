# Repository Guidelines

## Upstream 升级规则（仅限版本 Tag，接受 Pre-release）

升级本仓库 `third_party/` 下任何 vendored upstream（`Xray-core`、`AndroidLibXrayLite`、`3x-ui`、`v2rayNG`、`v2rayN`）时，必须严格遵守以下规则：

1. **仅允许升级到固定版本号 Git Tag（接受 Pre-release）**
   - 每个上游的升级目标 commit **必须精确指向该上游仓库中已发布的固定版本号 Git Tag**（annotated tag 需解引用 `^{}` 获取真实 commit SHA）。
   - **接受 Pre-release**：只要有对应的版本 tag（包括 GitHub Release 标记为 `prerelease` 的版本，如 `v2rayNG` `2.4.x`、`v2rayN` `8.0.x`，以及带 `alpha`、`beta`、`rc`、`pre` 等后缀的预发布版本号 tag），均可作为升级目标。
   - 严禁拉取或合并 `main` / `master` 等默认分支上尚未打 tag 的提交（untagged HEAD / nightly commits）；同时排除标记为 `draft` 的 GitHub Release，以及 `dev-latest`、`nightly`、`latest` 等会被持续覆盖移动的滚动标签（rolling tag）。

2. **无新版本 Tag 的上游必须跳过，禁止降级**
   - 升级前先通过 `git ls-remote --tags` 或 GitHub Releases API 核对每个上游的最新版本 tag（含 prerelease，排除滚动标签与 draft）及其精确 commit SHA。
   - 若某上游自 `docs/upstream.lock` 当前 pin 之后**没有新的版本 tag**，跳过该上游并保持现状，不得改拉默认分支 HEAD。
   - 若当前 `docs/upstream.lock` 记录的是历史上的分支提交且已超前于最新版本 tag（最新版本 tag 已是当前 pin 的祖先提交），同样跳过并保持现状，禁止降级，待上游发布更新的版本 tag 后再对齐升级。
   - 汇报升级计划与结果时，明确列出哪些上游升级到了哪个 tag（若为 prerelease 可一并注明）、哪些上游因无新版本 tag 而跳过。

3. **嵌套子模块与外部依赖**
   - 嵌套子模块（如 `v2rayNG` 中的 `hev-socks5-tunnel`、`v2rayN` 中的 `GlobalHotKeys`）严格跟随父上游目标 tag 所锁定的 submodule gitlink commit；若确需单独升级子模块，同样仅限固定版本号 tag（可接受 prerelease）。
   - Go / 第三方核心依赖（如 `github.com/klauspost/reedsolomon`）只升级到带语义化版本 tag 的发布版（可接受 prerelease 版本号 tag），不使用伪版本（pseudo-version）。
   - `third_party/Xray-core/internal/quicpsk` 保持独立隔离，不随 `Xray-core` 上游改动（见 `docs/QFAST.md`）。

4. **锁文件与文档同步**
   - `docs/upstream.lock` 记录目标 tag 对应的完整 40 位 commit SHA。
   - `NOTICE.md` 同时标明完整 commit SHA 与精确的 tag 名称（不再出现 `<tag>+` 或无 tag 标注）。
   - 升级后仍需保留全部 `qfast` / 无 `sing-box` 时 Xray 原生 TUN 兼容与防环路 / 自更新定制，并通过对应组件的构建与测试验证。
