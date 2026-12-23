# Repository Guidelines

## Upstream 升级规则（仅限正式 Tag）

升级本仓库 `third_party/` 下任何 vendored upstream（`Xray-core`、`AndroidLibXrayLite`、`3x-ui`、`v2rayNG`、`v2rayN`）时，必须严格遵守以下规则：

1. **仅允许升级到正式 Git Tag**
   - 每个上游的升级目标 commit **必须精确指向该上游仓库中已发布的正式稳定版 Git Tag**（annotated tag 需解引用 `^{}` 获取真实 commit SHA）。
   - 严禁拉取或合并 `main` / `master` 等默认分支上尚未打 tag 的提交（untagged HEAD / nightly commits）。
   - 默认排除包含 `alpha`、`beta`、`rc`、`pre`、`dev`、`nightly` 等标识的预发布 tag，以及标记为 `draft` / `prerelease` 的 GitHub Release（除非用户明确指定某个预发布 tag）。

2. **无新 Tag 的上游必须跳过，禁止降级**
   - 升级前先通过 `git ls-remote --tags` 或 GitHub Releases API 核对每个上游的最新正式 tag 及其精确 commit SHA。
   - 若某上游自 `docs/upstream.lock` 当前 pin 之后**没有新的正式 tag**，跳过该上游并保持现状，不得改拉默认分支 HEAD。
   - 若当前 `docs/upstream.lock` 记录的是历史上的分支提交且已超前于最新正式 tag（最新正式 tag 已是当前 pin 的祖先提交），同样跳过并保持现状，禁止降级，待上游发布更新的正式 tag 后再对齐升级。
   - 汇报升级计划与结果时，明确列出哪些上游升级到了哪个 tag、哪些上游因无新正式 tag 而跳过。

3. **嵌套子模块与外部依赖**
   - 嵌套子模块（如 `v2rayNG` 中的 `hev-socks5-tunnel`、`v2rayN` 中的 `GlobalHotKeys`）严格跟随父上游目标 tag 所锁定的 submodule gitlink commit；若确需单独升级子模块，同样仅限正式 tag。
   - Go / 第三方核心依赖（如 `github.com/klauspost/reedsolomon`）只升级到带正式语义化版本 tag 的发布版，不使用伪版本（pseudo-version）。
   - `third_party/Xray-core/internal/quicpsk` 保持独立隔离，不随 `Xray-core` 上游改动（见 `docs/QFAST.md`）。

4. **锁文件与文档同步**
   - `docs/upstream.lock` 记录目标 tag 对应的完整 40 位 commit SHA。
   - `NOTICE.md` 同时标明完整 commit SHA 与精确的正式 tag 名称（不再出现 `<tag>+` 或无 tag 标注）。
   - 升级后仍需保留全部 `qfast` / 无 `sing-box` 时 Xray 原生 TUN 兼容与防环路 / 自更新定制，并通过对应组件的构建与测试验证。
