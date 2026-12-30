# 构建与发布

本仓库的构建原则：**上游源码已 vendor 到 `third_party/`，构建时不 clone、不临时打补丁**，直接编译快照。`docs/upstream.lock` 记录各上游快照 commit。

- 顶层入口：`Makefile`（`make help` 查看全部目标）
- 脚本：`scripts/*.sh`（可单独执行，参数均走环境变量）
- CI / 发布：`.github/workflows/ci.yml`、`.github/workflows/release.yml`
- 产物目录：`dist/`（gitignored）；中间缓存：`work/`（gitignored）

---

## 1. 工具链

| 组件 | 版本 | 用途 |
| --- | --- | --- |
| Go | 1.27.x | Xray、3x-ui、AndroidLib、gomobile |
| Node.js / npm | 26+（见 `third_party/3x-ui/.nvmrc`） | 3x-ui 前端构建 (`third_party/3x-ui/frontend`) |
| musl 交叉工具链（Bootlin，自动下载缓存） | musl 1.2.x | 3x-ui CGO (`go-sqlite3`) 静态编译（兼容 Alpine/musl 与各 glibc 发行版） |
| JDK | Temurin 21 | Gradle / gomobile bind |
| Android SDK | cmdline-tools `14742923`、platform `android-37.0` / `android-37.1`、build-tools `37.0.0` | v2rayNG APK |
| Android NDK | `29.0.14206865`（AAR）、`30.0.16248370`（v2rayNG / hev） | 见各脚本默认值 |
| gomobile | `v0.0.0-20261117202452-47699113848a` | `gomobile bind` |
| .NET SDK | `10.0.1xx` | v2rayN（net10.0） |
| 其它 | `git`、`curl`、`zip`/`unzip`、`tar`、`shellcheck`、`actionlint` | 打包与 lint |

---

## 2. 本地构建

```bash
make geo           # 下载 geo 数据
make test          # 运行全量单元测试
make xray          # 构建 Linux/Windows Xray 核心
make 3xui          # 构建定制 3x-ui 面板（先运行 make xray 以内置核心）
make android-debug # 构建 AAR + debug APK（免签名）
make android       # 构建 AAR + 签名 release APK（需要 ANDROID_KEYSTORE_* Secrets）
make v2rayn        # 构建 Windows xray 并打包 xray-qfast-win-x64.zip
make checksums     # 生成 dist/SHA256SUMS
make verify        # 校验本地 dist/ 成品
```

单 ABI 快速迭代 Android：

```bash
VARIANT=debug GOMOBILE_TARGETS=android/arm64 ABI_FILTERS=arm64-v8a bash scripts/build-android.sh
```

同时构建 amd64 + arm64 的静态 musl `3x-ui`（在 Linux x86_64 上会自动下载并缓存 Bootlin musl 工具链到 `work/toolchains/`，也可通过 `XUI_CC_AMD64`/`XUI_CC_ARM64` 指定本地 musl 编译器）：

```bash
XUI_TARGETS="linux/amd64 linux/arm64" BUILD_DEPS=1 bash scripts/build-3xui.sh
```

---

## 3. GitHub Actions CI & Release

### 自动 CI（`.github/workflows/ci.yml`）

每次 `push` 到 `main`、提交 `pull_request` 或手动触发 `workflow_dispatch` 都会自动并行运行 5 个任务（已开启 Go / npm / Gradle / NuGet 依赖缓存，并上传 7 天有效期的构建产物）：

- **`lint`**：`shellcheck`、`3x-ui` 脚本语法检查、`actionlint`
- **`xray`**：4 平台 Xray 构建 + 单测 + `qfast` 配置冒烟
- **`xui`**：3x-ui 前端 `typecheck` / `lint` / `format:check` / `vitest` / `vite build` + Go 单测 + `linux/{amd64,arm64}` 打包
- **`android`**：`AndroidLibXrayLite` `-race` 单测 + `arm64-v8a` AAR/Debug APK + `v2rayNG` Kotlin 单测
- **`v2rayn`**：Windows Xray + 全量 `ServiceLib.Tests` + `xray-qfast-win-x64.zip` 打包

### 自动发布（`.github/workflows/release.yml`）

#### 可选 Secrets（用于正式签名 Android Release APK）

| Secret | 说明 |
| --- | --- |
| `ANDROID_KEYSTORE_BASE64` | release keystore (`.jks`) 的 base64 |
| `ANDROID_KEYSTORE_PASSWORD` | keystore 密码 |
| `ANDROID_KEY_ALIAS` | 密钥别名 |
| `ANDROID_KEY_PASSWORD` | 密钥密码 |

> 若尚未配置以上 4 个 Secrets，发布流程会自动回退产出 `debug` 签名 APK 并给出 warning，不会阻断发布。

#### 发布步骤

```bash
git tag v1.0.0
git push origin v1.0.0
```

`.github/workflows/release.yml` 会自动构建 `xray`（4 平台）、`3x-ui`（Linux `amd64`/`arm64`）、`android`（4 ABI + universal）、`v2rayn`（Windows x64），执行资产校验、生成 `SHA256SUMS` 并正式发布 GitHub Release；`v2rayN`、`v2rayNG` 与 `3x-ui` 均直接从该 Release 拉取更新。
