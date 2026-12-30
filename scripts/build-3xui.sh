#!/usr/bin/env bash
# 构建 vendored 3x-ui（已打补丁支持 qfast 协议与 dwn64/xray-qfast GitHub Releases）
# 并打包为可直接用于 install.sh / update.sh 的 tar.gz：
#
# 产物:
#   dist/xray-qfast-3x-ui-linux-amd64.tar.gz
#   dist/xray-qfast-3x-ui-linux-arm64.tar.gz（需对应交叉编译器或本机 arm64）
#
# 环境变量:
#   VERSION/TAG         版本号（默认取 git describe）
#   XUI_TARGETS         目标列表，默认 "linux/amd64"（支持 "linux/amd64 linux/arm64"）
#   XUI_STATIC=1        默认 1：使用 musl 工具链静态链接（兼容 Alpine/musl 与各版本 glibc Linux）
#   XUI_CC_AMD64        可选：覆盖 linux/amd64 用的 C 编译器
#   XUI_CC_ARM64        可选：覆盖 linux/arm64 用的 C 编译器
#   XUI_TOOLCHAIN_DIR   Bootlin musl 工具链缓存目录（默认 work/toolchains）
#   SKIP_FRONTEND=1     跳过 frontend 构建（仅在 internal/web/dist 已存在时可用）
#   SKIP_TESTS=1        跳过 3x-ui 单元测试
#   BUILD_DEPS=1        缺少对应平台 xray 二进制时自动先执行 scripts/build-xray.sh
set -euo pipefail

# shellcheck source=scripts/lib.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

XUI_DIR="$ROOT/third_party/3x-ui"
XUI_TARGETS="${XUI_TARGETS:-linux/amd64}"
XUI_STATIC="${XUI_STATIC:-1}"
XUI_TOOLCHAIN_DIR="${XUI_TOOLCHAIN_DIR:-$WORK/toolchains}"
SKIP_FRONTEND="${SKIP_FRONTEND:-0}"
SKIP_TESTS="${SKIP_TESTS:-0}"
BUILD_DEPS="${BUILD_DEPS:-0}"

build_frontend() {
    if [ "$SKIP_FRONTEND" = "1" ]; then
        if [ -d "$XUI_DIR/internal/web/dist" ] && [ -n "$(ls -A "$XUI_DIR/internal/web/dist" 2>/dev/null)" ]; then
            log "SKIP_FRONTEND=1：复用已有 internal/web/dist"
            return 0
        fi
        die "SKIP_FRONTEND=1 但 $XUI_DIR/internal/web/dist 为空"
    fi
    require_cmd node npm
    log "构建 3x-ui 前端 (frontend -> internal/web/dist)"
    (
        cd "$XUI_DIR/frontend"
        if [ ! -d node_modules ]; then
            npm ci --no-audit --no-fund
        fi
        npm run build
    )
}

is_musl_host() {
    (ldd --version 2>&1 || true) | grep -qi 'musl'
}

find_cached_bootlin_cc() {
    local bootlin_arch="$1"
    [ -d "$XUI_TOOLCHAIN_DIR" ] || return 1
    local tc_dir cc
    tc_dir="$(find "$XUI_TOOLCHAIN_DIR" -maxdepth 1 -mindepth 1 -type d -name "${bootlin_arch}--musl--stable-*" 2>/dev/null | sort -r | head -n 1 || true)"
    [ -n "$tc_dir" ] || return 1
    cc="$(find "$tc_dir/bin" -maxdepth 1 -type f -name '*-gcc.br_real' -perm -111 2>/dev/null | head -n 1 || true)"
    [ -n "$cc" ] || cc="$(find "$tc_dir/bin" -maxdepth 1 -type f -name '*-gcc' -perm -111 2>/dev/null | head -n 1 || true)"
    [ -n "$cc" ] || return 1
    printf '%s' "$cc"
}

fetch_bootlin_musl_cc() {
    local bootlin_arch="$1"
    local cached
    if cached="$(find_cached_bootlin_cc "$bootlin_arch")"; then
        printf '%s' "$cached"
        return 0
    fi

    if [ "$(uname -s)" != "Linux" ] || [ "$(uname -m)" != "x86_64" ]; then
        die "自动下载 Bootlin musl 工具链仅支持 Linux x86_64 宿主机；请安装 musl 交叉编译器并通过 XUI_CC_AMD64/XUI_CC_ARM64 指定"
    fi

    require_cmd curl tar xz
    ensure_dir "$XUI_TOOLCHAIN_DIR"

    local base_url="https://toolchains.bootlin.com/downloads/releases/toolchains/${bootlin_arch}/tarballs/"
    log "查询 Bootlin musl 工具链 (${bootlin_arch})"
    local tarball
    tarball="$(curl -fsSL --retry 5 --retry-delay 3 --connect-timeout 15 --max-time 60 "$base_url" | grep -oE "${bootlin_arch}--musl--stable-[^\"]+\.tar\.xz" | sort -r | head -n 1 || true)"
    [ -n "$tarball" ] || die "未能从 Bootlin 解析 ${bootlin_arch} musl 工具链"

    local tc_name="${tarball%.tar.xz}"
    local target_dir="$XUI_TOOLCHAIN_DIR/$tc_name"
    if [ ! -d "$target_dir" ]; then
        local tmp_dir
        tmp_dir="$(mktemp -d "$XUI_TOOLCHAIN_DIR/.tmp-${bootlin_arch}.XXXXXX")"
        # shellcheck disable=SC2064
        trap "rm -rf -- '$tmp_dir'" RETURN
        log "下载 Bootlin musl 工具链: ${tarball}"
        curl -fL --retry 5 --retry-delay 3 --connect-timeout 15 -o "$tmp_dir/$tarball" "${base_url}${tarball}"
        tar -xJf "$tmp_dir/$tarball" -C "$tmp_dir"
        local extracted
        extracted="$(find "$tmp_dir" -maxdepth 1 -mindepth 1 -type d -name "${bootlin_arch}--musl--stable-*" | head -n 1 || true)"
        [ -n "$extracted" ] || die "解压 Bootlin musl 工具链失败: $tarball"
        mv -f -- "$extracted" "$target_dir"
        rm -rf -- "$tmp_dir"
        trap - RETURN
    fi

    find_cached_bootlin_cc "$bootlin_arch" || die "Bootlin 工具链中未找到 musl gcc: $target_dir"
}

resolve_cc() {
    local goarch="$1"
    local host_arch
    host_arch="$(go env GOARCH)"

    case "$goarch" in
        amd64)
            if [ -n "${XUI_CC_AMD64:-}" ]; then
                printf '%s' "$XUI_CC_AMD64"
                return 0
            fi
            ;;
        arm64)
            if [ -n "${XUI_CC_ARM64:-}" ]; then
                printf '%s' "$XUI_CC_ARM64"
                return 0
            fi
            ;;
        *)
            die "不支持的 3x-ui 目标架构: $goarch"
            ;;
    esac

    if [ "$XUI_STATIC" = "1" ]; then
        local bootlin_arch musl_cross
        case "$goarch" in
            amd64)
                bootlin_arch="x86-64"
                musl_cross="x86_64-linux-musl-gcc"
                ;;
            arm64)
                bootlin_arch="aarch64"
                musl_cross="aarch64-linux-musl-gcc"
                ;;
        esac

        if [ "$goarch" = "$host_arch" ] && is_musl_host && command -v gcc >/dev/null 2>&1; then
            command -v gcc
            return 0
        fi
        if command -v "$musl_cross" >/dev/null 2>&1; then
            command -v "$musl_cross"
            return 0
        fi
        if [ "$goarch" = "$host_arch" ] && command -v musl-gcc >/dev/null 2>&1; then
            command -v musl-gcc
            return 0
        fi
        fetch_bootlin_musl_cc "$bootlin_arch"
        return 0
    fi

    if [ "$goarch" = "$host_arch" ]; then
        printf '%s' "${CC:-gcc}"
        return 0
    fi
    case "$goarch" in
        arm64)
            if command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
                printf 'aarch64-linux-gnu-gcc'
                return 0
            fi
            die "交叉编译 linux/arm64 3x-ui (CGO sqlite3) 需要 aarch64-linux-gnu-gcc"
            ;;
        amd64)
            if command -v x86_64-linux-gnu-gcc >/dev/null 2>&1; then
                printf 'x86_64-linux-gnu-gcc'
                return 0
            fi
            die "交叉编译 linux/amd64 3x-ui (CGO sqlite3) 需要 x86_64-linux-gnu-gcc"
            ;;
    esac
}

verify_static_binary() {
    local bin="$1"
    if command -v readelf >/dev/null 2>&1; then
        if readelf -l "$bin" 2>/dev/null | grep -qE '^[[:space:]]+(INTERP|DYNAMIC)[[:space:]]'; then
            readelf -l "$bin" >&2 || true
            die "3x-ui 二进制不是完全静态链接，无法在 Alpine/musl 运行: $bin"
        fi
    fi
    if command -v file >/dev/null 2>&1; then
        local info
        info="$(file "$bin")"
        log "ELF 检查: $info"
        case "$info" in
            *"dynamically linked"*)
                die "3x-ui 二进制为动态链接，无法在 Alpine/musl 运行: $info"
                ;;
        esac
    fi
}

package_target() {
    local goos="$1" goarch="$2"
    local cc_bin cc_dir
    cc_bin="$(resolve_cc "$goarch")"
    cc_dir="$(dirname -- "$cc_bin")"

    local xray_bin="$DIST/xray-qfast-${goos}-${goarch}"
    if [ ! -f "$xray_bin" ] && [ "$BUILD_DEPS" = "1" ]; then
        log "BUILD_DEPS=1：先构建 $goos/$goarch xray"
        XRAY_TARGETS="${goos}/${goarch}" SKIP_TESTS=1 "$ROOT/scripts/build-xray.sh"
    fi

    local stage="$WORK/3x-ui-${goos}-${goarch}/x-ui"
    rm -rf -- "$WORK/3x-ui-${goos}-${goarch}"
    ensure_dir "$stage/bin"

    local ver ldflags cgo_cflags
    ver="$(version)"
    ldflags="-s -w -buildid= -X github.com/mhsanaei/3x-ui/v3/internal/config.buildVersion=${ver}"
    cgo_cflags="${CGO_CFLAGS:-}"
    if [ "$XUI_STATIC" = "1" ]; then
        ldflags="${ldflags} -linkmode external -extldflags '-static'"
        cgo_cflags="-D_LARGEFILE64_SOURCE${cgo_cflags:+ $cgo_cflags}"
    fi

    log "编译 3x-ui (${goos}/${goarch}, version=${ver}, static=${XUI_STATIC}, CGO_ENABLED=1, CC=${cc_bin})"
    (
        cd "$XUI_DIR"
        if [ -d "$cc_dir" ]; then
            export PATH="${cc_dir}:$PATH"
        fi
        CGO_ENABLED=1 CGO_CFLAGS="$cgo_cflags" GOOS="$goos" GOARCH="$goarch" CC="$cc_bin" \
            go build -trimpath -buildvcs=false \
            -ldflags="$ldflags" \
            -o "$stage/x-ui" .
    )
    [ -s "$stage/x-ui" ] || die "3x-ui 编译失败"
    if [ "$XUI_STATIC" = "1" ]; then
        verify_static_binary "$stage/x-ui"
    fi

    cp -f -- "$XUI_DIR/x-ui.sh" "$stage/x-ui.sh"
    chmod 0755 "$stage/x-ui.sh"
    for svc in x-ui.service.debian x-ui.service.rhel x-ui.service.arch x-ui.rc; do
        if [ -f "$XUI_DIR/$svc" ]; then
            cp -f -- "$XUI_DIR/$svc" "$stage/$svc"
        fi
    done

    if [ -f "$xray_bin" ]; then
        cp -f -- "$xray_bin" "$stage/bin/xray-${goos}-${goarch}"
        chmod 0755 "$stage/bin/xray-${goos}-${goarch}"
        log "已内置 QFast 核心: x-ui/bin/xray-${goos}-${goarch}"
    else
        warn "未找到 $xray_bin（可先执行 make xray 或设置 BUILD_DEPS=1），压缩包内不含内置 xray"
    fi

    if [ -d "$WORK/geo-cache" ]; then
        for dat in geoip.dat geosite.dat; do
            if [ -f "$WORK/geo-cache/$dat" ]; then
                cp -f -- "$WORK/geo-cache/$dat" "$stage/bin/$dat"
            fi
        done
    fi

    local out="$DIST/xray-qfast-3x-ui-${goos}-${goarch}.tar.gz"
    rm -f -- "$out"
    tar -C "$WORK/3x-ui-${goos}-${goarch}" -czf "$out" x-ui
    [ -s "$out" ] || die "打包失败: $out"
    log "已生成: $(basename -- "$out")（$(size_of "$out")）"
}

main() {
    require_cmd go tar
    [ -f "$XUI_DIR/go.mod" ] || die "缺少 vendored 3x-ui: $XUI_DIR"
    ensure_dir "$DIST"
    ensure_dir "$WORK"

    log "3x-ui 构建版本: $(tag_name)（$(git_sha)）"
    build_frontend

    if [ "$SKIP_TESTS" != "1" ]; then
        log "运行 3x-ui Go 单元测试（核心与 QFast）"
        (
            cd "$XUI_DIR"
            go test -count=1 ./internal/database/model/... ./internal/nftforward/... ./internal/sub/... ./internal/util/link/... ./internal/xray/... ./internal/web/service/...
        )
    fi

    local target goos goarch
    for target in $XUI_TARGETS; do
        goos="${target%%/*}"
        goarch="${target##*/}"
        [ "$goos" = "linux" ] && [ -n "$goarch" ] || die "XUI_TARGETS 格式错误: $target"
        package_target "$goos" "$goarch"
    done
}

main "$@"
