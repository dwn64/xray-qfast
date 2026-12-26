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
#   XUI_TARGETS         目标列表，默认 "linux/amd64"（若已安装 aarch64-linux-gnu-gcc 可设为 "linux/amd64 linux/arm64"）
#   SKIP_FRONTEND=1     跳过 frontend 构建（仅在 internal/web/dist 已存在时可用）
#   SKIP_TESTS=1        跳过 3x-ui 单元测试
#   BUILD_DEPS=1        缺少对应平台 xray 二进制时自动先执行 scripts/build-xray.sh
set -euo pipefail

# shellcheck source=scripts/lib.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

XUI_DIR="$ROOT/third_party/3x-ui"
XUI_TARGETS="${XUI_TARGETS:-linux/amd64}"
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

resolve_cc() {
    local goarch="$1"
    local host_arch
    host_arch="$(go env GOARCH)"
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
        *)
            die "不支持的 3x-ui 目标架构: $goarch"
            ;;
    esac
}

package_target() {
    local goos="$1" goarch="$2"
    local cc_bin
    cc_bin="$(resolve_cc "$goarch")"

    local xray_bin="$DIST/xray-qfast-${goos}-${goarch}"
    if [ ! -f "$xray_bin" ] && [ "$BUILD_DEPS" = "1" ]; then
        log "BUILD_DEPS=1：先构建 $goos/$goarch xray"
        XRAY_TARGETS="${goos}/${goarch}" SKIP_TESTS=1 "$ROOT/scripts/build-xray.sh"
    fi

    local stage="$WORK/3x-ui-${goos}-${goarch}/x-ui"
    rm -rf -- "$WORK/3x-ui-${goos}-${goarch}"
    ensure_dir "$stage/bin"

    local ver
    ver="$(version)"
    log "编译 3x-ui (${goos}/${goarch}, version=${ver}, CGO_ENABLED=1, CC=${cc_bin})"
    (
        cd "$XUI_DIR"
        CGO_ENABLED=1 GOOS="$goos" GOARCH="$goarch" CC="$cc_bin" \
            go build -trimpath -buildvcs=false \
            -ldflags="-s -w -buildid= -X github.com/mhsanaei/3x-ui/v3/internal/config.buildVersion=${ver}" \
            -o "$stage/x-ui" .
    )
    [ -s "$stage/x-ui" ] || die "3x-ui 编译失败"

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
    ensure_dir "$DIST" "$WORK"

    log "3x-ui 构建版本: $(tag_name)（$(git_sha)）"
    build_frontend

    if [ "$SKIP_TESTS" != "1" ]; then
        log "运行 3x-ui Go 单元测试（核心与 QFast）"
        (
            cd "$XUI_DIR"
            go test -count=1 ./internal/database/model/... ./internal/nftforward/... ./internal/sub/... ./internal/xray/... ./internal/web/service/...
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
