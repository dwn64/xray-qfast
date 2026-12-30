#!/usr/bin/env bash
# 从 vendored 源码 third_party/Xray-core 构建 Xray（含 qfast 协议）到 dist/。
#
# 产物:
#   dist/xray-qfast-linux-amd64
#   dist/xray-qfast-linux-arm64
#   dist/xray-qfast-windows-amd64.exe
#   dist/xray-qfast-windows-arm64.exe
#
# 环境变量:
#   VERSION/TAG           版本号（默认取 git describe）
#   XRAY_TARGETS          GOOS/GOARCH 列表，默认 "linux/amd64 linux/arm64 windows/amd64 windows/arm64"
#   TEST_PKGS             测试包列表（空格分隔）
#   SKIP_TESTS=1          跳过 go test
#   SKIP_BUILD_ALL=1      跳过 go build ./...
set -euo pipefail

# shellcheck source=scripts/lib.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

XRAY_DIR="$ROOT/third_party/Xray-core"
XRAY_TARGETS="${XRAY_TARGETS:-linux/amd64 linux/arm64 windows/amd64 windows/arm64}"
SKIP_TESTS="${SKIP_TESTS:-0}"
SKIP_BUILD_ALL="${SKIP_BUILD_ALL:-0}"

main() {
    require_cmd go
    [ -f "$XRAY_DIR/go.mod" ] || die "缺少 vendored Xray-core: $XRAY_DIR（见 docs/upstream.lock）"
    ensure_dir "$DIST"

    log "Xray-core 构建版本: $(tag_name)（$(git_sha)），stamp=$(build_stamp)"

    cd "$XRAY_DIR"

    if [ "$SKIP_BUILD_ALL" != "1" ]; then
        log "go build ./..."
        go build ./...
    fi

    if [ "$SKIP_TESTS" != "1" ]; then
        local -a pkgs=()
        if [ -n "${TEST_PKGS:-}" ]; then
            # shellcheck disable=SC2206
            pkgs=(${TEST_PKGS})
        else
            pkgs=(./transport/internet ./main/ ./infra/conf/... ./app/dns/fakedns/...)
            if [ -d "$XRAY_DIR/internal/quicpsk" ]; then
                pkgs+=(./internal/quicpsk/...)
            fi
            if [ -d "$XRAY_DIR/transport/internet/qfast" ]; then
                pkgs+=(./transport/internet/qfast/...)
            fi
            if [ -d "$XRAY_DIR/transport/internet/qfastv2" ]; then
                pkgs+=(./transport/internet/qfastv2/...)
            fi
            if [ -d "$XRAY_DIR/proxy/qfast" ]; then
                pkgs+=(./proxy/qfast/...)
            fi
            if [ -d "$XRAY_DIR/proxy/qfastv2" ]; then
                pkgs+=(./proxy/qfastv2/...)
            fi
            if [ -d "$XRAY_DIR/proxy/tun" ]; then
                pkgs+=(./proxy/tun/...)
            fi
        fi
        log "go test -count=1 ${pkgs[*]}"
        go test -count=1 "${pkgs[@]}"
    fi

    local target goos goarch name
    local -a ldflags
    local stamp
    stamp="$(build_stamp)"
    for target in $XRAY_TARGETS; do
        goos="${target%%/*}"
        goarch="${target##*/}"
        [ "$goos" != "$target" ] && [ -n "$goos" ] && [ -n "$goarch" ] ||
            die "XRAY_TARGETS 格式错误: '$target'（应为 GOOS/GOARCH）"
        name="xray-qfast-${goos}-${goarch}"
        if [ "$goos" = "windows" ]; then
            name="${name}.exe"
        fi
        log "构建 dist/$name (GOOS=$goos GOARCH=$goarch CGO_ENABLED=0)"
        ldflags=(
            -s -w -buildid=
            -X "github.com/xtls/xray-core/core.build=$stamp"
        )
        CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build \
            -trimpath -buildvcs=false \
            -gcflags=all=-l=4 \
            -ldflags "${ldflags[*]}" \
            -o "$DIST/$name" ./main
        [ -s "$DIST/$name" ] || die "构建失败，产物为空: $DIST/$name"
    done

    if [ -x "$DIST/xray-qfast-linux-amd64" ]; then
        log "冒烟测试: dist/xray-qfast-linux-amd64 version"
        "$DIST/xray-qfast-linux-amd64" version 2>&1 | head -n 2 >&2 || warn "xray version 运行失败"
    fi

    log "产物:"
    local f
    for f in "$DIST"/xray-qfast-linux-* "$DIST"/xray-qfast-windows-*; do
        [ -f "$f" ] || continue
        printf '    %-40s %s\n' "$(basename -- "$f")" "$(size_of "$f")" >&2
    done
}

main "$@"
