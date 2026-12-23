#!/usr/bin/env bash
# 下载 Xray geo 数据（geoip.dat / geosite.dat / geoip-only-cn-private.dat）。
#
# 用法:
#   scripts/fetch-geo.sh [目标目录...]
#
# 不给目标目录时，默认写入：
#   third_party/v2rayNG/V2rayNG/app/src/main/assets   （v2rayNG 打包内置）
#   dist/geo                                          （v2rayN 打包复用）
#
# 环境变量:
#   GEO_CACHE        下载缓存目录，默认 <repo>/work/geo-cache；已缓存则跳过下载
#   GEO_SOURCE_DIR   离线模式：从该目录复制三个 dat（不联网），便于内网/断网构建
#   FORCE=1          忽略缓存，强制重新下载
#
# 幂等：文件已存在且大小正常时不重复下载/覆盖。
set -euo pipefail

# shellcheck source=scripts/lib.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

GEO_FILES=(geoip.dat geosite.dat geoip-only-cn-private.dat)
RULES_BASE="https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download"
CN_PRIVATE_URL="https://github.com/Loyalsoldier/geoip/releases/latest/download/geoip-only-cn-private.dat"
MIN_BYTES=4096

CACHE_DIR="${GEO_CACHE:-$WORK/geo-cache}"
SOURCE_DIR="${GEO_SOURCE_DIR:-}"
FORCE="${FORCE:-0}"

# 默认目标：v2rayNG assets + dist/geo（v2rayN 打包时从这里再拷贝）。
DEFAULT_DESTS=(
    "$ROOT/third_party/v2rayNG/V2rayNG/app/src/main/assets"
    "$DIST/geo"
)

valid_dat() {
    local f="$1"
    [ -f "$f" ] || return 1
    local size
    size="$(wc -c <"$f" | tr -d ' ')"
    [ "$size" -ge "$MIN_BYTES" ] || return 1
    # GitHub 偶尔会返回 HTML 错误页（200），dat 是 protobuf 二进制，首字节不是 '<'。
    [ "$(head -c 1 -- "$f")" != "<" ] || return 1
    return 0
}

download() {
    local file="$1" url="$2" out="$3"
    log "下载 $file"
    if ! curl --fail --location --silent --show-error \
        --retry 3 --retry-delay 2 \
        --output "$out" "$url"; then
        return 1
    fi
    valid_dat "$out"
}

fetch_cn_private() {
    local out="$1"

    # 首选直接下载 release 资产；失败再试 gh（私有 token 下更稳，避免 404 重定向差异）。
    if download geoip-only-cn-private.dat "$CN_PRIVATE_URL" "$out"; then
        return 0
    fi

    if command -v gh >/dev/null 2>&1; then
        log "curl 失败，改用 gh 下载 geoip-only-cn-private.dat"
        local tag
        tag="$(gh api repos/Loyalsoldier/geoip/releases/latest --jq .tag_name 2>/dev/null || true)"
        if [ -n "$tag" ] && gh release download "$tag" -R Loyalsoldier/geoip \
            -p geoip-only-cn-private.dat -O "$out" --clobber >/dev/null 2>&1; then
            valid_dat "$out"
            return 0
        fi
    fi

    return 1
}

fetch_file() {
    local file="$1"
    local dest="$CACHE_DIR/$file"

    if [ "$FORCE" != "1" ] && valid_dat "$dest"; then
        log "复用缓存 $file"
        return 0
    fi

    if [ -n "$SOURCE_DIR" ]; then
        log "从 GEO_SOURCE_DIR 复制 $file"
        [ -f "$SOURCE_DIR/$file" ] || die "GEO_SOURCE_DIR=$SOURCE_DIR 里没有 $file"
        cp -f -- "$SOURCE_DIR/$file" "$dest.tmp"
        mv -f -- "$dest.tmp" "$dest"
        valid_dat "$dest" || die "GEO_SOURCE_DIR 里的 $file 无效（过小或不是 dat）"
        return 0
    fi

    case "$file" in
        geoip-only-cn-private.dat)
            fetch_cn_private "$dest.tmp" || {
                rm -f -- "$dest.tmp"
                die "下载 geoip-only-cn-private.dat 失败：可设置 GEO_SOURCE_DIR 指向本地已有 dat 的目录"
            }
            ;;
        *)
            download "$file" "$RULES_BASE/$file" "$dest.tmp" || {
                rm -f -- "$dest.tmp"
                die "下载 $file 失败：可设置 GEO_SOURCE_DIR 指向本地已有 dat 的目录"
            }
            ;;
    esac
    mv -f -- "$dest.tmp" "$dest"
}

main() {
    ensure_dir "$CACHE_DIR"

    local dests=() dest
    if [ "$#" -gt 0 ]; then
        dests=("$@")
    else
        dests=("${DEFAULT_DESTS[@]}")
    fi

    if [ -z "$SOURCE_DIR" ] && [ "$FORCE" != "1" ] && [ "${#dests[@]}" -eq "${#DEFAULT_DESTS[@]}" ]; then
        # 全部目标都已有有效文件时直接返回（离线也可用）。
        local all_ok=1
        for dest in "${dests[@]}"; do
            local f
            for f in "${GEO_FILES[@]}"; do
                valid_dat "$dest/$f" || all_ok=0
            done
        done
        if [ "$all_ok" = "1" ]; then
            log "geo 数据已就绪，跳过下载"
            return 0
        fi
    fi

    require_cmd curl
    local file
    for file in "${GEO_FILES[@]}"; do
        fetch_file "$file"
    done

    for dest in "${dests[@]}"; do
        ensure_dir "$dest"
        for file in "${GEO_FILES[@]}"; do
            if cmp -s -- "$CACHE_DIR/$file" "$dest/$file"; then
                continue
            fi
            cp -f -- "$CACHE_DIR/$file" "$dest/$file.tmp"
            mv -f -- "$dest/$file.tmp" "$dest/$file"
        done
        log "已写入 $dest"
    done

    local f
    for f in "${GEO_FILES[@]}"; do
        printf '    %-28s %s\n' "$f" "$(size_of "$CACHE_DIR/$f")" >&2
    done
}

main "$@"
