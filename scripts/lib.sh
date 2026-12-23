#!/usr/bin/env bash
# xray-qfast 构建脚本的公共函数。被 scripts/*.sh source，不要直接执行。
# shellcheck shell=bash

set -euo pipefail

# 仓库根目录（scripts/ 的上一级），由 BASH_SOURCE 推导，不依赖调用者 cwd。
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

# 产物目录，默认 <repo>/dist；CI 与本地一致。
DIST="${DIST:-$ROOT/dist}"

# 中间产物目录（gitignored），存放 geo 缓存、签名 keystore 等临时文件。
WORK="${WORK:-$ROOT/work}"

log() { printf '==> %s\n' "$*" >&2; }
warn() { printf '[warn] %s\n' "$*" >&2; }
die() {
    printf '[error] %s\n' "$*" >&2
    exit 1
}

# require_cmd <cmd>...：缺命令时一次性报全，避免“跑到一半才失败”。
require_cmd() {
    local missing=() c
    for c in "$@"; do
        command -v "$c" >/dev/null 2>&1 || missing+=("$c")
    done
    if [ "${#missing[@]}" -ne 0 ]; then
        die "缺少必需命令: ${missing[*]}（请先安装或加入 PATH，见 docs/BUILD.md）"
    fi
}

ensure_dir() { mkdir -p -- "$1"; }

# git_sha：短 commit（7 位）。仓库不是 git 树时返回 unknown，不报错。
git_sha() {
    git -C "$ROOT" rev-parse --short=7 HEAD 2>/dev/null || printf 'unknown'
}

# git_tag：最近一个 tag（带 v 前缀），没有 tag 时返回 v0.0.0。
git_tag() {
    local tag
    tag="$(git -C "$ROOT" describe --tags --abbrev=0 2>/dev/null || true)"
    [ -n "$tag" ] || tag="v0.0.0"
    printf '%s' "$tag"
}

# tag_name：发布用 tag，带 v 前缀。优先级 TAG > VERSION > git describe。
tag_name() {
    local t="${TAG:-${VERSION:-$(git_tag)}}"
    t="${t#v}"
    [ -n "$t" ] || die "无法确定版本：请设置 VERSION=vX.Y.Z 或先打 tag"
    printf 'v%s' "$t"
}

# version：去 v 的版本号，v1.0.0 -> 1.0.0（给 Android versionName / .NET Version 用）。
version() {
    local v
    v="$(tag_name)"
    printf '%s' "${v#v}"
}

# build_stamp：写进 xray 的 core.build，形如 xray-qfast-v1.0.0-1a2b3c4。
build_stamp() {
    printf 'xray-qfast-%s-%s' "$(tag_name)" "$(git_sha)"
}

# size_of <file>：人类可读大小（无文件时输出 -）。
size_of() {
    if [ -f "$1" ]; then
        du -h -- "$1" | cut -f1
    else
        printf '-'
    fi
}

# add_go_bin_to_path：把 $(go env GOPATH)/bin 放进 PATH（gomobile 装在这里）。
add_go_bin_to_path() {
    local gopath bin
    gopath="$(go env GOPATH 2>/dev/null || true)"
    [ -n "$gopath" ] || return 0
    bin="$gopath/bin"
    case ":$PATH:" in
        *":$bin:"*) ;;
        *)
            PATH="$bin:$PATH"
            export PATH
            ;;
    esac
}

# android_home：优先 ANDROID_HOME / ANDROID_SDK_ROOT，否则 /opt/android-sdk。
android_home() {
    local sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
    [ -n "$sdk" ] || sdk="/opt/android-sdk"
    [ -d "$sdk" ] || die "未找到 Android SDK：请设置 ANDROID_HOME（当前值: $sdk）"
    printf '%s' "$sdk"
}

# find_dotnet：输出可用的 dotnet 路径（含 /root/.dotnet 这类未进 PATH 的安装）。
find_dotnet() {
    if command -v dotnet >/dev/null 2>&1; then
        command -v dotnet
        return 0
    fi
    local d
    for d in "${DOTNET_ROOT:-}" /root/.dotnet "$HOME/.dotnet" /usr/share/dotnet /usr/lib/dotnet; do
        [ -n "$d" ] || continue
        if [ -x "$d/dotnet" ]; then
            printf '%s/dotnet' "$d"
            return 0
        fi
    done
    return 1
}
