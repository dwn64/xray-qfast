#!/usr/bin/env bash
# 打包 Windows 客户端 v2rayN（含 Xray + Wintun 0.14.1 + geo 数据）为 zip。
#
# 产物:
#   dist/xray-qfast-win-x64.zip
#     ├── xray-qfast.exe
#     └── bin/
#         ├── xray/xray.exe
#         ├── xray/wintun.dll
#         └── geoip.dat / geosite.dat / geoip-only-cn-private.dat
#
# 环境变量:
#   VERSION/TAG      版本号（默认 git describe），写入 .NET AssemblyVersion
#   DOTNET           dotnet 可执行文件路径（默认自动探测）
#   XRAY_EXE         覆盖 xray Windows 二进制路径（默认 dist/xray-qfast-windows-amd64.exe）
#   WINTUN_DLL       覆盖 Wintun x64 DLL 路径（默认 vendored Wintun 0.14.1）
#   BUILD_DEPS=1     缺少 xray 时先调用 scripts/build-xray.sh
#   SKIP_TESTS=1     跳过 ServiceLib.Tests 单元测试
#   SKIP_GEO=1       跳过 geo dat 下载
set -euo pipefail

# shellcheck source=scripts/lib.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

VN_ROOT="$ROOT/third_party/v2rayN"
VN_PROJECT="$VN_ROOT/v2rayN/v2rayN.Desktop/v2rayN.Desktop.csproj"
VN_TEST_PROJECT="$VN_ROOT/v2rayN/ServiceLib.Tests/ServiceLib.Tests.csproj"
VN_SOLUTION="$VN_ROOT/v2rayN"

STAGE="$WORK/v2rayn-publish"
ZIP_NAME="xray-qfast-win-x64.zip"
ZIP="$DIST/$ZIP_NAME"

BUILD_DEPS="${BUILD_DEPS:-0}"
CALLER_SKIP_TESTS="${SKIP_TESTS:-}"
SKIP_TESTS="${SKIP_TESTS:-0}"
SKIP_GEO="${SKIP_GEO:-0}"

WINTUN_DEFAULT="$ROOT/third_party/v2rayNG/hev-socks5-tunnel/third-part/wintun/bin/amd64/wintun.dll"
WINTUN_DEFAULT_SHA256="e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"

require_windows_asset() {
    local var="$1" default="$2" label="$3"
    local hint="${4:-先运行 'make xray' 或设置 BUILD_DEPS=1}"
    local value
    value="${!var:-}"
    if [ -z "$value" ] && [ -f "$default" ]; then
        value="$default"
    fi
    [ -n "$value" ] && [ -f "$value" ] || die "缺少 $label（期望 ${value:-$default}）；$hint"
    printf '%s' "$value"
}

verify_wintun_dll() {
    local dll="$1"
    [ -s "$dll" ] || die "Wintun DLL 为空: $dll"
    local size
    size="$(wc -c <"$dll" | tr -d '[:space:]')"
    [ "${size:-0}" -ge 256 ] || die "Wintun DLL 文件过小（${size:-0} 字节）: $dll"

    local mz pe_ptr_hex b0 b1 b2 b3 pe_off pe_hdr sig machine char_hi
    mz="$(od -An -tx1 -N2 -- "$dll" | tr -d ' \n')"
    [ "$mz" = "4d5a" ] || die "Wintun DLL 不是有效的 PE 二进制: $dll"

    pe_ptr_hex="$(od -An -tx1 -j60 -N4 -- "$dll" | tr -d ' \n')"
    [ "${#pe_ptr_hex}" -eq 8 ] || die "无法读取 Wintun DLL 的 e_lfanew 偏移: $dll"
    b0="${pe_ptr_hex:0:2}"
    b1="${pe_ptr_hex:2:2}"
    b2="${pe_ptr_hex:4:2}"
    b3="${pe_ptr_hex:6:2}"
    pe_off=$(( 16#$b0 + (16#$b1 << 8) + (16#$b2 << 16) + (16#$b3 << 24) ))
    [ "$pe_off" -ge 64 ] && [ $((pe_off + 24)) -le "$size" ] ||
        die "Wintun DLL 的 PE 头偏移越界: $dll"

    pe_hdr="$(od -An -tx1 -j"$pe_off" -N24 -- "$dll" | tr -d ' \n')"
    [ "${#pe_hdr}" -eq 48 ] || die "无法读取 Wintun DLL 的 COFF 头: $dll"
    sig="${pe_hdr:0:8}"
    [ "$sig" = "50450000" ] || die "Wintun DLL 缺少 PE\\0\\0 签名: $dll"

    machine="${pe_hdr:10:2}${pe_hdr:8:2}"
    [ "$machine" = "8664" ] ||
        die "Wintun DLL 架构不匹配（COFF Machine=0x$machine，需要 0x8664）: $dll"

    char_hi=$(( 16#${pe_hdr:46:2} ))
    [ $((char_hi & 16#20)) -ne 0 ] ||
        die "指定的 Wintun 文件不是 DLL: $dll"

    if [ -f "$WINTUN_DEFAULT" ] && [ "$dll" -ef "$WINTUN_DEFAULT" ] && command -v sha256sum >/dev/null 2>&1; then
        local actual
        actual="$(sha256sum -- "$dll" | awk '{print $1}')"
        [ "$actual" = "$WINTUN_DEFAULT_SHA256" ] ||
            die "vendored wintun.dll SHA-256 不匹配（实际 $actual，期望 $WINTUN_DEFAULT_SHA256）"
    fi
}

ensure_deps() {
    if [ "$BUILD_DEPS" != "1" ]; then
        return 0
    fi
    if [ ! -f "$DIST/xray-qfast-windows-amd64.exe" ]; then
        log "BUILD_DEPS=1：先构建 Windows xray"
        XRAY_TARGETS="windows/amd64" SKIP_TESTS="${CALLER_SKIP_TESTS:-1}" "$ROOT/scripts/build-xray.sh"
    fi
}

find_zip() {
    if command -v zip >/dev/null 2>&1; then
        command -v zip
        return 0
    fi
    if command -v pwsh >/dev/null 2>&1; then
        command -v pwsh
        return 0
    fi
    die "缺少打包工具 zip（或 pwsh）：请安装 zip"
}

make_zip() {
    local packer="$1"
    local base
    base="$(basename -- "$ZIP")"
    rm -f -- "$ZIP"
    case "$(basename -- "$packer")" in
        zip)
            ( cd "$STAGE" && "$packer" -9 -q -r "$ZIP" . )
            ;;
        pwsh)
            ( cd "$STAGE" && "$packer" -NoProfile -Command \
                "Compress-Archive -Path * -DestinationPath '$(pwd)/$base' -Force" )
            ;;
        *)
            die "未知打包工具: $packer"
            ;;
    esac
    [ -s "$ZIP" ] || die "打包失败: $ZIP"
}

verify_zip() {
    local -a required=(
        "xray-qfast.exe"
        "bin/xray/xray.exe"
        "bin/xray/wintun.dll"
        "bin/geoip.dat"
        "bin/geosite.dat"
        "bin/geoip-only-cn-private.dat"
    )
    if ! command -v unzip >/dev/null 2>&1; then
        warn "未安装 unzip，跳过 zip 内容校验"
        return 0
    fi
    local listing
    listing="$(unzip -Z1 "$ZIP" 2>/dev/null || unzip -l "$ZIP")"
    local entry
    local have_missing=0
    for entry in "${required[@]}"; do
        if ! printf '%s\n' "$listing" | grep -qxF "$entry"; then
            warn "zip 缺少 $entry"
            have_missing=1
        fi
    done
    [ "$have_missing" = "0" ] || die "zip 内容不完整: $ZIP"
    if printf '%s\n' "$listing" | grep -qiE '\.(pdb|xml)$'; then
        die "zip 内仍有调试符号/文档（*.pdb/*.xml），请在打包前剔除: $ZIP"
    fi
    log "zip 内容校验通过（$(printf '%s\n' "$listing" | wc -l) 个条目）"
}

main() {
    [ -d "$VN_SOLUTION" ] || die "缺少 vendored v2rayN: $VN_SOLUTION（见 docs/upstream.lock）"
    [ -f "$VN_PROJECT" ] || die "缺少 v2rayN.Desktop 工程: $VN_PROJECT"
    [ -f "$VN_SOLUTION/GlobalHotKeys/src/GlobalHotKeys/GlobalHotKeys.csproj" ] ||
        die "缺少 vendored GlobalHotKeys 子模块源码: $VN_SOLUTION/GlobalHotKeys"

    local dotnet_bin dotnet_dir
    dotnet_bin="$(find_dotnet)" || die "未找到 dotnet（.NET SDK 10）：见 docs/BUILD.md"
    dotnet_dir="$(dirname -- "$dotnet_bin")"
    PATH="$dotnet_dir:$PATH"
    export PATH
    export DOTNET_ROOT="${DOTNET_ROOT:-$dotnet_dir}"
    export DOTNET_CLI_TELEMETRY_OPTOUT=1
    export DOTNET_NOLOGO=1
    log "dotnet: $dotnet_bin（$(cd "$VN_SOLUTION" && "$dotnet_bin" --version)）"

    ensure_dir "$DIST" "$WORK"
    ensure_deps

    local xray_exe wintun_dll
    xray_exe="$(require_windows_asset XRAY_EXE "$DIST/xray-qfast-windows-amd64.exe" "Windows xray 二进制")"
    wintun_dll="$(require_windows_asset WINTUN_DLL "$WINTUN_DEFAULT" "Wintun 0.14+ x64 DLL" "请确认 third_party/ 源码完整或通过 WINTUN_DLL 指定路径")"
    verify_wintun_dll "$wintun_dll"

    local ver
    ver="$(version)"
    log "xray-qfast (v2rayN) 版本: $ver（$(git_sha)）"

    if [ "$SKIP_TESTS" != "1" ] && [ -f "$VN_TEST_PROJECT" ]; then
        log "dotnet test ServiceLib.Tests（Release）"
        ( cd "$VN_ROOT" && "$dotnet_bin" test --project "$VN_TEST_PROJECT" -c Release ) ||
            die "ServiceLib.Tests 单元测试失败"
    fi

    rm -rf -- "$STAGE"
    ensure_dir "$STAGE"

    log "dotnet publish v2rayN.Desktop（win-x64 self-contained）"
    ( cd "$VN_SOLUTION" && "$dotnet_bin" publish "$VN_PROJECT" \
        -c Release -r win-x64 --self-contained true \
        -p:EnableWindowsTargeting=true \
        -p:PublishSingleFile=true \
        -p:EnableCompressionInSingleFile=true \
        -p:DebugType=none \
        -p:DebugSymbols=false \
        -p:Version="$ver" \
        -o "$STAGE" \
        --nologo ) ||
        die "dotnet publish 失败"

    find "$STAGE" -type f \( -name '*.pdb' -o -name '*.xml' \) -delete || true

    ensure_dir "$STAGE/bin/xray"
    cp -f -- "$xray_exe" "$STAGE/bin/xray/xray.exe"
    cp -f -- "$wintun_dll" "$STAGE/bin/xray/wintun.dll"
    log "已放入 bin/xray/{xray.exe,wintun.dll}（已剔除 *.pdb/*.xml）"

    if [ "$SKIP_GEO" != "1" ]; then
        log "获取 geo 数据（v2rayN bin/）"
        "$ROOT/scripts/fetch-geo.sh" "$STAGE/bin"
    fi

    local packer
    packer="$(find_zip)"
    log "打包 $(basename -- "$ZIP")"
    make_zip "$packer"
    verify_zip

    log "产物:"
    printf '    %-40s %s\n' "$ZIP_NAME" "$(size_of "$ZIP")" >&2
}

main "$@"
