#!/usr/bin/env bash
# 构建 Android 产物：xray-qfast-libv2ray.aar（gomobile bind）+ xray-qfast APK。
#
# 产物:
#   dist/xray-qfast-libv2ray.aar
#   dist/xray-qfast_<ver>-fdroid_<abi>.apk
set -euo pipefail

# shellcheck source=scripts/lib.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

LIB_DIR="$ROOT/third_party/AndroidLibXrayLite"
NG_ROOT="$ROOT/third_party/v2rayNG"
NG_DIR="$NG_ROOT/V2rayNG"

VARIANT="${VARIANT:-release}"
ANDROID_API="${ANDROID_API:-24}"
GOMOBILE_TARGETS="${GOMOBILE_TARGETS:-android/arm64,android/arm,android/amd64,android/386}"
ABI_FILTERS="${ABI_FILTERS:-arm64-v8a;armeabi-v7a;x86_64;x86}"
UNIVERSAL="${UNIVERSAL:-0}"
ANDROIDLIB_NDK_VERSION="${ANDROIDLIB_NDK_VERSION:-29.0.14206865}"
V2RAYNG_NDK_VERSION="${V2RAYNG_NDK_VERSION:-30.0.16248370}"
ANDROID_API_LEVEL_MIN=24
SKIP_AAR="${SKIP_AAR:-0}"
SKIP_GEO="${SKIP_GEO:-0}"
HEVTUN="${HEVTUN:-auto}"
ALLOW_UNSIGNED="${ALLOW_UNSIGNED:-0}"

export V2RAYNG_NDK_VERSION

SDK=""
KEYSTORE_TMP=""
GRADLE_INIT=""
GRADLE_BAK=""
GRADLE_FILE=""

cleanup() {
    local rc=$?
    trap - EXIT
    if [ -n "$KEYSTORE_TMP" ] && [ -f "$KEYSTORE_TMP" ]; then
        rm -f -- "$KEYSTORE_TMP"
    fi
    if [ -n "$GRADLE_BAK" ] && [ -f "$GRADLE_BAK" ]; then
        mv -f -- "$GRADLE_BAK" "$GRADLE_FILE"
    fi
    exit "$rc"
}
trap cleanup EXIT

setup_android_env() {
    SDK="$(android_home)"
    export ANDROID_HOME="$SDK"
    export ANDROID_SDK_ROOT="$SDK"
    log "Android SDK: $SDK"
    require_cmd go java
    add_go_bin_to_path
    [ -n "${JAVA_HOME:-}" ] || warn "JAVA_HOME 未设置，使用 PATH 中的 java（需要 JDK 21）"
    [ "$ANDROID_API" -ge "$ANDROID_API_LEVEL_MIN" ] || die "ANDROID_API 不能小于 $ANDROID_API_LEVEL_MIN"
    ensure_dir "$DIST" "$WORK"
}

ensure_xray_replace() {
    local gomod="$LIB_DIR/go.mod"
    [ -f "$gomod" ] || die "缺少 vendored AndroidLibXrayLite: $LIB_DIR"
    if grep -qE '^replace +github\.com/xtls/xray-core +=>' "$gomod"; then
        local cur
        cur="$(grep -E '^replace +github\.com/xtls/xray-core +=>' "$gomod" | head -n1 | sed 's/.*=> *//')"
        if [ "$cur" != "../Xray-core" ]; then
            warn "AndroidLibXrayLite 的 xray-core replace 指向 '$cur'，改为 vendored ../Xray-core"
            ( cd "$LIB_DIR" && go mod edit -replace "github.com/xtls/xray-core=../Xray-core" )
        fi
    else
        log "为 AndroidLibXrayLite 添加 replace github.com/xtls/xray-core => ../Xray-core"
        ( cd "$LIB_DIR" && go mod edit -replace "github.com/xtls/xray-core=../Xray-core" )
    fi
}

build_aar() {
    local ndk="$SDK/ndk/$ANDROIDLIB_NDK_VERSION"
    [ -d "$ndk" ] || die "缺少 NDK $ANDROIDLIB_NDK_VERSION（见 docs/BUILD.md）"

    require_cmd gomobile
    local out="$DIST/xray-qfast-libv2ray.aar"

    log "gomobile bind 目标: $GOMOBILE_TARGETS（androidapi $ANDROID_API）"
    ( cd "$LIB_DIR"
      export ANDROID_NDK_HOME="$ndk"
      export NDK_HOME="$ndk"
      if [ ! -d "$(go env GOPATH)/pkg/gomobile" ]; then
          log "首次使用 gomobile，执行 gomobile init"
          gomobile init || warn "gomobile init 失败（继续尝试 bind）"
      fi
      gomobile bind \
          -target="$GOMOBILE_TARGETS" \
          -androidapi "$ANDROID_API" \
          -trimpath \
          -ldflags='-s -w -buildid= -checklinkname=0' \
          -o "$out" ./
    )
    [ -s "$out" ] || die "gomobile bind 未产出 AAR: $out"
    log "AAR 产物: $out（$(size_of "$out")）"
}

use_existing_aar() {
    local out="$DIST/xray-qfast-libv2ray.aar"
    if [ -s "$out" ]; then
        log "复用已有 AAR: $out（$(size_of "$out")）"
        return 0
    fi
    if [ -s "$NG_DIR/app/libs/libv2ray.aar" ]; then
        cp -f -- "$NG_DIR/app/libs/libv2ray.aar" "$out"
        log "复用 app/libs/libv2ray.aar → $out（$(size_of "$out")）"
        return 0
    fi
    die "SKIP_AAR=1 但找不到已有 AAR（dist/xray-qfast-libv2ray.aar 或 app/libs/libv2ray.aar）"
}

hevtun_submodules_ok() {
    local d sub
    for sub in lwip yaml hev-task-system; do
        d="$NG_ROOT/hev-socks5-tunnel/third-part/$sub"
        [ -d "$d" ] || return 1
        [ -n "$(ls -A -- "$d" 2>/dev/null)" ] || return 1
    done
    return 0
}

build_hevtun() {
    if [ "$HEVTUN" = "0" ]; then
        log "HEVTUN=0，跳过 hev-socks5-tunnel 原生库"
        return 0
    fi
    [ -f "$NG_ROOT/compile-hevtun.sh" ] || {
        [ "$HEVTUN" = "1" ] && die "缺少 $NG_ROOT/compile-hevtun.sh"
        warn "缺少 compile-hevtun.sh，跳过 hev 原生库"
        return 0
    }
    local ndk="$SDK/ndk/$V2RAYNG_NDK_VERSION"
    if [ ! -d "$ndk" ]; then
        [ "$HEVTUN" = "1" ] && die "缺少 NDK $V2RAYNG_NDK_VERSION（HEVTUN=1 需要）"
        warn "缺少 NDK $V2RAYNG_NDK_VERSION，跳过 hev-socks5-tunnel 原生库"
        return 0
    fi
    if ! hevtun_submodules_ok; then
        [ "$HEVTUN" = "1" ] && die "hev-socks5-tunnel 的 third-part 子模块为空"
        warn "hev-socks5-tunnel 三方子模块未随快照提供，跳过 hev 原生库"
        return 0
    fi

    local stage="$WORK/v2rayng-native"
    rm -rf -- "$stage"
    ensure_dir "$stage"
    cp -f -- "$NG_ROOT/compile-hevtun.sh" "$stage/compile-hevtun.sh"
    ln -sfn "$NG_ROOT/hev-socks5-tunnel" "$stage/hev-socks5-tunnel"

    log "编译 hev-socks5-tunnel 原生库（NDK $V2RAYNG_NDK_VERSION）"
    if ! ( cd "$stage" && NDK_HOME="$ndk" bash ./compile-hevtun.sh >/dev/null ); then
        [ "$HEVTUN" = "1" ] && die "compile-hevtun.sh 失败"
        warn "compile-hevtun.sh 失败，继续构建不含 hev 原生库的 APK"
        return 0
    fi
    [ -d "$stage/libs" ] || die "compile-hevtun.sh 未产出 $stage/libs"
    ensure_dir "$NG_DIR/app/libs"
    cp -r -- "$stage/libs/." "$NG_DIR/app/libs/"
    log "hev 原生库已放入 app/libs（$(find "$stage/libs" -name '*.so' | wc -l) 个 .so）"
}

prepare_gradle_project() {
    ensure_dir "$NG_DIR/app/libs"
    cp -f -- "$DIST/xray-qfast-libv2ray.aar" "$NG_DIR/app/libs/libv2ray.aar"
    log "AAR 已拷入 app/libs/libv2ray.aar"

    printf 'sdk.dir=%s\n' "$SDK" >"$NG_DIR/local.properties"
    chmod +x "$NG_DIR/gradlew" 2>/dev/null || true

    ensure_dir "$WORK/android"
    GRADLE_INIT="$WORK/android/ndk-init.gradle"
    cat >"$GRADLE_INIT" <<'EOF'
allprojects { p ->
    p.plugins.withId('com.android.application') {
        def ext = p.extensions.findByName('android')
        if (ext != null && ext.hasProperty('ndkVersion')) {
            ext.ndkVersion = System.getenv('V2RAYNG_NDK_VERSION') ?: '30.0.16248370'
        }
    }
}
EOF

    GRADLE_FILE="$NG_DIR/app/build.gradle.kts"
    if [ "${PATCH_NDK_VERSION:-0}" = "1" ] && [ -f "$GRADLE_FILE" ] &&
        ! grep -qE '^[[:space:]]*ndkVersion[[:space:]]*=' "$GRADLE_FILE"; then
        GRADLE_BAK="$WORK/android/build.gradle.kts.bak"
        cp -f -- "$GRADLE_FILE" "$GRADLE_BAK"
        perl -0pi -e "s/^([[:space:]]*compileSdk[[:space:]]*=[[:space:]]*[0-9]+\n)/\$1\n    ndkVersion = \"$V2RAYNG_NDK_VERSION\"\n/m" "$GRADLE_FILE"
        grep -qE "ndkVersion = \"$V2RAYNG_NDK_VERSION\"" "$GRADLE_FILE" ||
            die "无法在 app/build.gradle.kts 注入 ndkVersion"
    fi
}

setup_signing() {
    [ "$VARIANT" = "release" ] || return 0

    if [ -z "${ANDROID_KEYSTORE_BASE64:-}" ] || [ -z "${ANDROID_KEYSTORE_PASSWORD:-}" ] ||
        [ -z "${ANDROID_KEY_ALIAS:-}" ] || [ -z "${ANDROID_KEY_PASSWORD:-}" ]; then
        if [ "$ALLOW_UNSIGNED" = "1" ]; then
            warn "release 缺少签名 secrets，继续构建（APK 未签名）"
            return 0
        fi
        die "release 需要签名 secrets：ANDROID_KEYSTORE_BASE64 / ANDROID_KEYSTORE_PASSWORD / ANDROID_KEY_ALIAS / ANDROID_KEY_PASSWORD（见 docs/BUILD.md）"
    fi

    ensure_dir "$WORK/signing"
    KEYSTORE_TMP="$WORK/signing/release-$(date +%s).jks"
    if ! printf '%s' "$ANDROID_KEYSTORE_BASE64" | tr -d '\n' |
        (base64 --decode 2>/dev/null || base64 -D) >"$KEYSTORE_TMP"; then
        rm -f -- "$KEYSTORE_TMP"
        KEYSTORE_TMP=""
        die "无法解码 ANDROID_KEYSTORE_BASE64"
    fi
    chmod 600 "$KEYSTORE_TMP"
    [ -s "$KEYSTORE_TMP" ] || die "解码后的 keystore 为空"
    export ANDROID_KEYSTORE_FILE="$KEYSTORE_TMP"
    log "已解码 release keystore（$(size_of "$KEYSTORE_TMP")）"
}

run_gradle() {
    local task
    case "$VARIANT" in
        release) task="assembleFdroidRelease" ;;
        debug) task="assembleFdroidDebug" ;;
        *) die "VARIANT 只能是 release 或 debug（当前: $VARIANT）" ;;
    esac

    local ver
    ver="$(version)"

    local -a args=("$task" "--no-daemon" "-I" "$GRADLE_INIT")
    args+=("-PqfastVersionName=$ver")
    if [ "$UNIVERSAL" != "1" ] && [ -n "$ABI_FILTERS" ]; then
        args+=("-PABI_FILTERS=$ABI_FILTERS")
    fi
    if [ "$VARIANT" = "release" ] && [ -n "$KEYSTORE_TMP" ]; then
        args+=(
            -Pandroid.injected.signing.store.file="$KEYSTORE_TMP"
            -Pandroid.injected.signing.store.password="$ANDROID_KEYSTORE_PASSWORD"
            -Pandroid.injected.signing.key.alias="$ANDROID_KEY_ALIAS"
            -Pandroid.injected.signing.key.password="$ANDROID_KEY_PASSWORD"
        )
    fi

    log "gradle $task（versionName=$ver, ABI=$ABI_FILTERS）"
    ( cd "$NG_DIR" && ./gradlew "${args[@]}" )
}

collect_apks() {
    local apk_dir
    case "$VARIANT" in
        release) apk_dir="$NG_DIR/app/build/outputs/apk/fdroid/release" ;;
        debug) apk_dir="$NG_DIR/app/build/outputs/apk/fdroid/debug" ;;
    esac
    [ -d "$apk_dir" ] || die "找不到 APK 输出目录: $apk_dir"

    local -a apks=()
    shopt -s nullglob
    apks=("$apk_dir"/*.apk)
    shopt -u nullglob
    [ "${#apks[@]}" -gt 0 ] || die "gradle 没有产出 APK: $apk_dir"

    local apk
    for apk in "${apks[@]}"; do
        cp -f -- "$apk" "$DIST/$(basename -- "$apk")"
    done

    local apksigner sig_out
    apksigner="$(find "$SDK/build-tools" -maxdepth 2 -type f -name apksigner 2>/dev/null | sort -V | tail -n1)"
    if [ "$VARIANT" = "release" ] && [ -n "$apksigner" ] && [ -x "$apksigner" ]; then
        apk="${apks[0]}"
        log "apksigner verify: $(basename -- "$apk")"
        if ! sig_out="$("$apksigner" verify --print-certs "$apk" 2>&1)"; then
            printf '%s\n' "$sig_out" | head -n 8 >&2
            if [ "$ALLOW_UNSIGNED" = "1" ]; then
                warn "APK 未通过 apksigner 校验（ALLOW_UNSIGNED=1 时允许）"
            else
                die "APK 未通过 apksigner 校验"
            fi
        else
            printf '%s\n' "$sig_out" | head -n 5 >&2
        fi
    fi

    log "APK 产物:"
    local f
    for apk in "${apks[@]}"; do
        f="$DIST/$(basename -- "$apk")"
        printf '    %-46s %s\n' "$(basename -- "$f")" "$(size_of "$f")" >&2
    done
}

main() {
    setup_android_env
    ensure_xray_replace

    if [ "$SKIP_AAR" = "1" ]; then
        use_existing_aar
    else
        build_aar
    fi

    if [ "$SKIP_GEO" != "1" ]; then
        log "获取 geo 数据（v2rayNG assets）"
        "$ROOT/scripts/fetch-geo.sh" "$NG_DIR/app/src/main/assets"
    fi

    build_hevtun
    prepare_gradle_project
    setup_signing
    run_gradle
    collect_apks

    log "Android 构建完成：AAR + APK 在 $DIST"
}

main "$@"
