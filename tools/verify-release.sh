#!/usr/bin/env bash
# verify-release.sh — 发布前/发布后验收 dist/ 里的成品。
#
# 用法：
#   tools/verify-release.sh                    # 校验本地 dist/
#   tools/verify-release.sh --release v1.0.0   # 下载并校验 GitHub Release 资产
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="local"
TAG=""
while [ $# -gt 0 ]; do
    case "$1" in
        --release) MODE="release"; TAG="${2:?--release needs a tag}"; shift 2 ;;
        --dir) DIST="${2:?--dir needs a path}"; shift 2 ;;
        -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

DIST="${DIST:-$ROOT/dist}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
if [ "$MODE" = "release" ]; then
    : "${TAG:?--release needs a tag}"
    DIST="$ROOT/dist-release-$TAG"
    rm -rf "$DIST"
    mkdir -p "$DIST"
    echo "== download release $TAG assets"
    gh release download "$TAG" -R dwn64/xray-qfast --dir "$DIST" --clobber
fi

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }
require() { [ -s "$DIST/$1" ] || fail "missing/empty $DIST/$1"; ok "asset $1 ($(du -h "$DIST/$1" | cut -f1))"; }

echo "== 1. release assets"
require xray-qfast-linux-amd64
require xray-qfast-linux-arm64
require xray-qfast-windows-amd64.exe
require xray-qfast-windows-arm64.exe
require xray-qfast-3x-ui-linux-amd64.tar.gz
require xray-qfast-libv2ray.aar
require xray-qfast-win-x64.zip
require SHA256SUMS
APKS=()
while IFS= read -r f; do APKS+=("$f"); done < <(find "$DIST" -maxdepth 1 -name 'xray-qfast_*-fdroid_*.apk' | sort)
[ "${#APKS[@]}" -ge 1 ] || fail "no v2rayNG APK in $DIST"
for f in "${APKS[@]}"; do ok "apk $(basename "$f") ($(du -h "$f" | cut -f1))"; done

echo "== 2. sha256"
(cd "$DIST" && sha256sum -c SHA256SUMS >/dev/null) || fail "SHA256SUMS check failed"
ok "SHA256SUMS"

echo "== 3. xray binary + qfast config test"
XRAY="$DIST/xray-qfast-linux-amd64"
chmod +x "$XRAY"
XRAY_VER_OUT="$("$XRAY" version)" || fail "xray version failed"
if [ -n "$TAG" ]; then
    printf '%s\n' "$XRAY_VER_OUT" | grep -qF "xray-qfast-${TAG}-" ||
        fail "xray linux binary build stamp does not match $TAG: $XRAY_VER_OUT"
fi
cat > "$TMP/qfast.json" <<'JSON'
{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "listen": "127.0.0.1",
    "port": 49888,
    "protocol": "qfast",
    "settings": {"psk": "verify-release-secret"},
    "streamSettings": {
      "network": "qfast",
      "security": "none",
      "qfastSettings": {"cipher": "aegis-128l"}
    }
  }],
  "outbounds": [{"protocol": "freedom"}]
}
JSON
"$XRAY" run -test -c "$TMP/qfast.json" >/dev/null || fail "xray qfast config -test failed"
cat > "$TMP/qfastv2.json" <<'JSON'
{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "listen": "127.0.0.1",
    "port": 49889,
    "protocol": "qfastv2",
    "settings": {"psk": "verify-release-secret"},
    "streamSettings": {
      "network": "qfastv2",
      "security": "none",
      "qfastv2Settings": {"cipher": "aegis-128l"}
    }
  }],
  "outbounds": [{"protocol": "freedom"}]
}
JSON
"$XRAY" run -test -c "$TMP/qfastv2.json" >/dev/null || fail "xray qfastv2 config -test failed"
ok "xray version + qfast/qfastv2 run -test"

echo "== 4. 3x-ui tarball"
tar -tzf "$DIST/xray-qfast-3x-ui-linux-amd64.tar.gz" > "$TMP/xui-list.txt"
for entry in x-ui/x-ui x-ui/x-ui.sh x-ui/x-ui.rc x-ui/bin/xray-linux-amd64; do
    grep -qxF "$entry" "$TMP/xui-list.txt" || fail "3x-ui tarball lacks $entry"
done
tar -xzf "$DIST/xray-qfast-3x-ui-linux-amd64.tar.gz" -O x-ui/x-ui > "$TMP/x-ui-bin"
if command -v readelf >/dev/null 2>&1 && readelf -l "$TMP/x-ui-bin" 2>/dev/null | grep -qE '^[[:space:]]+(INTERP|DYNAMIC)[[:space:]]'; then
    fail "3x-ui binary is not statically linked (required for Alpine/musl)"
fi
ok "3x-ui tarball contents (static binary)"

echo "== 5. libv2ray.aar"
unzip -p "$DIST/xray-qfast-libv2ray.aar" classes.jar > "$TMP/classes.jar" || fail "aar has no classes.jar"
unzip -l "$TMP/classes.jar" > "$TMP/classes-list.txt" 2>&1 || true
grep -q 'libv2ray/Libv2ray.class' "$TMP/classes-list.txt" || fail "aar lacks Libv2ray class"
ok "aar exports Libv2ray"

echo "== 6. APK"
SDK="${ANDROID_HOME:-/opt/android-sdk}"
APKSIGNER="$(find "$SDK/build-tools" -name apksigner | sort -V | tail -1)"
AAPT="$(find "$SDK/build-tools" -name aapt2 | sort -V | tail -1)"
[ -x "$APKSIGNER" ] || fail "apksigner not found"
BADGING="$("$AAPT" dump badging "${APKS[0]}" 2>/dev/null | head -3 || true)"
echo "$BADGING" | head -2
echo "$BADGING" | grep -qE "package: name='com\.v2ray\.ang\.qfast\.fdroid(\.debug)?'" || fail "unexpected APK package"
"$APKSIGNER" verify --print-certs "${APKS[0]}" >/dev/null || fail "APK signature invalid"
ok "APK package/signature"

echo "== 7. v2rayN zip"
ZIP="$DIST/xray-qfast-win-x64.zip"
unzip -Z1 "$ZIP" > "$TMP/zip-list.txt" 2>&1 || fail "cannot list v2rayN zip"
for entry in \
    xray-qfast.exe \
    bin/xray/xray.exe \
    bin/xray/wintun.dll \
    bin/geoip.dat \
    bin/geosite.dat \
    bin/geoip-only-cn-private.dat; do
    grep -qxF "$entry" "$TMP/zip-list.txt" || fail "v2rayN zip lacks $entry"
done
WINTUN_ZIP_SHA256="$(unzip -p "$ZIP" bin/xray/wintun.dll | sha256sum | awk '{print $1}')"
[ "$WINTUN_ZIP_SHA256" = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce" ] ||
    fail "v2rayN zip bin/xray/wintun.dll sha256 mismatch: $WINTUN_ZIP_SHA256"
if grep -qiE '\.(pdb|xml)$' "$TMP/zip-list.txt"; then
    fail "v2rayN zip contains debug symbols or xml docs (*.pdb/*.xml)"
fi
ok "v2rayN zip contents verified"

echo
echo "ALL CHECKS PASSED"
