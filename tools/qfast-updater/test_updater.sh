#!/usr/bin/env bash
set -euo pipefail

# End-to-end test for xray-qfast-updater.sh using a local mock GitHub Releases server
# and simulated systemd hooks (no root or live network required).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UPDATER="${SCRIPT_DIR}/xray-qfast-updater.sh"

TMP="$(mktemp -d /tmp/qfast-updater-test.XXXXXX)"
SERVER_PID=""
cleanup() {
	if [[ -n "$SERVER_PID" ]]; then
		kill "$SERVER_PID" 2>/dev/null || true
		wait "$SERVER_PID" 2>/dev/null || true
	fi
	rm -rf -- "$TMP"
}
trap cleanup EXIT

PORT_FILE="$TMP/port"
ASSETS_DIR="$TMP/assets"
mkdir -p "$ASSETS_DIR/v1.0.1" "$ASSETS_DIR/v1.0.2" "$ASSETS_DIR/v1.0.3" "$ASSETS_DIR/v1.0.4"

make_fake_bin() {
	local path="$1" ver="$2" test_rc="${3:-0}" crash="${4:-0}"
	cat >"$path" <<EOF
#!/usr/bin/env bash
if [[ "\${1:-}" == "version" ]]; then
	echo "Xray 26.11.9 (Xray, Penetrates Everything.) xray-qfast-${ver}-abcdef1 (go1.27.4 linux/amd64)"
	exit 0
fi
if [[ "\${1:-}" == "run" && "\${2:-}" == "-test" ]]; then
	exit ${test_rc}
fi
exit ${crash}
EOF
	chmod 0755 "$path"
}

write_sums() {
	local dir="$1" override_sha="${2:-}"
	local sha
	if [[ -n "$override_sha" ]]; then
		sha="$override_sha"
	else
		sha="$(sha256sum "$dir/xray-qfast-linux-amd64" | awk '{print $1}')"
	fi
	printf '%s  ./xray-qfast-linux-amd64\n' "$sha" >"$dir/SHA256SUMS"
}

TARGET_BIN="$TMP/xray-qfast"
make_fake_bin "$TARGET_BIN" "v1.0.0" 0 0
make_fake_bin "$ASSETS_DIR/v1.0.1/xray-qfast-linux-amd64" "v1.0.1" 0 0
write_sums "$ASSETS_DIR/v1.0.1"

make_fake_bin "$ASSETS_DIR/v1.0.2/xray-qfast-linux-amd64" "v1.0.2" 0 0
write_sums "$ASSETS_DIR/v1.0.2" "0000000000000000000000000000000000000000000000000000000000000000"

make_fake_bin "$ASSETS_DIR/v1.0.3/xray-qfast-linux-amd64" "v1.0.3" 1 0
write_sums "$ASSETS_DIR/v1.0.3"

make_fake_bin "$ASSETS_DIR/v1.0.4/xray-qfast-linux-amd64" "v1.0.4" 0 1
write_sums "$ASSETS_DIR/v1.0.4"

LATEST_FILE="$TMP/latest-tag"
echo "v1.0.1" >"$LATEST_FILE"

python3 - "$ASSETS_DIR" "$LATEST_FILE" "$PORT_FILE" <<'PY' &
import http.server, json, os, socketserver, sys

assets_dir, latest_file, port_file = sys.argv[1:4]

class Handler(http.server.BaseHTTPRequestHandler):
    def _release_json(self, tag):
        port = self.server.server_address[1]
        base = f"http://127.0.0.1:{port}/download/{tag}"
        tag_dir = os.path.join(assets_dir, tag)
        assets = []
        for name in sorted(os.listdir(tag_dir)):
            assets.append({"name": name, "browser_download_url": f"{base}/{name}"})
        return json.dumps({"tag_name": tag, "assets": assets}).encode()

    def do_GET(self):
        if self.path == "/releases/latest":
            tag = open(latest_file).read().strip()
            body = self._release_json(tag)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/releases/tags/"):
            tag = self.path.split("/")[-1]
            if os.path.isdir(os.path.join(assets_dir, tag)):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(self._release_json(tag))
            else:
                self.send_response(404)
                self.end_headers()
            return
        if self.path.startswith("/download/"):
            parts = self.path.split("?")[0].split("/")
            tag, asset = parts[2], parts[3]
            fp = os.path.join(assets_dir, tag, asset)
            if not os.path.isfile(fp):
                self.send_response(404)
                self.end_headers()
                return
            data = open(fp, "rb").read()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, *args):
        pass

httpd = socketserver.TCPServer(("127.0.0.1", 0), Handler)
with open(port_file, "w") as f:
    f.write(str(httpd.server_address[1]))
httpd.serve_forever()
PY
SERVER_PID=$!

for _ in $(seq 1 50); do
	[[ -s "$PORT_FILE" ]] && break
	sleep 0.05
done
PORT="$(cat "$PORT_FILE")"

CONFIG_FILE="$TMP/config.json"
echo '{}' >"$CONFIG_FILE"
SUB_TXT="$TMP/sub.txt"
SUB_B64="$TMP/sub.b64"
printf 'qfast://psk@1.2.3.4:38445?priority=zero-retx#QFast-v1.0.0-ZeroRetx\n' >"$SUB_TXT"
base64 -w 0 "$SUB_TXT" >"$SUB_B64"

ENV_FILE="$TMP/updater.env"
cat >"$ENV_FILE" <<EOF
GITHUB_API_BASE="http://127.0.0.1:${PORT}"
ASSET_NAME="xray-qfast-linux-amd64"
TARGET_BIN="${TARGET_BIN}"
CONFIG_FILE="${CONFIG_FILE}"
SERVICE_NAME="mock-qfast.service"
LOCK_FILE="${TMP}/updater.lock"
STATE_FILE="${TMP}/current-tag"
SUB_TXT="${SUB_TXT}"
SUB_B64="${SUB_B64}"
HEALTH_WAIT_SEC="1"
EOF

RESTART_CNT_FILE="$TMP/restarts"
echo 0 >"$RESTART_CNT_FILE"
SVC_ACTIVE_FILE="$TMP/active"
echo 1 >"$SVC_ACTIVE_FILE"
SVC_PID_FILE="$TMP/pid"
echo 100 >"$SVC_PID_FILE"

export TEST_RESTART_CMD="
	n=\$(cat '$RESTART_CNT_FILE'); echo \$((n+1)) > '$RESTART_CNT_FILE'
	p=\$(cat '$SVC_PID_FILE'); echo \$((p+1)) > '$SVC_PID_FILE'
	if '$TARGET_BIN' run -c '$CONFIG_FILE'; then
		echo 1 > '$SVC_ACTIVE_FILE'
	else
		echo 0 > '$SVC_ACTIVE_FILE'
	fi
"
export TEST_ACTIVE_CMD="[[ \$(cat '$SVC_ACTIVE_FILE') == 1 ]]"
export TEST_PID_CMD="cat '$SVC_PID_FILE'"

echo "=== Test 1: Public GitHub release upgrade v1.0.0 -> v1.0.1 (no token) ==="
bash "$UPDATER" --env "$ENV_FILE"
[[ "$("$TARGET_BIN" version)" == *"xray-qfast-v1.0.1-"* ]]
[[ "$(cat "$RESTART_CNT_FILE")" == "1" ]]
grep -q "#QFast-v1.0.1-ZeroRetx" "$SUB_TXT"
[[ "$(base64 -d "$SUB_B64")" == *"#QFast-v1.0.1-ZeroRetx"* ]]

echo "=== Test 2: Already up-to-date skips without restarting ==="
bash "$UPDATER" --env "$ENV_FILE"
[[ "$(cat "$RESTART_CNT_FILE")" == "1" ]]

echo "=== Test 3: SHA-256 mismatch aborts before modifying binary ==="
echo "v1.0.2" >"$LATEST_FILE"
if bash "$UPDATER" --env "$ENV_FILE"; then
	echo "FAIL: expected SHA-256 mismatch to fail" >&2
	exit 1
fi
[[ "$("$TARGET_BIN" version)" == *"xray-qfast-v1.0.1-"* ]]
[[ "$(cat "$RESTART_CNT_FILE")" == "1" ]]

echo "=== Test 4: Config pre-flight test failure aborts before modifying binary ==="
echo "v1.0.3" >"$LATEST_FILE"
if bash "$UPDATER" --env "$ENV_FILE"; then
	echo "FAIL: expected config -test failure to abort" >&2
	exit 1
fi
[[ "$("$TARGET_BIN" version)" == *"xray-qfast-v1.0.1-"* ]]
[[ "$(cat "$RESTART_CNT_FILE")" == "1" ]]

echo "=== Test 5: Crashing binary after restart triggers automatic rollback to v1.0.1 ==="
echo "v1.0.4" >"$LATEST_FILE"
if bash "$UPDATER" --env "$ENV_FILE"; then
	echo "FAIL: expected crashing binary to fail and roll back" >&2
	exit 1
fi
[[ "$("$TARGET_BIN" version)" == *"xray-qfast-v1.0.1-"* ]]
[[ "$(cat "$SVC_ACTIVE_FILE")" == "1" ]]
[[ "$(cat "$RESTART_CNT_FILE")" == "3" ]]

echo "ALL_UPDATER_TESTS_PASSED"
