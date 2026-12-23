#!/usr/bin/env bash
set -euo pipefail

# xray-qfast Linux Server Auto-Updater (GitHub Releases)
# Pulls signed-hash releases directly from public GitHub Releases
# (default: https://api.github.com/repos/dwn64/xray-qfast),
# verifies SHA256SUMS + `xray run -test`, atomically swaps the target binary,
# restarts ONLY the configured systemd service, and rolls back automatically
# if the upgraded binary crashes during startup.

ENV_FILE="${UPDATER_ENV:-/etc/xray-qfast/updater.env}"
CHECK_ONLY=0
FORCE=0
PIN_TAG=""

usage() {
	cat <<'EOF'
Usage: xray-qfast-updater [options]
  --env <path>     Path to updater env file (default: /etc/xray-qfast/updater.env)
  --check          Check for update without installing
  --force          Reinstall even if already on target version
  --tag <vX.Y.Z>   Install a specific release tag instead of latest
  -h, --help       Show this help
EOF
}

while [[ $# -gt 0 ]]; do
	case "$1" in
	--env)
		ENV_FILE="$2"
		shift 2
		;;
	--check)
		CHECK_ONLY=1
		shift
		;;
	--force)
		FORCE=1
		shift
		;;
	--tag)
		PIN_TAG="$2"
		shift 2
		;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		echo "Unknown option: $1" >&2
		usage >&2
		exit 2
		;;
	esac
done

log() {
	printf '[%s] [xray-qfast-updater] %s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" "$*"
}

die() {
	log "ERROR: $*" >&2
	exit 1
}

if [[ ! -f "$ENV_FILE" ]]; then
	die "Config file not found: $ENV_FILE"
fi

# shellcheck disable=SC1090
source "$ENV_FILE"

GITHUB_REPO="${GITHUB_REPO:-dwn64/xray-qfast}"
GITHUB_API_BASE="${GITHUB_API_BASE:-https://api.github.com/repos/${GITHUB_REPO}}"
GITHUB_API_BASE="${GITHUB_API_BASE%/}"
GH_TOKEN="${GH_TOKEN:-}"

: "${TARGET_BIN:?TARGET_BIN is required in $ENV_FILE}"
: "${CONFIG_FILE:?CONFIG_FILE is required in $ENV_FILE}"
: "${SERVICE_NAME:?SERVICE_NAME is required in $ENV_FILE}"

detect_arch() {
	case "$(uname -m)" in
	x86_64 | amd64) printf 'amd64' ;;
	aarch64 | arm64) printf 'arm64' ;;
	*) printf 'amd64' ;;
	esac
}

ASSET_NAME="${ASSET_NAME:-xray-qfast-linux-$(detect_arch)}"
LOCK_FILE="${LOCK_FILE:-/run/xray-qfast-updater.lock}"
STATE_FILE="${STATE_FILE:-/var/lib/xray-qfast/current-tag}"
HEALTH_WAIT_SEC="${HEALTH_WAIT_SEC:-5}"
CURL_TIMEOUT="${CURL_TIMEOUT:-120}"
CURL_CONNECT_TIMEOUT="${CURL_CONNECT_TIMEOUT:-15}"
SUB_TXT="${SUB_TXT:-}"
SUB_B64="${SUB_B64:-}"

TAG_RE='^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$'

mkdir -p "$(dirname "$LOCK_FILE")" "$(dirname "$STATE_FILE")"
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
	log "Another updater instance is already running; exiting."
	exit 0
fi

TMPDIR_WORK="$(mktemp -d /tmp/xray-qfast-updater.XXXXXX)"
cleanup() {
	rm -rf -- "$TMPDIR_WORK"
}
trap cleanup EXIT

CURL_CFG="$TMPDIR_WORK/curl.cfg"
umask 077
{
	echo 'header = "Accept: application/vnd.github+json"'
	echo 'user-agent = "xray-qfast-updater/1.0"'
	echo "connect-timeout = ${CURL_CONNECT_TIMEOUT}"
	echo "max-time = ${CURL_TIMEOUT}"
	if [[ -n "$GH_TOKEN" ]]; then
		echo "header = \"Authorization: Bearer ${GH_TOKEN}\""
	fi
} >"$CURL_CFG"
chmod 0600 "$CURL_CFG"

api_get() {
	local path="$1"
	local out="$2"
	curl -fsSL -K "$CURL_CFG" "${GITHUB_API_BASE}${path}" -o "$out"
}

download_url() {
	local url="$1"
	local out="$2"
	curl -fsSL --retry 2 --retry-delay 2 -K "$CURL_CFG" "$url" -o "$out"
}

parse_tag_from_json() {
	local json_file="$1"
	if command -v jq >/dev/null 2>&1; then
		jq -r '.tag_name // empty' "$json_file"
	elif command -v python3 >/dev/null 2>&1; then
		python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("tag_name",""))' "$json_file"
	else
		sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$json_file" | head -n 1
	fi
}

parse_asset_url() {
	local json_file="$1"
	local name="$2"
	if command -v jq >/dev/null 2>&1; then
		jq -r --arg n "$name" '.assets[]? | select(.name == $n) | .browser_download_url // empty' "$json_file" | head -n 1
	elif command -v python3 >/dev/null 2>&1; then
		python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(next((a.get("browser_download_url","") for a in d.get("assets",[]) if a.get("name")==sys.argv[2]),""))' "$json_file" "$name"
	else
		printf ''
	fi
}

detect_current_tag() {
	local ver_out=""
	if [[ -x "$TARGET_BIN" ]]; then
		ver_out="$("$TARGET_BIN" version 2>/dev/null || true)"
		if [[ "$ver_out" =~ xray-qfast-(v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z]+)*) ]]; then
			local raw="${BASH_REMATCH[1]}"
			printf '%s\n' "${raw%%-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*}"
			return 0
		fi
	fi
	if [[ -f "$STATE_FILE" ]]; then
		tr -d '[:space:]' <"$STATE_FILE"
		printf '\n'
		return 0
	fi
	printf '\n'
}

service_restart() {
	if [[ -n "${TEST_RESTART_CMD:-}" ]]; then
		eval "$TEST_RESTART_CMD"
	else
		systemctl restart "$SERVICE_NAME"
	fi
}

service_pid() {
	if [[ -n "${TEST_PID_CMD:-}" ]]; then
		eval "$TEST_PID_CMD"
	else
		systemctl show -p MainPID --value "$SERVICE_NAME" 2>/dev/null || echo "0"
	fi
}

service_is_active() {
	if [[ -n "${TEST_ACTIVE_CMD:-}" ]]; then
		eval "$TEST_ACTIVE_CMD"
	else
		systemctl is-active --quiet "$SERVICE_NAME"
	fi
}

update_subscription_labels() {
	local new_tag="$1"
	if [[ -z "$SUB_TXT" || ! -f "$SUB_TXT" ]]; then
		return 0
	fi
	local tmp_txt="$TMPDIR_WORK/sub.txt"
	sed -E "s/#QFast-v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?-/#QFast-${new_tag}-/g" "$SUB_TXT" >"$tmp_txt"
	if ! cmp -s "$tmp_txt" "$SUB_TXT"; then
		install -m 0600 "$tmp_txt" "$SUB_TXT"
		if [[ -n "$SUB_B64" ]]; then
			local tmp_b64="$TMPDIR_WORK/sub.b64"
			base64 -w 0 "$SUB_TXT" >"$tmp_b64"
			install -m 0600 "$tmp_b64" "$SUB_B64"
		fi
		log "Updated subscription node labels to ${new_tag}"
	fi
}

CURRENT_TAG="$(detect_current_tag)"
if [[ -n "$PIN_TAG" ]]; then
	if [[ ! "$PIN_TAG" =~ $TAG_RE ]]; then
		die "Invalid --tag value: $PIN_TAG"
	fi
	TARGET_TAG="$PIN_TAG"
	api_get "/releases/tags/${TARGET_TAG}" "$TMPDIR_WORK/release.json" ||
		die "Failed to fetch release metadata for ${TARGET_TAG}"
else
	api_get "/releases/latest" "$TMPDIR_WORK/release.json" ||
		die "Failed to fetch latest release metadata from ${GITHUB_API_BASE}/releases/latest"
	TARGET_TAG="$(parse_tag_from_json "$TMPDIR_WORK/release.json")"
fi

if [[ -z "$TARGET_TAG" || ! "$TARGET_TAG" =~ $TAG_RE ]]; then
	die "Received invalid target tag: '${TARGET_TAG}'"
fi

log "Current=${CURRENT_TAG:-unknown} Target=${TARGET_TAG} Service=${SERVICE_NAME}"

if [[ "$CHECK_ONLY" -eq 1 ]]; then
	if [[ "$CURRENT_TAG" == "$TARGET_TAG" ]]; then
		log "Already up-to-date (${CURRENT_TAG})."
	else
		log "Update available: ${CURRENT_TAG:-unknown} -> ${TARGET_TAG}"
	fi
	exit 0
fi

if [[ "$FORCE" -ne 1 && -n "$CURRENT_TAG" && "$CURRENT_TAG" == "$TARGET_TAG" ]]; then
	log "Already up-to-date (${CURRENT_TAG}); nothing to do."
	exit 0
fi

SUMS_URL="$(parse_asset_url "$TMPDIR_WORK/release.json" "SHA256SUMS")"
BIN_URL="$(parse_asset_url "$TMPDIR_WORK/release.json" "$ASSET_NAME")"
if [[ -z "$SUMS_URL" ]]; then
	SUMS_URL="https://github.com/${GITHUB_REPO}/releases/download/${TARGET_TAG}/SHA256SUMS"
fi
if [[ -z "$BIN_URL" ]]; then
	BIN_URL="https://github.com/${GITHUB_REPO}/releases/download/${TARGET_TAG}/${ASSET_NAME}"
fi

SUMS_FILE="$TMPDIR_WORK/SHA256SUMS"
STAGED_BIN="$TMPDIR_WORK/${ASSET_NAME}"

log "Downloading SHA256SUMS and ${ASSET_NAME} for ${TARGET_TAG}..."
download_url "$SUMS_URL" "$SUMS_FILE" ||
	die "Failed to download SHA256SUMS for ${TARGET_TAG}"
download_url "$BIN_URL" "$STAGED_BIN" ||
	die "Failed to download ${ASSET_NAME} for ${TARGET_TAG}"

EXPECTED_SHA="$(awk -v asset="$ASSET_NAME" '
	{
		name = $2
		sub(/^\.\//, "", name)
		sub(/^\*/, "", name)
		if (name == asset) { print $1; exit }
	}
' "$SUMS_FILE")"

if [[ -z "$EXPECTED_SHA" || ! "$EXPECTED_SHA" =~ ^[0-9a-fA-F]{64}$ ]]; then
	die "SHA256SUMS does not contain a valid SHA-256 entry for ${ASSET_NAME}"
fi

ACTUAL_SHA="$(sha256sum "$STAGED_BIN" | awk '{print $1}')"
if [[ "${ACTUAL_SHA,,}" != "${EXPECTED_SHA,,}" ]]; then
	die "SHA-256 mismatch for ${ASSET_NAME}: expected=${EXPECTED_SHA} actual=${ACTUAL_SHA}"
fi
log "SHA-256 verified (${ACTUAL_SHA})"

chmod 0755 "$STAGED_BIN"

STAGED_VER="$("$STAGED_BIN" version 2>&1)" || die "Staged binary failed 'version' check"
log "Staged binary version: $(printf '%s' "$STAGED_VER" | head -n 1)"

if ! "$STAGED_BIN" run -test -c "$CONFIG_FILE" >/dev/null 2>&1; then
	die "Staged binary failed config pre-flight test: run -test -c $CONFIG_FILE"
fi
log "Config pre-flight test passed (${CONFIG_FILE})"

BACKUP_BIN="${TARGET_BIN}.prev"
NEW_BIN="${TARGET_BIN}.new"
HAS_BACKUP=0

if [[ -f "$TARGET_BIN" ]]; then
	cp -a -- "$TARGET_BIN" "$BACKUP_BIN"
	HAS_BACKUP=1
fi

install -m 0755 "$STAGED_BIN" "$NEW_BIN"
mv -f -- "$NEW_BIN" "$TARGET_BIN"

rollback() {
	local reason="$1"
	log "ROLLBACK triggered: ${reason}" >&2
	if [[ "$HAS_BACKUP" -eq 1 && -f "$BACKUP_BIN" ]]; then
		mv -f -- "$BACKUP_BIN" "$TARGET_BIN"
		if service_restart; then
			log "ROLLBACK succeeded: restored previous binary and restarted ${SERVICE_NAME}" >&2
		else
			log "ROLLBACK ERROR: restored binary but failed to restart ${SERVICE_NAME}" >&2
		fi
	else
		log "ROLLBACK skipped: no previous binary backup available" >&2
	fi
	exit 1
}

log "Restarting ${SERVICE_NAME}..."
if ! service_restart; then
	rollback "systemctl restart ${SERVICE_NAME} failed"
fi

sleep 1
if ! service_is_active; then
	rollback "${SERVICE_NAME} is not active immediately after restart"
fi

PID_START="$(service_pid)"
if [[ -z "$PID_START" || "$PID_START" == "0" ]]; then
	rollback "${SERVICE_NAME} has invalid MainPID (${PID_START}) after restart"
fi

if (( HEALTH_WAIT_SEC > 1 )); then
	sleep $((HEALTH_WAIT_SEC - 1))
fi

if ! service_is_active; then
	rollback "${SERVICE_NAME} exited within ${HEALTH_WAIT_SEC}s after restart"
fi

PID_END="$(service_pid)"
if [[ "$PID_END" != "$PID_START" ]]; then
	rollback "${SERVICE_NAME} MainPID changed during stability window (${PID_START} -> ${PID_END})"
fi

printf '%s\n' "$TARGET_TAG" >"$STATE_FILE"
update_subscription_labels "$TARGET_TAG"
log "Upgrade complete: ${CURRENT_TAG:-unknown} -> ${TARGET_TAG} (PID=${PID_END}, ${SERVICE_NAME} healthy)"
