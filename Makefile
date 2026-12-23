# xray-qfast 顶层构建入口。
#
# 常用：
#   make geo           # 下载 geo 数据（geoip.dat/geosite.dat/geoip-only-cn-private.dat）
#   make xray          # 构建 xray: linux/{amd64,arm64} + windows/{amd64,arm64} → dist/
#   make 3xui          # 构建定制 3x-ui 面板（含 qfast 协议与内置 xray）→ dist/
#   make android       # gomobile AAR + v2rayNG release APK（需要签名 secrets）
#   make android-debug # gomobile AAR + v2rayNG debug APK（免签名，本地验证）
#   make v2rayn        # v2rayN Windows zip → dist/
#   make all           # 全部产物
#   make test          # 单元测试（Xray-core + AndroidLibXrayLite + 3x-ui + v2rayN + updater）
#   make lint          # shellcheck + actionlint
#   make clean         # 清掉 dist/、work/ 与生成文件（不动 third_party 源码）

SHELL := /bin/bash
.DEFAULT_GOAL := help

ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
DIST ?= $(ROOT)/dist
WORK ?= $(ROOT)/work
export DIST
export WORK
export VERSION

.PHONY: help geo xray xray-win 3xui android android-debug v2rayn \
        all test lint clean checksums verify

help: ## 显示可用目标
	@printf 'xray-qfast 构建目标（默认版本: %s）\n\n' "$$(git -C '$(ROOT)' describe --tags --always 2>/dev/null || echo unknown)"
	@grep -E '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'
	@printf '\n产物目录: %s\n' '$(DIST)'

geo: ## 下载 geo 数据（缓存于 work/geo-cache，可离线复用 GEO_SOURCE_DIR）
	@bash '$(ROOT)/scripts/fetch-geo.sh'

xray: ## 构建 xray 二进制（Linux amd64/arm64 + Windows amd64/arm64，含单测）
	@bash '$(ROOT)/scripts/build-xray.sh'

xray-win: ## 只构建 Windows amd64 xray（跳过单测，供 v2rayN 打包）
	@XRAY_TARGETS="windows/amd64" SKIP_TESTS=1 bash '$(ROOT)/scripts/build-xray.sh'

3xui: ## 构建定制 3x-ui 面板包（含 qfast 协议支持）
	@bash '$(ROOT)/scripts/build-3xui.sh'

android: ## 构建 AAR + v2rayNG release APK（需要 ANDROID_KEYSTORE_* 签名 secrets）
	@VARIANT=release bash '$(ROOT)/scripts/build-android.sh'

android-debug: ## 构建 AAR + v2rayNG debug APK（免签名，本地/CI 验证）
	@VARIANT=debug bash '$(ROOT)/scripts/build-android.sh'

v2rayn: xray-win ## 打包 v2rayN Windows zip（自动先构建 Windows xray）
	@bash '$(ROOT)/scripts/build-v2rayn.sh'

all: geo xray 3xui android v2rayn ## 构建所有发布产物

test: ## 运行全量单元测试
	@set -e; \
	cd '$(ROOT)/third_party/Xray-core'; \
	go build ./...; \
	echo "==> cd third_party/Xray-core && go test"; \
	go test -count=1 ./transport/internet ./main/ ./app/dns/fakedns/... ./internal/quicpsk/... ./transport/internet/qfast/... ./proxy/qfast/... ./proxy/tun/...; \
	cd '$(ROOT)/third_party/AndroidLibXrayLite'; \
	echo "==> cd third_party/AndroidLibXrayLite && go test ./..."; \
	go test -count=1 ./...; \
	if [ -f '$(ROOT)/third_party/3x-ui/go.mod' ]; then \
		cd '$(ROOT)/third_party/3x-ui'; \
		mkdir -p internal/web/dist && touch internal/web/dist/.gitkeep; \
		echo "==> cd third_party/3x-ui && go test (qfast & core packages)"; \
		go test -count=1 ./internal/database/model/... ./internal/sub/... ./internal/xray/...; \
	fi; \
	if [ -x '$(ROOT)/tools/qfast-updater/test_updater.sh' ]; then \
		echo "==> bash tools/qfast-updater/test_updater.sh"; \
		bash '$(ROOT)/tools/qfast-updater/test_updater.sh'; \
	fi; \
	DOTNET_BIN="$$(source '$(ROOT)/scripts/lib.sh' && find_dotnet || true)"; \
	if [ -n "$$DOTNET_BIN" ] && [ -f '$(ROOT)/third_party/v2rayN/v2rayN/ServiceLib.Tests/ServiceLib.Tests.csproj' ]; then \
		DOTNET_DIR="$$(dirname -- "$$DOTNET_BIN")"; \
		export PATH="$$DOTNET_DIR:$$PATH" DOTNET_ROOT="$${DOTNET_ROOT:-$$DOTNET_DIR}" DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1; \
		echo "==> cd third_party/v2rayN && dotnet test"; \
		( cd '$(ROOT)/third_party/v2rayN' && "$$DOTNET_BIN" test --project v2rayN/ServiceLib.Tests/ServiceLib.Tests.csproj ); \
	else \
		echo "dotnet 未安装，跳过 v2rayN ServiceLib.Tests"; \
	fi

lint: ## shellcheck + actionlint
	@set -e; \
	if command -v shellcheck >/dev/null 2>&1; then \
		shellcheck -x '$(ROOT)'/scripts/*.sh '$(ROOT)/tools/verify-release.sh' '$(ROOT)'/tools/qfast-updater/*.sh; \
	else \
		echo "shellcheck 未安装，跳过"; \
	fi; \
	AL="$$(command -v actionlint 2>/dev/null || echo "$$(go env GOPATH 2>/dev/null)/bin/actionlint")"; \
	if [ -x "$$AL" ]; then \
		"$$AL" '$(ROOT)'/.github/workflows/*.yml; \
	else \
		echo "actionlint 未安装，跳过"; \
	fi

checksums: ## 为 dist/ 内全部资产生成 SHA256SUMS
	@cd '$(DIST)' && find . -maxdepth 1 -type f ! -name SHA256SUMS -print0 | \
		sort -z | xargs -0 sha256sum > SHA256SUMS
	@echo "已生成 $(DIST)/SHA256SUMS"; cat '$(DIST)/SHA256SUMS'

verify: ## 用 tools/verify-release.sh 校验本地 dist/ 成品
	@bash '$(ROOT)/tools/verify-release.sh'

clean: ## 清理构建产物与生成文件（保留 third_party 源码）
	@rm -rf '$(DIST)' '$(WORK)'
	@rm -f '$(ROOT)/third_party/v2rayNG/V2rayNG/app/libs/libv2ray.aar'
	@rm -f '$(ROOT)/third_party/v2rayNG/V2rayNG/local.properties'
	@rm -f '$(ROOT)'/third_party/v2rayNG/V2rayNG/app/src/main/assets/geoip.dat \
		'$(ROOT)'/third_party/v2rayNG/V2rayNG/app/src/main/assets/geosite.dat \
		'$(ROOT)'/third_party/v2rayNG/V2rayNG/app/src/main/assets/geoip-only-cn-private.dat
	@rm -rf '$(ROOT)/third_party/v2rayNG/V2rayNG/app/build' '$(ROOT)/third_party/v2rayNG/V2rayNG/build'
	@rm -rf '$(ROOT)/third_party/v2rayN/TestResults' \
		'$(ROOT)/third_party/v2rayN/v2rayN/v2rayN.Desktop/bin' \
		'$(ROOT)/third_party/v2rayN/v2rayN/v2rayN.Desktop/obj' \
		'$(ROOT)/third_party/v2rayN/v2rayN/ServiceLib.Tests/bin' \
		'$(ROOT)/third_party/v2rayN/v2rayN/ServiceLib.Tests/obj'
	@echo "已清理 dist/、work/ 与生成文件"
