# celare builds universal (Apple Silicon + Intel) binaries.
#
#   make test      run every test that doesn't need root
#   make cli       dist/celare
#   make app       dist/Celare.app, with the CLI inside
#   make release   dist/Celare-<version>.zip, dist/celare-<version>-darwin.tar.gz, checksums
#   make run       build the app and open it
#   make icon      redraw app/AppIcon.icns from site/logo.svg with the macOS icon renderer
#
# site/ deploys to celare.omarov.sh on every push to main, through Vercel's
# GitHub integration.

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null | sed 's/^v//')
LDFLAGS := -s -w -X github.com/Mergemat/celare/internal/cli.Version=$(VERSION)
DIST    := dist
FLOW_VERSION := 0.3.1
FLOW_SHA256 := cba5d932fbed66c36af3ca90f973e895352ca3279f416210db6b1b4afd5d5615
FLOW_ARCHIVE := $(DIST)/continuity-$(FLOW_VERSION)-macos-universal.tar.gz
APP     := $(DIST)/Celare.app
# Keep SwiftPM and the packaged SDK metadata in sync when selecting an SDK.
export MACOSX_DEPLOYMENT_TARGET := 14.0
SWIFT_SDK ?= $(SDKROOT)
SDK_FLAGS = $(if $(SWIFT_SDK),--sdk "$(SWIFT_SDK)")
SDK_VERSION = $(shell xcrun --sdk "$(or $(SWIFT_SDK),macosx)" --show-sdk-version)

.PHONY: test test-constrained cli app release run icon clean

# The standalone Apple toolchain can keep TestingMacros in a nested plugin directory.
TEST_PLUGIN_DIR = $(dir $(shell xcrun --find swiftc))../lib/swift/host/plugins/testing
TEST_PLUGIN_FLAGS = $(if $(wildcard $(TEST_PLUGIN_DIR)/libTestingMacros.dylib),-Xswiftc -plugin-path -Xswiftc "$(TEST_PLUGIN_DIR)")
test:
	go test ./...
	cd app && swift test $(SDK_FLAGS) $(TEST_PLUGIN_FLAGS)

# Reuse the test binary built above. Blocking on a helper in a detached
# Swift task can prevent the task that cancels it from ever running.
test-constrained:
	cd app && LIBDISPATCH_COOPERATIVE_POOL_STRICT=1 swift test $(SDK_FLAGS) $(TEST_PLUGIN_FLAGS) --skip-build

# Include the deployment target in Go's build cache key as well.
cli: export CGO_LDFLAGS := $(CGO_LDFLAGS) -mmacosx-version-min=$(MACOSX_DEPLOYMENT_TARGET)
cli:
	@mkdir -p $(DIST)
	CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build -ldflags '$(LDFLAGS)' -o $(DIST)/celare-arm64 ./cmd/celare
	CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 go build -ldflags '$(LDFLAGS)' -o $(DIST)/celare-amd64 ./cmd/celare
	lipo -create -output $(DIST)/celare $(DIST)/celare-arm64 $(DIST)/celare-amd64
	rm $(DIST)/celare-arm64 $(DIST)/celare-amd64
	codesign --force --sign - $(DIST)/celare
	lipo "$(DIST)/celare" -verify_arch arm64
	lipo "$(DIST)/celare" -verify_arch x86_64
	codesign --verify --strict --all-architectures "$(DIST)/celare"

# Bundle the same verified release on both architectures. Pairing needs
# neither Homebrew nor access to a download server from the VPS.
$(FLOW_ARCHIVE):
	@mkdir -p $(DIST)
	curl -fLsS --retry 3 -o "$@.tmp" "https://github.com/Mergemat/continuity/releases/download/v$(FLOW_VERSION)/$(notdir $@)"
	mv "$@.tmp" "$@"

app: cli $(FLOW_ARCHIVE)
	@echo "$(FLOW_SHA256)  $(FLOW_ARCHIVE)" | shasum -a 256 -c -
	cd app && swift build $(SDK_FLAGS) -c release --arch arm64 --arch x86_64
	rm -rf $(APP)
	mkdir -p $(APP)/Contents/MacOS $(APP)/Contents/Resources
	cp "$$(cd app && swift build $(SDK_FLAGS) -c release --arch arm64 --arch x86_64 --show-bin-path)/Celare" $(APP)/Contents/MacOS/Celare
	bash packaging/strip-swift-rpaths.sh "$(APP)/Contents/MacOS/Celare"
	# SwiftPM stamps the deployment target as the SDK version, and macOS
	# then draws the app in its old look (smaller corners, old controls).
	vtool -set-build-version macos $(MACOSX_DEPLOYMENT_TARGET) $(SDK_VERSION) -replace \
		-output $(APP)/Contents/MacOS/Celare $(APP)/Contents/MacOS/Celare
	cp $(DIST)/celare $(APP)/Contents/Resources/celare
	tar -xzf "$(FLOW_ARCHIVE)" -C "$(APP)/Contents/Resources" continuity continuity-flow-core continuity-gateways.tar.gz LICENSE THIRD_PARTY_NOTICES
	"$(APP)/Contents/Resources/continuity" setup --help >/dev/null
	codesign --verify --strict --all-architectures "$(APP)/Contents/Resources/continuity-flow-core"
	cp app/AppIcon.icns $(APP)/Contents/Resources/AppIcon.icns
	cp site/logo.svg site/agent.svg $(APP)/Contents/Resources/
	sed 's/VERSION/$(VERSION)/g' app/Info.plist > $(APP)/Contents/Info.plist
	codesign --force --sign - $(APP)
	lipo "$(APP)/Contents/MacOS/Celare" -verify_arch arm64
	lipo "$(APP)/Contents/MacOS/Celare" -verify_arch x86_64
	cmp "$(DIST)/celare" "$(APP)/Contents/Resources/celare"
	codesign --verify --strict --all-architectures "$(APP)"

release: app
	cd $(DIST) && ditto -c -k --keepParent Celare.app Celare-$(VERSION).zip
	cd $(DIST) && tar -czf celare-$(VERSION)-darwin.tar.gz celare
	cd $(DIST) && shasum -a 256 Celare-$(VERSION).zip celare-$(VERSION)-darwin.tar.gz > checksums.txt

run: app
	open $(APP)

icon:
	cd app && swift build $(SDK_FLAGS) -c release
	rm -rf $(DIST)/AppIcon.iconset && mkdir -p $(DIST)/AppIcon.iconset
	app/.build/release/Celare --render-icon $(DIST)/icon-1024.png
	for size in 16 32 128 256 512; do \
		sips -z $$size $$size $(DIST)/icon-1024.png --out $(DIST)/AppIcon.iconset/icon_$${size}x$${size}.png >/dev/null; \
		double=$$((size * 2)); \
		sips -z $$double $$double $(DIST)/icon-1024.png --out $(DIST)/AppIcon.iconset/icon_$${size}x$${size}@2x.png >/dev/null; \
	done
	iconutil -c icns $(DIST)/AppIcon.iconset -o app/AppIcon.icns

clean:
	rm -rf $(DIST) app/.build
