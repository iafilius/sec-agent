VERSION := v2.24.1
BUILD_DATE := $(shell date -u +'%Y-%m-%dT%H:%M:%SZ')
BUILD_FLAGS := -trimpath
LDFLAGS := -ldflags "-X main.Version=$(VERSION) -X main.BuildDate=$(BUILD_DATE)"
RELEASE_LDFLAGS := -ldflags "-s -w -X main.Version=$(VERSION) -X main.BuildDate=$(BUILD_DATE)"
SDKROOT ?= $(shell if [ -d /Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk ]; then echo /Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk; elif [ -d /Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk ]; then echo /Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk; else xcrun --show-sdk-path; fi)
export SDKROOT

.PHONY: all build clean test codesign verify-sip privacy-check sec-check docs-build sync package gui-app app install-app icon

all: build codesign app

build:
	go build $(BUILD_FLAGS) $(LDFLAGS) -o sec-agent ./cmd/sec-agent
	ln -sf sec-agent sec

codesign: build
	@echo "Signing sec-agent binary with macOS Hardened Runtime..."
	codesign --force --options runtime --sign - sec-agent

app: gui-app

icon:
	@if [ -f assets/AppIcon.png ]; then \
		echo "=== Compiling AppIcon.icns from assets/AppIcon.png ==="; \
		rm -rf assets/AppIcon.iconset; \
		mkdir -p assets/AppIcon.iconset; \
		sips -s format png -z 16 16 assets/AppIcon.png --out assets/AppIcon.iconset/icon_16x16.png >/dev/null; \
		sips -s format png -z 32 32 assets/AppIcon.png --out assets/AppIcon.iconset/icon_16x16@2x.png >/dev/null; \
		sips -s format png -z 32 32 assets/AppIcon.png --out assets/AppIcon.iconset/icon_32x32.png >/dev/null; \
		sips -s format png -z 64 64 assets/AppIcon.png --out assets/AppIcon.iconset/icon_32x32@2x.png >/dev/null; \
		sips -s format png -z 128 128 assets/AppIcon.png --out assets/AppIcon.iconset/icon_128x128.png >/dev/null; \
		sips -s format png -z 256 256 assets/AppIcon.png --out assets/AppIcon.iconset/icon_128x128@2x.png >/dev/null; \
		sips -s format png -z 256 256 assets/AppIcon.png --out assets/AppIcon.iconset/icon_256x256.png >/dev/null; \
		sips -s format png -z 512 512 assets/AppIcon.png --out assets/AppIcon.iconset/icon_256x256@2x.png >/dev/null; \
		sips -s format png -z 512 512 assets/AppIcon.png --out assets/AppIcon.iconset/icon_512x512.png >/dev/null; \
		sips -s format png -z 1024 1024 assets/AppIcon.png --out assets/AppIcon.iconset/icon_512x512@2x.png >/dev/null; \
		iconutil -c icns assets/AppIcon.iconset -o assets/AppIcon.icns; \
		rm -rf assets/AppIcon.iconset; \
	fi

gui-app: build icon
	@echo "=== Packaging SecAgent.app macOS Application Bundle ==="
	rm -rf "SecAgent.app" "Secure Secrets.app" sec-agent.app
	mkdir -p "SecAgent.app/Contents/MacOS"
	mkdir -p "SecAgent.app/Contents/Resources"
	cp sec-agent "SecAgent.app/Contents/MacOS/sec-agent"
	if [ -f assets/AppIcon.icns ]; then cp assets/AppIcon.icns "SecAgent.app/Contents/Resources/AppIcon.icns"; fi
	printf '#!/bin/sh\nDIR="$$(cd "$$(dirname "$$0")" && pwd)"\nexec "$$DIR/sec-agent" gui\n' > "SecAgent.app/Contents/MacOS/SecAgentLauncher"
	chmod +x "SecAgent.app/Contents/MacOS/SecAgentLauncher"
	printf '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.plist">\n<plist version="1.0">\n<dict>\n    <key>CFBundleExecutable</key>\n    <string>SecAgentLauncher</string>\n    <key>CFBundleIdentifier</key>\n    <string>io.iafilius.sec-agent-gui</string>\n    <key>CFBundleName</key>\n    <string>SecAgent</string>\n    <key>CFBundleDisplayName</key>\n    <string>SecAgent</string>\n    <key>CFBundlePackageType</key>\n    <string>APPL</string>\n    <key>CFBundleShortVersionString</key>\n    <string>$(VERSION)</string>\n    <key>CFBundleVersion</key>\n    <string>$(VERSION)</string>\n    <key>CFBundleIconFile</key>\n    <string>AppIcon</string>\n    <key>LSUIElement</key>\n    <true/>\n</dict>\n</plist>\n' > "SecAgent.app/Contents/Info.plist"
	codesign --force --deep --options runtime --sign - "SecAgent.app"
	@echo "=== SecAgent.app created! Double-click in Finder or run 'make install-app' ==="

install-app: gui-app
	@echo "=== Installing SecAgent.app to /Applications/ ==="
	rm -rf "/Applications/SecAgent.app" "/Applications/Secure Secrets.app" "/Applications/sec-agent.app" "/Applications/sec-agent" "/Applications/sec-agent-gui"
	cp -R "SecAgent.app" "/Applications/"
	rm -rf "SecAgent.app" "Secure Secrets.app" sec-agent.app sec-agent-gui.app
	@echo "=== SecAgent.app installed into /Applications! ==="

package:
	@echo "=== Building Release Binaries & Tarballs for $(VERSION) ==="
	rm -rf dist && mkdir -p dist
	go build $(BUILD_FLAGS) $(RELEASE_LDFLAGS) -o dist/sec-agent ./cmd/sec-agent
	codesign --force --options runtime --sign - dist/sec-agent
	codesign --verify --strict dist/sec-agent
	cp README.md dist/README.md
	COPYFILE_DISABLE=1 tar -czf dist/sec-agent_$(VERSION)_darwin_arm64.tar.gz -C dist sec-agent README.md
	rm -f dist/sec-agent dist/README.md
	chmod +x scripts/privacy_audit.sh && ./scripts/privacy_audit.sh --archive dist/sec-agent_$(VERSION)_darwin_arm64.tar.gz
	cd dist && shasum -a 256 *.tar.gz > checksums.txt
	@echo "=== Release packages generated in dist/ ==="

clean:
	rm -rf bin sec sec-agent sec-agent-gui
	rm -rf sec-agent.app sec-agent-gui.app "Secure Secrets.app" "SecAgent.app"
	rm -rf ~/.config/sec/sec.sock ~/.config/sec-agent/sec-agent.sock

test:
	go test -v -p 1 ./...

verify-sip: build codesign
	@echo "Verifying codesign entitlements and flags..."
	codesign -d --verbose sec-agent
	@echo "Attempting to inspect with lldb (expected to fail if SIP is enabled and Hardened Runtime is active)..."
	@echo "Run: lldb -batch -o 'process launch' ./sec-agent"

privacy-check:
	@chmod +x scripts/privacy_audit.sh
	@if [ -d publish ]; then ./scripts/privacy_audit.sh publish; else ./scripts/privacy_audit.sh .; fi

sec-check: privacy-check
	@echo "=== Running Go Vet ==="
	go vet ./...
	@echo "=== Running Go Vulncheck ==="
	@if [ -f $$HOME/go/bin/govulncheck ]; then $$HOME/go/bin/govulncheck ./...; else govulncheck ./...; fi
	@echo "=== Running Go AST Security Checker (gosec) ==="
	@if [ -f $$HOME/go/bin/gosec ]; then $$HOME/go/bin/gosec -exclude=G115 ./...; else gosec -exclude=G115 ./...; fi

docs-build:
	@echo "=== Compiling ArchiMate 3.2 PlantUML Viewpoints to Pure-Vector SVG ==="
	@mkdir -p docs/architecture/diagrams/svg
	@if command -v plantuml >/dev/null 2>&1; then \
		for f in docs/architecture/diagrams/src/*.puml; do \
			[ -f "$$f" ] || continue; \
			base=$$(basename "$$f" .puml); \
			echo "  -> Rendering $$base.svg"; \
			plantuml -pipe -tsvg < "$$f" > "docs/architecture/diagrams/svg/$$base.svg"; \
		done; \
	else \
		echo "⚠️  plantuml not installed; keeping existing pre-rendered SVGs."; \
	fi
	@echo "=== Building Executive A4 Architecture PDF (pandoc + weasyprint) ==="
	@if command -v pandoc >/dev/null 2>&1 && command -v weasyprint >/dev/null 2>&1 && [ -f docs/architecture/ARCHITECTURE.md ]; then \
		pandoc docs/architecture/ARCHITECTURE.md \
			--from=gfm \
			--to=html5 \
			--standalone \
			--embed-resources \
			--resource-path=docs/architecture:docs:assets:. \
			--css=docs/architecture/pdf-style.css \
			--metadata title="sec-agent $(VERSION) — Enterprise Architecture & Security Design" \
			-o /tmp/sec-agent-architecture.html && \
		weasyprint /tmp/sec-agent-architecture.html docs/architecture/sec-agent-architecture.pdf && \
		rm -f /tmp/sec-agent-architecture.html && \
		echo "✅ Generated docs/architecture/sec-agent-architecture.pdf"; \
	else \
		echo "⚠️  pandoc/weasyprint or ARCHITECTURE.md missing; skipping PDF build."; \
	fi

sync:
	@echo "=== Cleaning old packages and stray binaries in publish/ ==="
	rm -rf publish/cmd publish/docs publish/assets publish/internal publish/backup publish/biometrics publish/config publish/crypto publish/daemon publish/keychain publish/store publish/main.go publish/main_test.go publish/migration_test.go publish/bin publish/gui publish/main publish/_CodeSignature publish/.private
	@echo "=== Syncing core codebase, docs, and public assets to publish/ ==="
	cp -r cmd docs assets internal scripts publish/
	rm -rf publish/docs/internal publish/docs/medium_article_* publish/docs/RFC_* publish/docs/publishing_and_development_workflows.md
	cp -r Formula .github go.mod go.sum Makefile LICENSE README.md CHANGELOG.md .gitignore publish/
	@echo "=== Running Privacy Audit & Sanity Build inside publish/ ==="
	chmod +x scripts/privacy_audit.sh && ./scripts/privacy_audit.sh publish
	cd publish && make build codesign && make sec-check && go test -v -p 1 ./...

release-brew: package
	@echo "=== Updating Homebrew Formula & Tap Repository ==="
	@SHA=$$(shasum -a 256 dist/sec-agent_$(VERSION)_darwin_arm64.tar.gz | awk '{print $$1}'); \
	sed -i '' "s|url \".*\"|url \"https://github.com/iafilius/sec-agent/releases/download/$(VERSION)/sec-agent_$(VERSION)_darwin_arm64.tar.gz\"|g" Formula/sec-agent.rb; \
	sed -i '' "s|sha256 \".*\"|sha256 \"$$SHA\"|g" Formula/sec-agent.rb; \
	sed -i '' "s|assert_match \".*\"|assert_match \"$(VERSION)\"|g" Formula/sec-agent.rb; \
	mkdir -p publish/Formula && cp Formula/sec-agent.rb publish/Formula/sec-agent.rb; \
	if [ -d "scratch/homebrew-tap" ]; then \
		cp Formula/sec-agent.rb scratch/homebrew-tap/Formula/sec-agent.rb; \
		git -C scratch/homebrew-tap pull --rebase origin main 2>/dev/null || true; \
		git -C scratch/homebrew-tap add Formula/sec-agent.rb; \
		git -C scratch/homebrew-tap commit -m "chore(brew): Update sec-agent formula to $(VERSION)" 2>/dev/null || true; \
		git -C scratch/homebrew-tap push origin main 2>/dev/null || true; \
	fi
