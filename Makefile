.PHONY: setup dev test build-android build-ios build-tor-android build-tor-ios build-pt-android build-pt-ios test-pt fmt clean help

# Default target
all: setup

## Help
help:
	@echo "Navia Development Commands:"
	@echo "  make setup        - Initial setup (install hooks, check tools)"
	@echo "  make dev         - Start development (setup + check)"
	@echo "  make test        - Run all tests"
	@echo "  make build-android - Build for Android (all architectures)"
	@echo "  make build-ios    - Build the iOS XCFramework and Swift bindings"
	@echo "  make build-tor-android - Build navia-tor (libnavia_tor.so, Kotlin bindings)"
	@echo "  make build-tor-ios     - Build navia-tor's dynamic XCFramework and Swift bindings"
	@echo "  make build-pt-android  - Build go-pt's navia-pt.aar (Snowflake and webtunnel clients)"
	@echo "  make build-pt-ios      - Build go-pt's static NaviaPT.xcframework"
	@echo "  make test-pt           - Run go-pt's tests"
	@echo "  make fmt         - Format all code"
	@echo "  make clean       - Clean build artifacts"

## Initial setup for new developers
setup:
	@echo "🚀 Setting up Navia development environment..."
	@cd rust/navia-core && cargo check
	@rusty-hook init
	@echo "✅ Setup complete! Git hooks installed."

## Start development
dev: setup
	@cd rust/navia-core && cargo check

## Run tests
test:
	@cd rust/navia-core && cargo test

## Build for Android
build-android:
	@cd scripts && ./build-for-android.sh --package

## Build for iOS (ios/build/navia_coreFFI.xcframework, ios/Navia/Generated)
build-ios:
	@./scripts/build-xcframework.sh

## Build navia-tor for Android (android/src/main/jniLibs/<abi>/libnavia_tor.so, uniffi.navia_tor)
build-tor-android:
	@./scripts/build-tor-for-android.sh

## Build navia-tor for iOS (ios/build/navia_torFFI.xcframework, ios/NaviaTor/Generated)
build-tor-ios:
	@./scripts/build-tor-xcframework.sh

## Build go-pt for Android (go-pt/build/android/navia-pt.aar)
build-pt-android:
	@./scripts/build-pt-android.sh

## Build go-pt for iOS (go-pt/build/ios/NaviaPT.xcframework)
build-pt-ios:
	@./scripts/build-pt-ios.sh

## Run go-pt's tests
test-pt:
	@cd go-pt && go vet ./... && go test -race ./...
	@./scripts/test-check-pt-licenses.sh

## Format code
fmt:
	@cd rust/navia-core && cargo fmt

## Clean build artifacts
clean:
	@cd rust && cargo clean
	@rm -rf android/build
	@rm -rf ios/build
	@rm -rf ios/Navia/Generated/*
	@rm -rf rust-tor/target
	@rm -rf go-pt/build
	@echo "✅ Clean complete!"