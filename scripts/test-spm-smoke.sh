#!/bin/bash

# Runs ios/SPMSmoke on a simulator and links it for a device. Build navia_coreFFI.xcframework and
# navia_torFFI.xcframework first.
#
# Usage: scripts/test-spm-smoke.sh      (needs Xcode with an iPhone simulator, and jq)

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../ios/SPMSmoke"

# The first iPhone on the newest iOS runtime the active Xcode can run: the simulators of a machine
# change, so no name/OS pair is hard-coded. A newer Xcode installed beside the active one lists its
# runtimes too, and xcodebuild rejects a runtime newer than its SDK's major version. The floor is
# the iOS 17 platform of Package.swift.
MIN_IOS_MAJOR=17
SDK_VERSION=$(xcrun --sdk iphonesimulator --show-sdk-version) || {
    echo "ERROR: the active Xcode ($(xcode-select -p)) has no iphonesimulator SDK" >&2
    exit 1
}
SDK_MAJOR=${SDK_VERSION%%.*}
case "$SDK_MAJOR" in
    ''|*[!0-9]*)
        echo "ERROR: xcrun reported iphonesimulator SDK version '$SDK_VERSION'" >&2
        exit 1
        ;;
esac
SIMULATOR=$(xcrun simctl list devices available -j | jq -r --argjson sdk "$SDK_MAJOR" --argjson min "$MIN_IOS_MAJOR" '
    [ .devices
      | to_entries[]
      | select(.key | test("SimRuntime\\.iOS-[0-9]"))
      | { version: (.key | capture("iOS-(?<v>[0-9-]+)$").v | split("-") | map(tonumber)),
          iphones: [ .value[] | select(.name | startswith("iPhone")) ] }
      | select(.version[0] >= $min and .version[0] <= $sdk)
      | select(.iphones | length > 0) ]
    | sort_by(.version)
    | last
    | if . == null then empty
      else "\(.iphones[0].udid)\t\(.iphones[0].name), iOS \(.version | map(tostring) | join("."))"
      end')
if [ -z "$SIMULATOR" ]; then
    echo "ERROR: no available iPhone simulator on an iOS runtime from ${MIN_IOS_MAJOR}.0 to ${SDK_MAJOR}.x (iphonesimulator SDK ${SDK_VERSION}). Available devices follow." >&2
    xcrun simctl list devices available
    exit 1
fi
IFS=$'\t' read -r SIMULATOR_ID SIMULATOR_NAME <<< "$SIMULATOR"
echo "Running SPMSmoke on $SIMULATOR_NAME ($SIMULATOR_ID)"
xcodebuild test -scheme SPMSmoke -destination "platform=iOS Simulator,id=$SIMULATOR_ID"

# The simulator test links only the ios-arm64-simulator slice. This links the same test bundle
# against the ios-arm64 device slice, without a device or signing, so a device slice built for the
# wrong platform or missing a symbol the bindings reference fails here and not at the first device
# build of an app.
xcodebuild build-for-testing -scheme SPMSmoke -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO
