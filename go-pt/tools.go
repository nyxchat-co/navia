//go:build tools

package naviapt

// Keeps golang.org/x/mobile in go.mod at the pinned version: gomobile bind needs the bind
// package, and scripts/build-pt-*.sh install gomobile and gobind from that version.
import _ "golang.org/x/mobile/bind"
