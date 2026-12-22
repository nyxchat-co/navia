//go:build !android

package naviapt

// quietPlatform does nothing off Android: host tests keep their output.
func quietPlatform() {}
