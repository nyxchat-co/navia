//go:build android

package naviapt

import (
	"os"
	"sync"
)

var devNullOnce sync.Once

// quietPlatform points the os.Stdout and os.Stderr variables at /dev/null once. pion/logging
// writes its errors to os.Stderr, and gomobile copies both streams to logcat. A runtime crash
// trace still reaches logcat: the runtime writes to file descriptor 2 directly.
func quietPlatform() {
	devNullOnce.Do(func() {
		devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		if err != nil {
			return
		}
		os.Stdout = devNull
		os.Stderr = devNull
	})
}
