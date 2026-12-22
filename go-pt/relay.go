package naviapt

import (
	"io"
	"net"
	"sync"
)

// relay copies between the SOCKS connection and the transport connection until one side ends or
// the run is shut down, then closes both. It returns as soon as the SOCKS side is closed: the
// transport connection is closed in a goroutine of its own, because Snowflake's Close waits for a
// broker poll that can be in flight for a long time, and the copy goroutines are not waited for,
// because the read from the transport connection stays blocked until that Close returns.
func relay(r *run, in *instance, socks, upstream net.Conn) {
	closed := make(chan struct{})
	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			socks.Close()
			close(closed)
			go func() {
				defer guard(in, nil)
				upstream.Close()
			}()
		})
	}

	for _, c := range [2][2]net.Conn{{upstream, socks}, {socks, upstream}} {
		dst, src := c[0], c[1]
		go func() {
			defer guard(in, closeBoth)
			// The error is dropped: it can carry addresses, and a closed connection is the normal end.
			_, _ = io.Copy(dst, src)
			closeBoth()
		}()
	}

	select {
	case <-closed:
	case <-r.shutdown:
		closeBoth()
	}
}
