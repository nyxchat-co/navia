// Package naviapt runs the Snowflake and webtunnel pluggable transport clients in-process, each
// behind a SOCKS5 listener on 127.0.0.1 with an ephemeral port. Arti reaches a listener as an
// unmanaged transport (PtEndpoint{transport, port} in navia-tor's TorConfig): it sends the bridge
// line's arguments in the SOCKS5 username and password, as the pluggable transport specification
// describes, and goptlib's SOCKS server parses them.
//
// The API is shaped for gomobile bind: strings, ints, bools, errors, structs and one callback
// interface. Errors and LastError carry fixed codes only, never a bridge line, argument, URL,
// fingerprint or address. Nothing is logged unless the app sets a LogSink.
//
// The accept loops port the main functions of the upstream clients (Snowflake v2.15.4, BSD-3-Clause;
// webtunnel v0.0.7, MIT; see LICENSES.md). They never write the managed-transport stdout protocol.
package naviapt

import (
	"errors"
	"net"
	"sync"
	"time"

	pt "gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/goptlib"
)

// The transport names; they equal navia-tor's Transport::name() and the names in a bridge line.
const (
	TransportSnowflake = "snowflake"
	TransportWebtunnel = "webtunnel"
)

// The values State returns.
const (
	StateStopped = "stopped"
	StateRunning = "running"
	StateFailed  = "failed"
)

// The values LastError returns, and the text of the errors Start* returns.
const (
	errListenFailed  = "listen_failed"
	errAcceptFailed  = "accept_failed"
	errInvalidConfig = "invalid_config"
	errHandlerPanic  = "handler_panic"
)

var (
	errListen    = errors.New(errListenFailed)
	errBadConfig = errors.New(errInvalidConfig)
)

// acceptRetryDelay paces the accept loop after a temporary accept error.
const acceptRetryDelay = 50 * time.Millisecond

// stopWait bounds how long Stop waits for the accept loop and the handlers. The accept loop can sit
// in goptlib's SOCKS handshake with a silent local client for up to 5 s, and Stop closes the
// listener but not a connection that is already accepted.
var stopWait = 2 * time.Second

// run is one listening period of a transport: a listener, the handlers it spawned and the channel
// that tells them to stop.
type run struct {
	ln       *pt.SocksListener
	shutdown chan struct{}
	wg       sync.WaitGroup
	once     sync.Once
}

// wait blocks until the accept loop and every handler have ended, or for stopWait.
func (r *run) wait() {
	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(stopWait):
	}
}

// signal tells the accept loop and every handler to end; it does not wait.
func (r *run) signal() {
	r.once.Do(func() {
		close(r.shutdown)
		r.ln.Close()
	})
}

// instance is the state of one transport. All fields are guarded by mu.
type instance struct {
	cur     *run
	state   string
	lastErr string
}

var (
	// mu guards every instance and the logging configuration. It is never held while waiting for
	// handlers or while calling a LogSink.
	mu        sync.Mutex
	instances = map[string]*instance{
		TransportSnowflake: {state: StateStopped},
		TransportWebtunnel: {state: StateStopped},
	}
)

// handlerFunc serves one accepted SOCKS connection until it ends or the run is shut down.
type handlerFunc func(r *run, in *instance, conn *pt.SocksConn)

// start opens the listener of a transport that is not running and returns its port. The caller
// holds mu.
func start(transport string, handle handlerFunc) (int, error) {
	in := instances[transport]
	ln, err := pt.ListenSocks("tcp", "127.0.0.1:0")
	if err != nil {
		in.state = StateFailed
		in.lastErr = errListenFailed
		return 0, errListen
	}
	r := &run{ln: ln, shutdown: make(chan struct{})}
	in.cur = r
	in.state = StateRunning
	in.lastErr = ""
	r.wg.Add(1)
	go acceptLoop(r, in, handle)
	return r.port(), nil
}

func (r *run) port() int {
	return r.ln.Addr().(*net.TCPAddr).Port
}

// acceptLoop mirrors the upstream clients' socksAcceptLoop. An exit that Stop did not cause marks
// the transport failed.
func acceptLoop(r *run, in *instance, handle handlerFunc) {
	defer r.wg.Done()
	for {
		conn, err := r.ln.AcceptSocks()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				select {
				case <-r.shutdown:
					return
				case <-time.After(acceptRetryDelay):
				}
				continue
			}
			break
		}
		select {
		case <-r.shutdown:
			// The handshake outlasted Stop.
			conn.Close()
			return
		default:
		}
		r.wg.Add(1)
		go serve(r, in, handle, conn)
	}
	mu.Lock()
	if in.cur == r {
		in.cur = nil
		in.state = StateFailed
		in.lastErr = errAcceptFailed
	}
	mu.Unlock()
	r.signal()
}

// serve runs one handler. A panic in it is recorded and ends the connection, not the process.
func serve(r *run, in *instance, handle handlerFunc, conn *pt.SocksConn) {
	defer r.wg.Done()
	defer conn.Close()
	defer guard(in, nil)
	handle(r, in, conn)
}

// guard is deferred at the top of every goroutine this package starts. It records a panic as
// handler_panic and then runs onPanic, if any. It must be the deferred function itself, or
// recover returns nil.
func guard(in *instance, onPanic func()) {
	if recover() == nil {
		return
	}
	mu.Lock()
	in.lastErr = errHandlerPanic
	mu.Unlock()
	if onPanic != nil {
		onPanic()
	}
}

// Stop stops the transport: it closes the listener and every proxied connection and waits for the
// handlers, for 2 s at most. It is a no-op when the transport is stopped, and it clears a failed
// state. Work the transport started toward the network (a broker poll, a STUN probe) may finish on
// its own after Stop returns, so Stop is not a kill switch for network silence.
func Stop(transport string) {
	mu.Lock()
	in := instances[transport]
	if in == nil {
		mu.Unlock()
		return
	}
	if in.cur == nil {
		// A failed transport has no listener left to close.
		in.state = StateStopped
		mu.Unlock()
		return
	}
	r := in.cur
	in.cur = nil
	in.state = StateStopped
	mu.Unlock()
	r.signal()
	r.wait()
}

// StopAll stops both transports.
func StopAll() {
	Stop(TransportSnowflake)
	Stop(TransportWebtunnel)
}

// Port returns the loopback port the transport listens on, or 0 when it is not running.
func Port(transport string) int {
	mu.Lock()
	defer mu.Unlock()
	in := instances[transport]
	if in == nil || in.state != StateRunning {
		return 0
	}
	return in.cur.port()
}

// State returns StateStopped, StateRunning or StateFailed. A transport fails when its listener
// dies without Stop (the OS closed the socket, for example while the app was suspended); the app
// then starts it again and restarts Tor with the new port.
func State(transport string) string {
	mu.Lock()
	defer mu.Unlock()
	in := instances[transport]
	if in == nil {
		return StateStopped
	}
	return in.state
}

// LastError returns the code of the last failure of the transport (listen_failed, accept_failed,
// invalid_config or handler_panic), or "". The next successful Start clears it.
func LastError(transport string) string {
	mu.Lock()
	defer mu.Unlock()
	in := instances[transport]
	if in == nil {
		return ""
	}
	return in.lastErr
}
