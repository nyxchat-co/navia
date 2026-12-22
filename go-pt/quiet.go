package naviapt

import (
	"bytes"
	"io"
	"log"

	pt "gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/goptlib"
	"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/ptutil/safelog"
)

// sinkQueueLen bounds the log lines waiting for the sink; a full queue drops lines.
const sinkQueueLen = 256

// LogSink receives the library's log lines, scrubbed of IP addresses by the Snowflake project's
// scrubber. It is for debugging: a line can still name the broker or a front domain. WriteLog is
// called from one goroutine of this package, never from a transport goroutine.
type LogSink interface {
	WriteLog(line string)
}

// sinkWriter queues lines for a LogSink. It never blocks the writer: a full queue drops the line.
type sinkWriter struct {
	sink  LogSink
	lines chan string
	stop  chan struct{}
}

func newSinkWriter(sink LogSink) *sinkWriter {
	w := &sinkWriter{sink: sink, lines: make(chan string, sinkQueueLen), stop: make(chan struct{})}
	go w.drain()
	return w
}

func (w *sinkWriter) Write(p []byte) (int, error) {
	for _, line := range bytes.Split(p, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		select {
		case w.lines <- string(line):
		default:
		}
	}
	return len(p), nil
}

func (w *sinkWriter) drain() {
	for {
		select {
		case line := <-w.lines:
			w.deliver(line)
		case <-w.stop:
			return
		}
	}
}

// deliver calls the sink; a panic in it is not allowed to end the process.
func (w *sinkWriter) deliver(line string) {
	defer func() { _ = recover() }()
	w.sink.WriteLog(line)
}

// logWriter is the current output of the global logger: io.Discard, or a scrubber in front of the
// sink. Guarded by mu.
var (
	logSink     *sinkWriter
	logScrubber *safelog.LogScrubber
)

// SetLogSink sets the receiver of the library's log lines, or turns logging off with nil (the
// default). The Snowflake library and its dependencies log through Go's global logger, including
// broker and ICE server URLs, so a sink is for debugging only.
func SetLogSink(sink LogSink) {
	mu.Lock()
	defer mu.Unlock()
	if logSink != nil {
		close(logSink.stop)
		logSink, logScrubber = nil, nil
	}
	if sink != nil {
		logSink = newSinkWriter(sink)
		logScrubber = &safelog.LogScrubber{Output: logSink}
	}
	quiet()
}

// quiet routes everything the library and its dependencies write to the global logger, to
// pt.Stdout and, on Android, to os.Stdout and os.Stderr, away from the platform log (gomobile
// copies all three to logcat or os_log). It runs at every Start and from SetLogSink, with mu held,
// not from init: gomobile's own init runs after this package's and replaces the log output.
func quiet() {
	pt.Stdout = io.Discard
	log.SetFlags(0)
	if logScrubber != nil {
		log.SetOutput(logScrubber)
	} else {
		log.SetOutput(io.Discard)
	}
	quietPlatform()
}
