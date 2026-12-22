// Command nyx-pt runs the Snowflake and webtunnel pluggable transport clients of package naviapt
// as a child process of the desktop app. The app starts it, reads one line from its stdout and
// points Arti at the two loopback SOCKS5 ports as unmanaged transports. It ends when its stdin
// closes, which is also what happens when the app dies, so it never outlives the app.
//
// The line is JSON, with a fixed shape:
//
//	{"v":1,"snowflake":51234,"webtunnel":51235}
//
// A transport that was not asked for has port 0. On failure the line is {"v":1,"error":"<code>"}
// with one of naviapt's fixed codes (listen_failed, accept_failed, invalid_config,
// handler_panic) or "usage", and the exit status is 1. Nothing else is written to stdout, and
// nothing is logged: no bridge line, URL or address ever leaves this process. Stderr goes to the
// null device before any transport starts, because the Snowflake library's WebRTC stack (pion)
// logs to it by default, ICE candidate addresses included, and reads PION_LOG_* to turn that up;
// stdout goes there once the line is written, so a full pipe can never stall a transport.
//
// A Go runtime inside the JVM fights over signal handlers, which is why this is a process and not
// a library. Only the two transports of naviapt are linked; there is no obfs4, meek or Lyrebird.
package main

import (
	"encoding/json"
	"flag"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	naviapt "github.com/nyxchat-co/navia/go-pt"
)

// protocolVersion is the "v" of the line on stdout.
const protocolVersion = 1

type ready struct {
	V         int    `json:"v"`
	Snowflake int    `json:"snowflake,omitempty"`
	Webtunnel int    `json:"webtunnel,omitempty"`
	Error     string `json:"error,omitempty"`
}

func main() {
	silence()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	stop := make(chan struct{})
	go func() {
		<-signals
		close(stop)
	}()
	line := os.Stdout
	os.Exit(run(os.Args[1:], os.Stdin, line, stop, func() { os.Stdout = devNull() }))
}

// devNull opens the null device; if that fails the process cannot promise silence, so it ends.
func devNull() *os.File {
	f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		os.Exit(1)
	}
	return f
}

// silence points os.Stderr at the null device and drops pion's log settings from the environment.
// It runs before any Start call, so every logger created afterwards writes nowhere.
func silence() {
	os.Stderr = devNull()
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "PION_LOG_") {
			_ = os.Unsetenv(name)
		}
	}
}

// run starts the transports named by args, reports their ports on stdout, calls afterReady (nil
// is fine) and returns when stdin reaches EOF or stop is closed. It returns the exit status.
func run(args []string, stdin io.Reader, stdout io.Writer, stop <-chan struct{}, afterReady func()) int {
	flags := flag.NewFlagSet("nyx-pt", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	noSnowflake := flags.Bool("no-snowflake", false, "do not start snowflake")
	noWebtunnel := flags.Bool("no-webtunnel", false, "do not start webtunnel")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || (*noSnowflake && *noWebtunnel) {
		return fail(stdout, "usage")
	}

	defer naviapt.StopAll()
	line := ready{V: protocolVersion}
	var err error
	if !*noSnowflake {
		if line.Snowflake, err = naviapt.StartSnowflake(nil); err != nil {
			return fail(stdout, err.Error())
		}
	}
	if !*noWebtunnel {
		if line.Webtunnel, err = naviapt.StartWebtunnel(); err != nil {
			return fail(stdout, err.Error())
		}
	}
	if err := json.NewEncoder(stdout).Encode(line); err != nil {
		return 1
	}
	if afterReady != nil {
		afterReady()
	}

	closed := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, stdin)
		close(closed)
	}()
	select {
	case <-closed:
	case <-stop:
	}
	return 0
}

func fail(stdout io.Writer, code string) int {
	_ = json.NewEncoder(stdout).Encode(ready{V: protocolVersion, Error: code})
	return 1
}
