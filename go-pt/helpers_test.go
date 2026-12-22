package naviapt

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pt "gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/goptlib"
	sf "gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/v2/client/lib"
)

// artiSnowflakeSettings are the settings Arti sends for the first built-in Snowflake bridge line
// (the key=value words after the fingerprint, joined with ';'): 384 bytes, more than the 255 a
// SOCKS5 username holds.
const artiSnowflakeSettings = "fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72;" +
	"url=https://1098762253.rsc.cdn77.org/;fronts=www.cdn77.com,www.phpmyadmin.net;" +
	"ice=stun:stun.antisip.com:3478,stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478," +
	"stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.nextcloud.com:3478," +
	"stun:stun.bethesda.net:3478,stun:stun.nextcloud.com:443;utls-imitate=hellorandomizedalpn"

const testTimeout = 5 * time.Second

// isolate stops both transports after the test and restores the global logger and the seams.
func isolate(t *testing.T) {
	t.Helper()
	prevWriter, prevFlags, prevStdout := log.Writer(), log.Flags(), pt.Stdout
	prevSnowflake, prevWebtunnel := snowflakeNew, webtunnelDial
	t.Cleanup(func() {
		StopAll()
		SetLogSink(nil)
		snowflakeNew, webtunnelDial = prevSnowflake, prevWebtunnel
		log.SetOutput(prevWriter)
		log.SetFlags(prevFlags)
		pt.Stdout = prevStdout
	})
}

// echoConn returns a connection whose far end echoes everything.
func echoConn() net.Conn {
	a, b := net.Pipe()
	go func() {
		io.Copy(b, b)
		b.Close()
	}()
	return a
}

type fakeSnowflake struct{ conn net.Conn }

func (f fakeSnowflake) Dial() (net.Conn, error) { return f.conn, nil }

// seamSnowflake replaces the Snowflake client with an echo and reports each config it is built with.
func seamSnowflake() chan sf.ClientConfig {
	seen := make(chan sf.ClientConfig, 16)
	snowflakeNew = func(cfg sf.ClientConfig) (snowflakeDialer, error) {
		seen <- cfg
		return fakeSnowflake{echoConn()}, nil
	}
	return seen
}

// seamWebtunnel replaces the webtunnel dialer with an echo and reports each config it is called with.
func seamWebtunnel(err error) chan webtunnelConfig {
	seen := make(chan webtunnelConfig, 16)
	webtunnelDial = func(_ context.Context, cfg webtunnelConfig) (net.Conn, error) {
		seen <- cfg
		if err != nil {
			return nil, err
		}
		return echoConn(), nil
	}
	return seen
}

func mustStart(t *testing.T, transport string) int {
	t.Helper()
	var port int
	var err error
	switch transport {
	case TransportSnowflake:
		port, err = StartSnowflake(nil)
	case TransportWebtunnel:
		port, err = StartWebtunnel()
	}
	if err != nil {
		t.Fatalf("start %s: %v", transport, err)
	}
	return port
}

// splitSettings splits settings the way Arti does (tor-chanmgr proxied.rs): the first 255 bytes
// are the SOCKS5 username, the rest the password, or one NUL byte when nothing is left.
func splitSettings(settings string) (user, pass []byte) {
	b := []byte(settings)
	if len(b) <= 255 {
		return b, []byte{0}
	}
	return b[:255], b[255:]
}

// socksTarget encodes the CONNECT target of a SOCKS5 request.
func socksTarget(host string, port uint16) []byte {
	var out []byte
	ip := net.ParseIP(host)
	switch {
	case ip != nil && ip.To4() != nil:
		out = append([]byte{0x01}, ip.To4()...)
	case ip != nil:
		out = append([]byte{0x04}, ip.To16()...)
	default:
		out = append([]byte{0x03, byte(len(host))}, host...)
	}
	return binary.BigEndian.AppendUint16(out, port)
}

// socksConnect speaks SOCKS5 to a transport. A nil user means no authentication. It returns the
// connection and the reply code of the CONNECT.
func socksConnect(t *testing.T, port int, user, pass []byte, host string, tport uint16) (net.Conn, byte) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), testTimeout)
	if err != nil {
		t.Fatalf("dial transport: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(testTimeout))
	read := func(n int) []byte {
		buf := make([]byte, n)
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatalf("read %d bytes: %v", n, err)
		}
		return buf
	}
	if user == nil {
		conn.Write([]byte{5, 1, 0})
		if got := read(2); got[0] != 5 || got[1] != 0 {
			t.Fatalf("method reply %v", got)
		}
	} else {
		conn.Write([]byte{5, 1, 2})
		if got := read(2); got[0] != 5 || got[1] != 2 {
			t.Fatalf("method reply %v", got)
		}
		msg := append([]byte{1, byte(len(user))}, user...)
		msg = append(msg, byte(len(pass)))
		msg = append(msg, pass...)
		conn.Write(msg)
		if got := read(2); got[0] != 1 || got[1] != 0 {
			t.Fatalf("auth reply %v", got)
		}
	}
	conn.Write(append([]byte{5, 1, 0}, socksTarget(host, tport)...))
	reply := read(10)
	return conn, reply[1]
}

// expectEcho writes to conn and reads the same bytes back.
func expectEcho(t *testing.T, conn net.Conn) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(testTimeout))
	msg := []byte("hello through the transport")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(got) != string(msg) {
		t.Fatalf("echo %q, want %q", got, msg)
	}
}

func recv[T any](t *testing.T, ch chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(testTimeout):
		t.Fatal("timed out waiting for the seam")
		panic("unreachable")
	}
}

func expectNone[T any](t *testing.T, ch chan T) {
	t.Helper()
	select {
	case <-ch:
		t.Fatal("the seam was called")
	case <-time.After(100 * time.Millisecond):
	}
}

// testArgs parses "k=v;k=v" without goptlib's escaping rules, which the tests do not need.
func testArgs(settings string) pt.Args {
	args := pt.Args{}
	for _, kv := range strings.Split(settings, ";") {
		k, v, _ := strings.Cut(kv, "=")
		args.Add(k, v)
	}
	return args
}

// upstreamSnowflakeBridgeLine returns the first `Bridge snowflake` line of client/torrc in the
// Snowflake module this package is built against.
func upstreamSnowflakeBridgeLine(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("the go tool is not available")
	}
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}",
		"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/v2").Output()
	if err != nil {
		t.Skipf("go list: %v", err)
	}
	torrc, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(out)), "client", "torrc"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(torrc), "\n") {
		if strings.HasPrefix(line, "Bridge snowflake ") {
			return line
		}
	}
	t.Fatal("no Bridge snowflake line in client/torrc")
	return ""
}
