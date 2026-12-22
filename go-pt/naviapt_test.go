package naviapt

import (
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	sf "gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/v2/client/lib"
)

var transports = []string{TransportSnowflake, TransportWebtunnel}

func TestStartStopIdempotent(t *testing.T) {
	for _, transport := range transports {
		t.Run(transport, func(t *testing.T) {
			isolate(t)
			if State(transport) != StateStopped || Port(transport) != 0 {
				t.Fatalf("initial state %q port %d", State(transport), Port(transport))
			}
			port := mustStart(t, transport)
			if port < 1 || port > 65535 {
				t.Fatalf("port %d", port)
			}
			c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), testTimeout)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			c.Close()
			if State(transport) != StateRunning || Port(transport) != port {
				t.Fatalf("state %q port %d", State(transport), Port(transport))
			}
			if again := mustStart(t, transport); again != port {
				t.Fatalf("second start returned %d, want %d", again, port)
			}

			Stop(transport)
			if State(transport) != StateStopped || Port(transport) != 0 {
				t.Fatalf("after stop: state %q port %d", State(transport), Port(transport))
			}
			if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second); err == nil {
				c.Close()
				t.Fatal("the stopped transport still accepts")
			}
			Stop(transport)
			if State(transport) != StateStopped {
				t.Fatalf("second stop changed the state to %q", State(transport))
			}

			if mustStart(t, transport) == 0 || State(transport) != StateRunning {
				t.Fatal("restart failed")
			}
		})
	}
}

func TestStopAll(t *testing.T) {
	isolate(t)
	mustStart(t, TransportSnowflake)
	mustStart(t, TransportWebtunnel)
	StopAll()
	for _, transport := range transports {
		if State(transport) != StateStopped || Port(transport) != 0 {
			t.Fatalf("%s: state %q port %d", transport, State(transport), Port(transport))
		}
	}
}

func TestUnknownTransport(t *testing.T) {
	Stop("obfs4")
	if Port("obfs4") != 0 || State("obfs4") != StateStopped || LastError("obfs4") != "" {
		t.Fatal("an unknown transport must read as stopped")
	}
}

func TestListensOnLoopbackOnly(t *testing.T) {
	for _, transport := range transports {
		isolate(t)
		port := mustStart(t, transport)
		mu.Lock()
		addr := instances[transport].cur.ln.Addr().(*net.TCPAddr)
		mu.Unlock()
		if !addr.IP.Equal(net.IPv4(127, 0, 0, 1)) || addr.Port != port {
			t.Fatalf("%s listens on %v, want 127.0.0.1:%d", transport, addr, port)
		}
		StopAll()
	}
}

func TestStartSnowflakeInvalidConfig(t *testing.T) {
	isolate(t)
	for _, cfg := range []*SnowflakeConfig{
		{BrokerURL: "http://broker.invalid/"},
		{BrokerURL: "::"},
		{Max: 9},
		{Max: -1},
	} {
		port, err := StartSnowflake(cfg)
		if err == nil || err.Error() != "invalid_config" || port != 0 {
			t.Fatalf("StartSnowflake(%+v) = %d, %v", cfg, port, err)
		}
		if State(TransportSnowflake) != StateStopped || LastError(TransportSnowflake) != "invalid_config" {
			t.Fatalf("state %q, last error %q", State(TransportSnowflake), LastError(TransportSnowflake))
		}
	}
	if _, err := StartSnowflake(&SnowflakeConfig{BrokerURL: "https://broker.example/", Max: 2}); err != nil {
		t.Fatalf("a valid config: %v", err)
	}
	if LastError(TransportSnowflake) != "" {
		t.Fatalf("last error %q after a successful start", LastError(TransportSnowflake))
	}
}

// Arti sends the bridge line's settings as the SOCKS5 username and password; this is the contract
// of tor-ptmgr (config.rs: SOCKS5, loopback) and tor-chanmgr (proxied.rs).
func TestArtiSocksContract(t *testing.T) {
	t.Run("settings over 255 bytes split into username and password", func(t *testing.T) {
		isolate(t)
		seen := seamSnowflake()
		port := mustStart(t, TransportSnowflake)
		if len(artiSnowflakeSettings) != 384 {
			t.Fatalf("settings are %d bytes, want 384 (the built-in line)", len(artiSnowflakeSettings))
		}
		user, pass := splitSettings(artiSnowflakeSettings)
		if len(user) != 255 || len(pass) != 129 {
			t.Fatalf("split %d + %d", len(user), len(pass))
		}
		conn, code := socksConnect(t, port, user, pass, "192.0.2.3", 80)
		if code != 0 {
			t.Fatalf("reply code %d", code)
		}
		cfg := recv(t, seen)
		if cfg.BrokerURL != "https://1098762253.rsc.cdn77.org/" {
			t.Errorf("broker URL %q", cfg.BrokerURL)
		}
		if strings.Join(cfg.FrontDomains, ",") != "www.cdn77.com,www.phpmyadmin.net" {
			t.Errorf("fronts %v", cfg.FrontDomains)
		}
		if len(cfg.ICEAddresses) != 8 || cfg.ICEAddresses[0] != "stun:stun.antisip.com:3478" || cfg.ICEAddresses[7] != "stun:stun.nextcloud.com:443" {
			t.Errorf("ice %v", cfg.ICEAddresses)
		}
		if cfg.UTLSClientID != "hellorandomizedalpn" {
			t.Errorf("utls %q", cfg.UTLSClientID)
		}
		if cfg.BridgeFingerprint != "2B280B23E1107BB62ABFC40DDCC8824814F80A72" {
			t.Errorf("fingerprint %q", cfg.BridgeFingerprint)
		}
		if cfg.SQSQueueURL != "" || cfg.SQSCredsStr != "" || cfg.CovertDTLSConfig != "" || cfg.CovertDTLSFingerprint != "" {
			t.Errorf("rejected fields set: %+v", cfg)
		}
		expectEcho(t, conn)
	})

	t.Run("settings up to 255 bytes use a NUL password", func(t *testing.T) {
		isolate(t)
		seen := seamSnowflake()
		port := mustStart(t, TransportSnowflake)
		user, pass := splitSettings("fingerprint=ABCD;url=https://front.example/;max=2")
		if len(pass) != 1 || pass[0] != 0 {
			t.Fatalf("password %v", pass)
		}
		conn, code := socksConnect(t, port, user, pass, "192.0.2.4", 80)
		if code != 0 {
			t.Fatalf("reply code %d", code)
		}
		cfg := recv(t, seen)
		if cfg.BrokerURL != "https://front.example/" || cfg.Max != 2 || cfg.BridgeFingerprint != "ABCD" {
			t.Errorf("config %+v", cfg)
		}
		expectEcho(t, conn)
	})

	t.Run("IPv6 target", func(t *testing.T) {
		isolate(t)
		seen := seamWebtunnel(nil)
		port := mustStart(t, TransportWebtunnel)
		// Webtunnel bridge lines carry a dummy IPv6 address; the bridge is named by url.
		user, pass := splitSettings("url=https://bridge.example/secret-path;servername=cover.example")
		conn, code := socksConnect(t, port, user, pass, "2001:db8::1", 443)
		if code != 0 {
			t.Fatalf("reply code %d", code)
		}
		cfg := recv(t, seen)
		want := webtunnelConfig{Host: "bridge.example", Port: "443", TLS: true, Path: "secret-path", ServerName: "cover.example"}
		if cfg != want {
			t.Errorf("config %+v, want %+v", cfg, want)
		}
		expectEcho(t, conn)
	})
}

func TestNoAuthUsesDefaults(t *testing.T) {
	isolate(t)
	seen := seamSnowflake()
	port := mustStart(t, TransportSnowflake)
	conn, code := socksConnect(t, port, nil, nil, "192.0.2.3", 80)
	if code != 0 {
		t.Fatalf("reply code %d", code)
	}
	cfg := recv(t, seen)
	def := DefaultSnowflakeConfig()
	if cfg.BrokerURL != def.BrokerURL || strings.Join(cfg.FrontDomains, ",") != def.Fronts ||
		strings.Join(cfg.ICEAddresses, ",") != def.ICEServers || cfg.UTLSClientID != def.UTLSImitate ||
		cfg.Max != def.Max || cfg.AmpCacheURL != "" {
		t.Fatalf("config %+v does not match the defaults %+v", cfg, def)
	}
	expectEcho(t, conn)
}

func TestSnowflakeRejectsDangerousArgs(t *testing.T) {
	for _, args := range []string{
		"sqsqueue=x",
		"sqscreds=x",
		"covertdtls-config=mimic",
		"covertdtls-fingerprint=00",
		"url=",
		"url=http://a.invalid/",
		"url=::",
		"max=abc",
		"max=0",
		"max=999",
	} {
		t.Run(args, func(t *testing.T) {
			isolate(t)
			seen := seamSnowflake()
			port := mustStart(t, TransportSnowflake)
			user, pass := splitSettings(args)
			conn, code := socksConnect(t, port, user, pass, "192.0.2.3", 80)
			if code == 0 {
				t.Fatal("the request was granted")
			}
			conn.Close()
			expectNone(t, seen)

			// The listener survived (and so did this process: no log.Fatal was reached).
			user, pass = splitSettings("url=https://ok.example/")
			conn, code = socksConnect(t, port, user, pass, "192.0.2.3", 80)
			if code != 0 {
				t.Fatalf("the next request got reply code %d", code)
			}
			recv(t, seen)
			expectEcho(t, conn)
		})
	}
}

func TestSnowflakeConfigFromArgs(t *testing.T) {
	base, err := snowflakeBaseConfig(nil)
	if err != nil {
		t.Fatal(err)
	}
	apply := func(settings string) (c struct {
		Fronts, ICE, Amp, Broker, UTLS, FP string
		NoSNI                              bool
		Max                                int
	}) {
		cfg, err := snowflakeConfigFromArgs(base, testArgs(settings))
		if err != nil {
			t.Fatalf("%q: %v", settings, err)
		}
		if cfg.SQSQueueURL != "" || cfg.SQSCredsStr != "" || cfg.CovertDTLSConfig != "" || cfg.CovertDTLSFingerprint != "" {
			t.Fatalf("%q: rejected fields set", settings)
		}
		c.Fronts, c.ICE = strings.Join(cfg.FrontDomains, "|"), strings.Join(cfg.ICEAddresses, "|")
		c.Amp, c.Broker, c.UTLS, c.FP = cfg.AmpCacheURL, cfg.BrokerURL, cfg.UTLSClientID, cfg.BridgeFingerprint
		c.NoSNI, c.Max = cfg.UTLSRemoveSNI, cfg.Max
		return c
	}

	if got := apply("fronts=a.example,b.example;front=c.example"); got.Fronts != "a.example|b.example" {
		t.Errorf("fronts must win over front: %q", got.Fronts)
	}
	if got := apply("front=c.example"); got.Fronts != "c.example" {
		t.Errorf("front alone: %q", got.Fronts)
	}
	if got := apply("ice=stun:a:1,stun:b:2"); got.ICE != "stun:a:1|stun:b:2" {
		t.Errorf("ice: %q", got.ICE)
	}
	for _, v := range []string{"yes", "true", "TRUE"} {
		if !apply("utls-nosni=" + v).NoSNI {
			t.Errorf("utls-nosni=%s did not set the flag", v)
		}
	}
	if apply("utls-nosni=no").NoSNI {
		t.Error("utls-nosni=no set the flag")
	}
	if got := apply("ampcache=https://amp.example/"); got.Amp != "https://amp.example/" {
		t.Errorf("ampcache: %q", got.Amp)
	}
	if got := apply("utls-imitate=hellochrome_auto;fingerprint=AA;max=3;url=https://b.example/"); got.UTLS != "hellochrome_auto" ||
		got.FP != "AA" || got.Max != 3 || got.Broker != "https://b.example/" {
		t.Errorf("overrides: %+v", got)
	}
	got := apply("unknown=1;also=2")
	def := DefaultSnowflakeConfig()
	if got.Broker != def.BrokerURL || got.Fronts != strings.ReplaceAll(def.Fronts, ",", "|") || got.Max != def.Max {
		t.Errorf("unknown keys changed the config: %+v", got)
	}
	if _, err := snowflakeConfigFromArgs(base, testArgs("sqsqueue=x")); err == nil {
		t.Error("sqsqueue accepted")
	}
}

func TestDefaultsMatchUpstreamTorrc(t *testing.T) {
	line := upstreamSnowflakeBridgeLine(t)
	kv := map[string]string{}
	for _, word := range strings.Fields(line)[4:] {
		k, v, _ := strings.Cut(word, "=")
		kv[k] = v
	}
	def := DefaultSnowflakeConfig()
	if kv["url"] != def.BrokerURL || kv["fronts"] != def.Fronts || kv["ice"] != def.ICEServers || kv["utls-imitate"] != def.UTLSImitate {
		t.Fatalf("the defaults differ from the first Bridge snowflake line of the pinned client/torrc:\nline: %v\ndefaults: %+v", kv, def)
	}
	if def.Max != 1 || def.AmpCacheURL != "" {
		t.Fatalf("defaults: %+v", def)
	}
}

func TestWebtunnelGrantAfterDial(t *testing.T) {
	t.Run("dial succeeds", func(t *testing.T) {
		isolate(t)
		seen := seamWebtunnel(nil)
		port := mustStart(t, TransportWebtunnel)
		user, pass := splitSettings("url=https://bridge.example/p")
		conn, code := socksConnect(t, port, user, pass, "2001:db8::1", 443)
		if code != 0 {
			t.Fatalf("reply code %d", code)
		}
		recv(t, seen)
		expectEcho(t, conn)
	})
	t.Run("dial fails", func(t *testing.T) {
		isolate(t)
		seen := seamWebtunnel(io.ErrUnexpectedEOF)
		port := mustStart(t, TransportWebtunnel)
		user, pass := splitSettings("url=https://bridge.example/p")
		conn, code := socksConnect(t, port, user, pass, "2001:db8::1", 443)
		if code == 0 {
			t.Fatal("the request was granted")
		}
		conn.Close()
		recv(t, seen)
	})
	t.Run("bad arguments never dial", func(t *testing.T) {
		isolate(t)
		seen := seamWebtunnel(nil)
		port := mustStart(t, TransportWebtunnel)
		user, pass := splitSettings("url=ftp://bridge.example/p")
		_, code := socksConnect(t, port, user, pass, "2001:db8::1", 443)
		if code == 0 {
			t.Fatal("the request was granted")
		}
		expectNone(t, seen)
	})
}

func TestStopClosesConnections(t *testing.T) {
	for _, transport := range transports {
		t.Run(transport, func(t *testing.T) {
			isolate(t)
			seamSnowflake()
			seamWebtunnel(nil)
			port := mustStart(t, transport)
			user, pass := splitSettings("url=https://ok.example/")
			conn, code := socksConnect(t, port, user, pass, "192.0.2.3", 80)
			if code != 0 {
				t.Fatalf("reply code %d", code)
			}
			expectEcho(t, conn)

			stopped := make(chan struct{})
			go func() {
				Stop(transport)
				close(stopped)
			}()
			select {
			case <-stopped:
			case <-time.After(2 * time.Second):
				t.Fatal("Stop did not return within 2 s")
			}
			conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("read after Stop: %v, want EOF", err)
			}
		})
	}
}

// slowCloseConn is a transport connection whose Close does not return until release is closed, as
// Snowflake's does while a broker poll is in flight. Reads stay blocked until the Close has gone
// through.
type slowCloseConn struct {
	net.Conn
	release chan struct{}
}

func (c slowCloseConn) Close() error {
	<-c.release
	return c.Conn.Close()
}

func TestStopDoesNotWaitForTransportClose(t *testing.T) {
	isolate(t)
	prevWait := stopWait
	stopWait = time.Minute
	t.Cleanup(func() { stopWait = prevWait })
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	snowflakeNew = func(cfg sf.ClientConfig) (snowflakeDialer, error) {
		return fakeSnowflake{slowCloseConn{echoConn(), release}}, nil
	}
	port := mustStart(t, TransportSnowflake)
	user, pass := splitSettings("url=https://ok.example/")
	conn, code := socksConnect(t, port, user, pass, "192.0.2.3", 80)
	if code != 0 {
		t.Fatalf("reply code %d", code)
	}
	expectEcho(t, conn)

	stopped := make(chan struct{})
	go func() {
		Stop(TransportSnowflake)
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop waited for the transport connection to close")
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read after Stop: %v, want EOF", err)
	}
}

func TestStopIsBoundedByASilentClient(t *testing.T) {
	for _, transport := range transports {
		t.Run(transport, func(t *testing.T) {
			isolate(t)
			prevWait := stopWait
			stopWait = 300 * time.Millisecond
			t.Cleanup(func() { stopWait = prevWait })
			port := mustStart(t, transport)
			// The client connects and says nothing: the accept loop sits in goptlib's SOCKS
			// handshake, which only gives up after 5 s.
			c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), testTimeout)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			time.Sleep(100 * time.Millisecond)

			stopped := make(chan struct{})
			go func() {
				Stop(transport)
				close(stopped)
			}()
			select {
			case <-stopped:
			case <-time.After(2 * time.Second):
				t.Fatal("Stop was not bounded by stopWait")
			}
			if State(transport) != StateStopped || Port(transport) != 0 {
				t.Fatalf("state %q, port %d", State(transport), Port(transport))
			}
		})
	}
}

func TestStateFailedOnListenerDeath(t *testing.T) {
	for _, transport := range transports {
		t.Run(transport, func(t *testing.T) {
			isolate(t)
			seamSnowflake()
			seamWebtunnel(nil)
			mustStart(t, transport)
			mu.Lock()
			instances[transport].cur.ln.Close()
			mu.Unlock()

			deadline := time.Now().Add(testTimeout)
			for State(transport) != StateFailed {
				if time.Now().After(deadline) {
					t.Fatalf("state %q, want failed", State(transport))
				}
				time.Sleep(10 * time.Millisecond)
			}
			if LastError(transport) != "accept_failed" || Port(transport) != 0 {
				t.Fatalf("last error %q, port %d", LastError(transport), Port(transport))
			}

			port := mustStart(t, transport)
			if State(transport) != StateRunning || LastError(transport) != "" {
				t.Fatalf("after restart: state %q, last error %q", State(transport), LastError(transport))
			}
			c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), testTimeout)
			if err != nil {
				t.Fatalf("dial after restart: %v", err)
			}
			c.Close()
		})
	}
}

func TestHandlerPanicIsRecorded(t *testing.T) {
	isolate(t)
	snowflakeNew = func(cfg sf.ClientConfig) (snowflakeDialer, error) { return panicDialer{}, nil }
	port := mustStart(t, TransportSnowflake)
	user, pass := splitSettings("url=https://ok.example/")
	conn, code := socksConnect(t, port, user, pass, "192.0.2.3", 80)
	if code != 0 {
		t.Fatalf("reply code %d", code)
	}
	conn.SetReadDeadline(time.Now().Add(testTimeout))
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read after the panic: %v, want EOF", err)
	}
	deadline := time.Now().Add(testTimeout)
	for LastError(TransportSnowflake) != "handler_panic" {
		if time.Now().After(deadline) {
			t.Fatalf("last error %q", LastError(TransportSnowflake))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if State(TransportSnowflake) != StateRunning {
		t.Fatalf("a handler panic changed the state to %q", State(TransportSnowflake))
	}
}

type panicDialer struct{}

func (panicDialer) Dial() (net.Conn, error) { panic("boom") }
