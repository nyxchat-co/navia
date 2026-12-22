package naviapt

import (
	"io"
	"log"
	"strings"
	"testing"
	"time"

	sf "gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/v2/client/lib"
)

type recordingSink struct {
	lines chan string
}

func newRecordingSink() *recordingSink { return &recordingSink{lines: make(chan string, 64)} }

func (s *recordingSink) WriteLog(line string) { s.lines <- line }

type blockingSink struct{ release chan struct{} }

func (s blockingSink) WriteLog(string) { <-s.release }

func TestQuietByDefault(t *testing.T) {
	isolate(t)
	log.SetOutput(&strings.Builder{})
	mustStart(t, TransportWebtunnel)
	if log.Writer() != io.Discard {
		t.Fatal("the global logger is not io.Discard after Start")
	}
	if log.Flags() != 0 {
		t.Fatalf("log flags %d", log.Flags())
	}
}

func TestLogSinkScrubsAndTurnsOff(t *testing.T) {
	isolate(t)
	sink := newRecordingSink()
	SetLogSink(sink)
	log.Printf("peer 203.0.113.7:443 ok")
	select {
	case line := <-sink.lines:
		if strings.Contains(line, "203.0.113.7") || !strings.Contains(line, "[scrubbed]") {
			t.Fatalf("the sink got %q", line)
		}
	case <-time.After(testTimeout):
		t.Fatal("no line reached the sink")
	}
	// A Start does not turn the sink off.
	mustStart(t, TransportWebtunnel)
	if log.Writer() == io.Discard {
		t.Fatal("Start dropped the sink")
	}

	SetLogSink(nil)
	if log.Writer() != io.Discard {
		t.Fatal("the global logger is not io.Discard after SetLogSink(nil)")
	}
	log.Printf("after off")
	select {
	case line := <-sink.lines:
		t.Fatalf("the removed sink got %q", line)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestBlockedSinkDoesNotBlockLogging(t *testing.T) {
	isolate(t)
	release := make(chan struct{})
	defer close(release)
	SetLogSink(blockingSink{release})
	done := make(chan struct{})
	go func() {
		for i := 0; i < 10*sinkQueueLen; i++ {
			log.Printf("line %d\n", i)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(testTimeout):
		t.Fatal("log.Printf blocked on a stuck sink")
	}
}

func TestErrorsCarryNoSecrets(t *testing.T) {
	isolate(t)
	secrets := []string{"secret-broker.invalid", "FEEDFACEFEEDFACE", "203.0.113.7"}
	sink := newRecordingSink()
	SetLogSink(sink)
	seamSnowflake()
	seamWebtunnel(io.ErrUnexpectedEOF)
	snowflakePort := mustStart(t, TransportSnowflake)
	webtunnelPort := mustStart(t, TransportWebtunnel)

	for _, settings := range []string{
		"url=https://secret-broker.invalid/;fingerprint=FEEDFACEFEEDFACE;sqsqueue=https://203.0.113.7/q",
		"url=http://secret-broker.invalid/;fingerprint=FEEDFACEFEEDFACE",
		"url=https://secret-broker.invalid/;max=abc",
		"url=https://secret-broker.invalid/;covertdtls-config=mimic",
	} {
		user, pass := splitSettings(settings)
		conn, code := socksConnect(t, snowflakePort, user, pass, "203.0.113.7", 80)
		conn.Close()
		if code == 0 {
			t.Fatalf("%q was granted", settings)
		}
		_, err := snowflakeConfigFromArgs(mustBase(t), testArgs(settings))
		if err == nil {
			t.Fatalf("%q was accepted", settings)
		}
		assertNoSecrets(t, err.Error(), secrets)
	}
	for _, settings := range []string{
		"url=https://secret-broker.invalid/p",
		"url=ftp://secret-broker.invalid/p",
		"url=https://secret-broker.invalid/p;cert=%%%",
	} {
		user, pass := splitSettings(settings)
		conn, code := socksConnect(t, webtunnelPort, user, pass, "203.0.113.7", 443)
		conn.Close()
		if code == 0 {
			t.Fatalf("%q was granted", settings)
		}
		if _, err := webtunnelConfigFromArgs(testArgs(settings)); err != nil {
			assertNoSecrets(t, err.Error(), secrets)
		}
	}

	// A running transport ignores the config of a second Start; a stopped one rejects an http broker.
	if _, err := StartSnowflake(&SnowflakeConfig{BrokerURL: "http://secret-broker.invalid/"}); err != nil {
		t.Fatalf("a running transport must ignore cfg: %v", err)
	}
	Stop(TransportSnowflake)
	_, err := StartSnowflake(&SnowflakeConfig{BrokerURL: "http://secret-broker.invalid/"})
	if err == nil {
		t.Fatal("an http broker was accepted")
	}
	assertNoSecrets(t, err.Error(), secrets)
	assertNoSecrets(t, LastError(TransportSnowflake), secrets)

	// Nothing of ours logged any of it.
	Stop(TransportWebtunnel)
	for {
		select {
		case line := <-sink.lines:
			assertNoSecrets(t, line, secrets)
		case <-time.After(200 * time.Millisecond):
			return
		}
	}
}

func assertNoSecrets(t *testing.T, text string, secrets []string) {
	t.Helper()
	for _, s := range secrets {
		if strings.Contains(text, s) {
			t.Fatalf("%q contains %q", text, s)
		}
	}
}

func mustBase(t *testing.T) (cfg sf.ClientConfig) {
	t.Helper()
	cfg, err := snowflakeBaseConfig(nil)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}
