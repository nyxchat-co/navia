package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func listening(port int) bool {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func TestRunReportsPortsAndEndsWhenStdinCloses(t *testing.T) {
	in, closeIn := io.Pipe()
	outR, outW := io.Pipe()
	status := make(chan int, 1)
	go func() { status <- run(nil, in, outW, make(chan struct{}), nil) }()

	var line ready
	if err := json.NewDecoder(bufio.NewReader(outR)).Decode(&line); err != nil {
		t.Fatal(err)
	}
	if line.V != protocolVersion || line.Error != "" || line.Snowflake == 0 || line.Webtunnel == 0 || line.Snowflake == line.Webtunnel {
		t.Fatalf("unexpected line %+v", line)
	}
	for _, port := range []int{line.Snowflake, line.Webtunnel} {
		if !listening(port) {
			t.Fatalf("port %d is not listening", port)
		}
	}

	_ = closeIn.Close()
	select {
	case code := <-status:
		if code != 0 {
			t.Fatalf("exit status %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not end after stdin closed")
	}
	for _, port := range []int{line.Snowflake, line.Webtunnel} {
		if listening(port) {
			t.Fatalf("port %d still listens after exit", port)
		}
	}
}

func TestRunOneTransportAndStop(t *testing.T) {
	stop := make(chan struct{})
	status := make(chan int, 1)
	in, _ := io.Pipe()
	outR, outW := io.Pipe()
	go func() { status <- run([]string{"-no-snowflake"}, in, outW, stop, nil) }()

	var line ready
	if err := json.NewDecoder(outR).Decode(&line); err != nil {
		t.Fatal(err)
	}
	if line.Snowflake != 0 || line.Webtunnel == 0 {
		t.Fatalf("unexpected line %+v", line)
	}
	close(stop)
	if code := <-status; code != 0 {
		t.Fatalf("exit status %d", code)
	}
}

func TestSilenceRedirectsStderrAndDropsPionSettings(t *testing.T) {
	saved := os.Stderr
	t.Cleanup(func() { os.Stderr = saved })
	t.Setenv("PION_LOG_TRACE", "all")
	t.Setenv("PION_LOG_DEBUG", "ice")

	silence()

	if os.Stderr == saved || os.Stderr.Name() != os.DevNull {
		t.Fatalf("stderr is %q", os.Stderr.Name())
	}
	if _, err := os.Stderr.WriteString("ice candidate 192.0.2.1\n"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"PION_LOG_TRACE", "PION_LOG_DEBUG"} {
		if v, ok := os.LookupEnv(name); ok {
			t.Fatalf("%s still set to %q", name, v)
		}
	}
}

func TestRunCallsAfterReadyOnceTheLineIsWritten(t *testing.T) {
	in, closeIn := io.Pipe()
	var out bytes.Buffer
	called := false
	done := make(chan int, 1)
	go func() {
		done <- run(nil, in, &out, make(chan struct{}), func() { called = true; _ = closeIn.Close() })
	}()
	if code := <-done; code != 0 {
		t.Fatalf("exit status %d", code)
	}
	if !called || !strings.HasPrefix(out.String(), `{"v":1,`) {
		t.Fatalf("called=%v out=%q", called, out.String())
	}
}

func TestRunRefusesBadArguments(t *testing.T) {
	for _, args := range [][]string{{"-bogus"}, {"extra"}, {"-no-snowflake", "-no-webtunnel"}} {
		var out bytes.Buffer
		if code := run(args, bytes.NewReader(nil), &out, make(chan struct{}), nil); code != 1 {
			t.Fatalf("%v: exit status %d", args, code)
		}
		if got := out.String(); got != "{\"v\":1,\"error\":\"usage\"}\n" {
			t.Fatalf("%v: %q", args, got)
		}
	}
}
