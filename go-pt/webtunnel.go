// The accept loop, argument handling and dialing below are ported from main/client/main.go and
// main/client/transport.go of webtunnel v0.0.7
// (gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/webtunnel), whose client is a
// main package and cannot be imported. It is distributed under this licence:
//
//	Copyright 2022 The Tor Project
//
//	Permission is hereby granted, free of charge, to any person obtaining a copy of this software
//	and associated documentation files (the "Software"), to deal in the Software without
//	restriction, including without limitation the rights to use, copy, modify, merge, publish,
//	distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the
//	Software is furnished to do so, subject to the following conditions:
//
//	The above copyright notice and this permission notice shall be included in all copies or
//	substantial portions of the Software.
//
//	THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING
//	BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
//	NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
//	DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
//	OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

package naviapt

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/url"
	"strings"
	"time"

	pt "gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/goptlib"
	"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/webtunnel/transport/httpupgrade"
	"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/webtunnel/transport/tls"
)

// webtunnelTimeout bounds the TCP connect, and separately the TLS and HTTP upgrade handshake.
const webtunnelTimeout = 30 * time.Second

var errBadWebtunnelArgs = errors.New("invalid webtunnel arguments")

// webtunnelConfig is what one SOCKS request asks for: the bridge's https (or http) URL, split.
type webtunnelConfig struct {
	Host         string
	Port         string
	TLS          bool
	Path         string
	ServerName   string
	ApprovedCert string
}

// StartWebtunnel starts the webtunnel client's SOCKS5 listener on 127.0.0.1 and returns its port.
// While the client runs, a second call returns the same port. The only error is the code
// listen_failed. The bridge is named per connection, by the `url` argument of the bridge line.
func StartWebtunnel() (int, error) {
	mu.Lock()
	defer mu.Unlock()
	quiet()
	in := instances[TransportWebtunnel]
	if in.state == StateRunning {
		return in.cur.port(), nil
	}
	return start(TransportWebtunnel, handleWebtunnel)
}

// webtunnelConfigFromArgs reads the arguments of a SOCKS request: `url` is required, with scheme
// https (TLS, port 443) or http (port 80) and an optional explicit port; `servername` overrides
// the TLS server name and the Host header; `cert` is the base64 hash of the approved certificate
// chain. The error carries no argument text.
func webtunnelConfigFromArgs(args pt.Args) (webtunnelConfig, error) {
	var cfg webtunnelConfig
	raw, ok := args.Get("url")
	if !ok {
		return cfg, errBadWebtunnelArgs
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return cfg, errBadWebtunnelArgs
	}
	switch u.Scheme {
	case "https":
		cfg.TLS = true
		cfg.Port = "443"
	case "http":
		cfg.Port = "80"
	default:
		return cfg, errBadWebtunnelArgs
	}
	if port := u.Port(); port != "" {
		cfg.Port = port
	}
	cfg.Host = u.Hostname()
	cfg.Path = strings.TrimPrefix(u.EscapedPath(), "/")
	cfg.ServerName = cfg.Host
	if name, ok := args.Get("servername"); ok {
		cfg.ServerName = name
	}
	if cert, ok := args.Get("cert"); ok {
		if _, err := base64.StdEncoding.DecodeString(cert); err != nil {
			return cfg, errBadWebtunnelArgs
		}
		cfg.ApprovedCert = cert
	}
	return cfg, nil
}

// dialableAddrs turns resolved addresses into host:port strings the way upstream does, dropping
// the ones a bridge cannot be on: loopback, unspecified, multicast, link-local and private. (The
// upstream code brackets IPv4 addresses and leaves IPv6 ones bare, so an IPv6-only host never
// connects; net.JoinHostPort does it right.)
func dialableAddrs(ips []string, port string) []string {
	var addrs []string
	for _, a := range ips {
		ip := net.ParseIP(a)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() ||
			ip.IsLinkLocalUnicast() || ip.IsPrivate() {
			continue
		}
		addrs = append(addrs, net.JoinHostPort(a, port))
	}
	return addrs
}

// webtunnelDial connects to the bridge and completes the TLS and HTTP upgrade handshake. Tests
// replace it so they never touch the network. ctx is cancelled when the transport stops.
var webtunnelDial = dialWebtunnel

func dialWebtunnel(ctx context.Context, cfg webtunnelConfig) (net.Conn, error) {
	ips, err := net.DefaultResolver.LookupHost(ctx, cfg.Host)
	if err != nil {
		return nil, errors.New("lookup failed")
	}
	addrs := dialableAddrs(ips, cfg.Port)
	if len(addrs) == 0 {
		return nil, errors.New("no usable address")
	}
	dialer := net.Dialer{Timeout: webtunnelTimeout}
	var conn net.Conn
	for _, addr := range addrs {
		if c, err := dialer.DialContext(ctx, "tcp", addr); err == nil {
			conn = c
			break
		}
	}
	if conn == nil {
		return nil, errors.New("connect failed")
	}

	// The handshake runs on the connection: a deadline bounds it, and a cancelled ctx closes it.
	stopWatch := context.AfterFunc(ctx, func() { conn.Close() })
	defer stopWatch()
	conn.SetDeadline(time.Now().Add(webtunnelTimeout))
	secured, err := webtunnelHandshake(conn, cfg)
	if err != nil {
		conn.Close()
		return nil, errors.New("handshake failed")
	}
	conn.SetDeadline(time.Time{})
	return secured, nil
}

func webtunnelHandshake(conn net.Conn, cfg webtunnelConfig) (net.Conn, error) {
	if cfg.TLS {
		tlsConfig := &tls.Config{ServerName: cfg.ServerName}
		if cfg.ApprovedCert != "" {
			decoded, err := base64.StdEncoding.DecodeString(cfg.ApprovedCert)
			if err != nil {
				return nil, err
			}
			tlsConfig.AllowInsecure = true
			tlsConfig.PinnedPeerCertificateChainSha256 = append(tlsConfig.PinnedPeerCertificateChainSha256, decoded)
		}
		transport, err := tls.NewTLSTransport(tlsConfig)
		if err != nil {
			return nil, err
		}
		if conn, err = transport.Client(conn); err != nil {
			return nil, err
		}
	}
	upgrade, err := httpupgrade.NewHTTPUpgradeTransport(&httpupgrade.Config{Path: cfg.Path, Host: cfg.ServerName})
	if err != nil {
		return nil, err
	}
	return upgrade.Client(conn)
}

// handleWebtunnel serves one SOCKS connection: dial the bridge named by the arguments, grant only
// after that succeeded (upstream's order), then copy.
func handleWebtunnel(r *run, in *instance, conn *pt.SocksConn) {
	cfg, err := webtunnelConfigFromArgs(conn.Req.Args)
	if err != nil {
		conn.Reject()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-r.shutdown:
			cancel()
		case <-ctx.Done():
		}
	}()
	upstream, err := webtunnelDial(ctx, cfg)
	if err != nil {
		conn.Reject()
		return
	}
	defer upstream.Close()
	if err := conn.Grant(nil); err != nil {
		return
	}
	relay(r, in, conn, upstream)
}
