// The accept loop and per-connection argument handling below are ported from
// client/snowflake.go of Snowflake v2.15.4
// (gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake), which is
// distributed under this licence:
//
//	Copyright (c) 2016, Serene Han, Arlo Breault
//	Copyright (c) 2019-2020, The Tor Project, Inc
//
//	Redistribution and use in source and binary forms, with or without modification,
//	are permitted provided that the following conditions are met:
//
//	  * Redistributions of source code must retain the above copyright notice, this
//	list of conditions and the following disclaimer.
//
//	  * Redistributions in binary form must reproduce the above copyright notice,
//	this list of conditions and the following disclaimer in the documentation and/or
//	other materials provided with the distribution.
//
//	  * Neither the names of the copyright owners nor the names of its
//	contributors may be used to endorse or promote products derived from this
//	software without specific prior written permission.
//
//	THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
//	ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
//	WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
//	DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
//	ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
//	(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
//	LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
//	ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
//	(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
//	SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

package naviapt

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"

	pt "gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/goptlib"
	sf "gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/v2/client/lib"
)

// The defaults are the values of the first `Bridge snowflake` line of client/torrc in Snowflake
// v2.15.4; a test compares them with that file. Arguments of a SOCKS request override them.
const (
	defaultSnowflakeBroker = "https://1098762253.rsc.cdn77.org/"
	defaultSnowflakeFronts = "www.cdn77.com,www.phpmyadmin.net"
	defaultSnowflakeICE    = "stun:stun.antisip.com:3478,stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478," +
		"stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.nextcloud.com:3478," +
		"stun:stun.bethesda.net:3478,stun:stun.nextcloud.com:443"
	defaultSnowflakeUTLS = "hellorandomizedalpn"
	defaultSnowflakeMax  = 1

	// maxSnowflakePeers bounds the `max` argument (upstream accepts any integer).
	maxSnowflakePeers = 4
)

// SnowflakeConfig is the base configuration of the Snowflake client. Lists are comma separated
// (gomobile has no string slices). An empty field takes the default.
type SnowflakeConfig struct {
	// BrokerURL is the https URL of the broker.
	BrokerURL string
	// Fronts are the front domains for the broker.
	Fronts string
	// ICEServers are the STUN server URLs.
	ICEServers string
	// AmpCacheURL, when set, makes the AMP cache the rendezvous method. Empty by default.
	AmpCacheURL string
	// UTLSImitate is the uTLS client hello to imitate for the broker connection.
	UTLSImitate string
	// Max is the number of multiplexed WebRTC peers, 1 to 4.
	Max int
}

// DefaultSnowflakeConfig returns the built-in configuration.
func DefaultSnowflakeConfig() *SnowflakeConfig {
	return &SnowflakeConfig{
		BrokerURL:   defaultSnowflakeBroker,
		Fronts:      defaultSnowflakeFronts,
		ICEServers:  defaultSnowflakeICE,
		UTLSImitate: defaultSnowflakeUTLS,
		Max:         defaultSnowflakeMax,
	}
}

// StartSnowflake starts the Snowflake client's SOCKS5 listener on 127.0.0.1 and returns its port.
// A nil cfg, or an empty field, takes the default. While the client runs, a second call returns
// the same port and ignores cfg. The only errors are the codes listen_failed and invalid_config.
func StartSnowflake(cfg *SnowflakeConfig) (int, error) {
	mu.Lock()
	defer mu.Unlock()
	quiet()
	in := instances[TransportSnowflake]
	if in.state == StateRunning {
		return in.cur.port(), nil
	}
	base, err := snowflakeBaseConfig(cfg)
	if err != nil {
		in.lastErr = errInvalidConfig
		return 0, errBadConfig
	}
	return start(TransportSnowflake, snowflakeHandler(base))
}

// snowflakeBaseConfig merges cfg over the defaults and checks the result.
func snowflakeBaseConfig(cfg *SnowflakeConfig) (sf.ClientConfig, error) {
	def := DefaultSnowflakeConfig()
	if cfg == nil {
		cfg = def
	}
	pick := func(v, d string) string {
		if v == "" {
			return d
		}
		return v
	}
	out := sf.ClientConfig{
		BrokerURL:    pick(cfg.BrokerURL, def.BrokerURL),
		FrontDomains: splitList(pick(cfg.Fronts, def.Fronts)),
		ICEAddresses: splitList(pick(cfg.ICEServers, def.ICEServers)),
		AmpCacheURL:  cfg.AmpCacheURL,
		UTLSClientID: pick(cfg.UTLSImitate, def.UTLSImitate),
		Max:          cfg.Max,
	}
	if out.Max == 0 {
		out.Max = def.Max
	}
	if err := checkSnowflakeConfig(out); err != nil {
		return sf.ClientConfig{}, err
	}
	return out, nil
}

// rejectedSnowflakeArgs are upstream arguments this package refuses. The SQS rendezvous methods
// reach log.Fatal in the library (a pasted bridge line must not be able to end the app), and the
// covert DTLS options are not used.
var rejectedSnowflakeArgs = []string{"sqsqueue", "sqscreds", "covertdtls-config", "covertdtls-fingerprint"}

var errBadSnowflakeArgs = errors.New("invalid snowflake arguments")

// snowflakeConfigFromArgs applies the arguments of a SOCKS request over base, with upstream's
// semantics for ampcache, fronts, front, ice, max, url, utls-nosni, utls-imitate and fingerprint.
// It fails on a rejected argument, a max outside 1..4, and a broker URL that is not https. The
// SQS and covert DTLS fields of the result are always empty. The error carries no argument text.
func snowflakeConfigFromArgs(base sf.ClientConfig, args pt.Args) (sf.ClientConfig, error) {
	for _, key := range rejectedSnowflakeArgs {
		if _, ok := args[key]; ok {
			return base, errBadSnowflakeArgs
		}
	}
	cfg := base
	cfg.SQSQueueURL, cfg.SQSCredsStr = "", ""
	cfg.CovertDTLSConfig, cfg.CovertDTLSFingerprint = "", ""
	if arg, ok := args.Get("ampcache"); ok {
		cfg.AmpCacheURL = arg
	}
	if arg, ok := args.Get("fronts"); ok {
		if list := splitList(arg); len(list) > 0 {
			cfg.FrontDomains = list
		}
	} else if arg, ok := args.Get("front"); ok {
		if list := splitList(arg); len(list) > 0 {
			cfg.FrontDomains = list
		}
	}
	if arg, ok := args.Get("ice"); ok {
		if list := splitList(arg); len(list) > 0 {
			cfg.ICEAddresses = list
		}
	}
	if arg, ok := args.Get("max"); ok {
		max, err := strconv.Atoi(arg)
		if err != nil {
			return base, errBadSnowflakeArgs
		}
		cfg.Max = max
	}
	if arg, ok := args.Get("url"); ok {
		cfg.BrokerURL = arg
	}
	if arg, ok := args.Get("utls-nosni"); ok {
		switch strings.ToLower(arg) {
		case "true", "yes":
			cfg.UTLSRemoveSNI = true
		}
	}
	if arg, ok := args.Get("utls-imitate"); ok {
		cfg.UTLSClientID = arg
	}
	if arg, ok := args.Get("fingerprint"); ok {
		cfg.BridgeFingerprint = arg
	}
	if err := checkSnowflakeConfig(cfg); err != nil {
		return base, err
	}
	return cfg, nil
}

// checkSnowflakeConfig enforces what sf.NewSnowflakeClient needs to stay off its log.Fatal paths:
// no SQS queue, and a broker URL (rendezvous.go reaches log.Fatal without one).
func checkSnowflakeConfig(cfg sf.ClientConfig) error {
	if cfg.SQSQueueURL != "" || cfg.SQSCredsStr != "" {
		return errBadSnowflakeArgs
	}
	if cfg.Max < 1 || cfg.Max > maxSnowflakePeers {
		return errBadSnowflakeArgs
	}
	u, err := url.Parse(cfg.BrokerURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return errBadSnowflakeArgs
	}
	return nil
}

// splitList splits a comma separated list, trimming blanks and dropping empty elements.
func splitList(s string) []string {
	var out []string
	for _, item := range strings.Split(s, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// snowflakeDialer is what a constructed Snowflake client offers.
type snowflakeDialer interface {
	Dial() (net.Conn, error)
}

// snowflakeNew builds a Snowflake client; tests replace it so they never touch the network.
var snowflakeNew = func(cfg sf.ClientConfig) (snowflakeDialer, error) {
	transport, err := sf.NewSnowflakeClient(cfg)
	if err != nil {
		return nil, err
	}
	return transport, nil
}

// snowflakeHandler serves one SOCKS connection as upstream does: build the client, grant the
// request, dial, copy. A bad request is rejected before the library sees it.
func snowflakeHandler(base sf.ClientConfig) handlerFunc {
	return func(r *run, in *instance, conn *pt.SocksConn) {
		cfg, err := snowflakeConfigFromArgs(base, conn.Req.Args)
		if err != nil {
			conn.Reject()
			return
		}
		client, err := snowflakeNew(cfg)
		if err != nil {
			conn.Reject()
			return
		}
		if err := conn.Grant(&net.TCPAddr{IP: net.IPv4zero, Port: 0}); err != nil {
			return
		}
		type dialed struct {
			conn net.Conn
			err  error
		}
		result := make(chan dialed, 1)
		go func() {
			defer guard(in, func() { result <- dialed{err: errors.New(errHandlerPanic)} })
			c, err := client.Dial()
			result <- dialed{c, err}
		}()
		select {
		case <-r.shutdown:
			// Dial cannot be cancelled; whatever it returns later is closed.
			go func() {
				if d := <-result; d.err == nil {
					d.conn.Close()
				}
			}()
		case d := <-result:
			if d.err != nil {
				return
			}
			relay(r, in, conn, d.conn)
		}
	}
}
