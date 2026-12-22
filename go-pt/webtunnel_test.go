package naviapt

import (
	"reflect"
	"testing"
)

func TestWebtunnelConfigFromArgs(t *testing.T) {
	for _, tc := range []struct {
		name     string
		settings string
		want     webtunnelConfig
		wantErr  bool
	}{
		{"https default port", "url=https://bridge.example/some/path", webtunnelConfig{Host: "bridge.example", Port: "443", TLS: true, Path: "some/path", ServerName: "bridge.example"}, false},
		{"http default port", "url=http://bridge.example/p", webtunnelConfig{Host: "bridge.example", Port: "80", Path: "p", ServerName: "bridge.example"}, false},
		{"explicit port", "url=https://bridge.example:8443/p", webtunnelConfig{Host: "bridge.example", Port: "8443", TLS: true, Path: "p", ServerName: "bridge.example"}, false},
		{"no path", "url=https://bridge.example", webtunnelConfig{Host: "bridge.example", Port: "443", TLS: true, ServerName: "bridge.example"}, false},
		{"escaped path kept", "url=https://bridge.example/a%2Fb", webtunnelConfig{Host: "bridge.example", Port: "443", TLS: true, Path: "a%2Fb", ServerName: "bridge.example"}, false},
		{"servername overrides", "url=https://bridge.example/p;servername=cover.example", webtunnelConfig{Host: "bridge.example", Port: "443", TLS: true, Path: "p", ServerName: "cover.example"}, false},
		{"cert passed through", "url=https://bridge.example/p;cert=AAEC", webtunnelConfig{Host: "bridge.example", Port: "443", TLS: true, Path: "p", ServerName: "bridge.example", ApprovedCert: "AAEC"}, false},
		{"IPv6 literal", "url=https://[2001:db8::1]:8443/p", webtunnelConfig{Host: "2001:db8::1", Port: "8443", TLS: true, Path: "p", ServerName: "2001:db8::1"}, false},
		{"missing url", "servername=x", webtunnelConfig{}, true},
		{"empty url", "url=", webtunnelConfig{}, true},
		{"ftp scheme", "url=ftp://bridge.example/p", webtunnelConfig{}, true},
		{"unparsable url", "url=://bad", webtunnelConfig{}, true},
		{"no host", "url=https:///p", webtunnelConfig{}, true},
		{"cert not base64", "url=https://bridge.example/p;cert=!!!", webtunnelConfig{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := webtunnelConfigFromArgs(testArgs(tc.settings))
			if (err != nil) != tc.wantErr {
				t.Fatalf("error %v, want error %v", err, tc.wantErr)
			}
			if !tc.wantErr && !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestDialableAddrs(t *testing.T) {
	got := dialableAddrs([]string{"203.0.113.7", "2001:db8::1"}, "443")
	want := []string{"203.0.113.7:443", "[2001:db8::1]:443"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for _, ip := range []string{"127.0.0.1", "::1", "0.0.0.0", "::", "10.0.0.1", "192.168.1.1", "172.16.0.1", "169.254.1.1", "fe80::1", "fc00::1", "224.0.0.1", "ff02::1", "not-an-ip", ""} {
		if got := dialableAddrs([]string{ip}, "443"); len(got) != 0 {
			t.Errorf("%q was not dropped: %v", ip, got)
		}
	}
	if got := dialableAddrs(nil, "443"); len(got) != 0 {
		t.Errorf("no addresses gave %v", got)
	}
}
