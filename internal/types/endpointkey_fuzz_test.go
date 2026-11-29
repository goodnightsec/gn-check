package types

import (
	"net"
	"strconv"
	"testing"
)

// FuzzEndpointKey checks the host:port key derived from Nuclei trace
// addresses and finding matched-at values (both shaped by scanned targets).
// A non-empty key must be a valid host:port that maps back to itself, so a
// trace record and a finding for the same endpoint always agree.
func FuzzEndpointKey(f *testing.F) {
	for _, seed := range []struct{ raw, protocol string }{
		{"https://User:pass@Example.COM:443/a#b", ""},
		{"example.com:8443/admin?q=1", ""},
		{"[2001:0db8::1]:443", ""},
		{"2001:db8::1", "ssl"},
		{"[fe80::1%eth0]:80", ""},
		{"192.0.2.10", "dns"},
		{"tcp://192.0.2.10:22", "tcp"},
		{":0:[0", "http"},
		{"example.com:99999", ""},
		{" Example.COM. ", "http"},
		{"", ""},
	} {
		f.Add(seed.raw, seed.protocol)
	}
	f.Fuzz(func(t *testing.T, raw, protocol string) {
		key := EndpointKey(raw, protocol)
		if key == "" {
			return
		}
		host, port, err := net.SplitHostPort(key)
		if err != nil || host == "" {
			t.Fatalf("EndpointKey(%q, %q) = %q, not host:port (%v)", raw, protocol, key, err)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			t.Fatalf("EndpointKey(%q, %q) = %q has invalid port %q", raw, protocol, key, port)
		}
		if again := EndpointKey(key, ""); again != key {
			t.Fatalf("EndpointKey(%q, %q) = %q, but EndpointKey(%q) = %q", raw, protocol, key, key, again)
		}
	})
}
