package types

import (
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// EndpointKey reduces a Nuclei trace address or finding matched-at value to the
// canonical host:port identity used by lifecycle coverage. It never falls back
// to a host-only key: an unknown port is unknown coverage, because reaching a
// different service on the same machine cannot prove that this endpoint was
// rechecked (#91).
func EndpointKey(raw, protocol string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}

	if parsed, err := url.Parse(raw); err == nil && parsed.Hostname() != "" {
		port := parsed.Port()
		if port == "" {
			port = defaultEndpointPort(parsed.Scheme, protocol)
		}
		return canonicalEndpoint(parsed.Hostname(), port)
	}

	authority := raw
	if i := strings.IndexAny(authority, "/?#"); i >= 0 {
		authority = authority[:i]
	}
	if i := strings.LastIndexByte(authority, '@'); i >= 0 {
		authority = authority[i+1:]
	}
	if host, port, err := net.SplitHostPort(authority); err == nil {
		return canonicalEndpoint(host, port)
	}
	if addr, err := netip.ParseAddr(strings.Trim(authority, "[]")); err == nil {
		return canonicalEndpoint(addr.String(), defaultEndpointPort("", protocol))
	}
	// An unbracketed hostname:port is common in Nuclei network results. Raw IPv6
	// was handled above, so a single remaining colon is unambiguously a port.
	if strings.Count(authority, ":") == 1 {
		host, port, _ := strings.Cut(authority, ":")
		return canonicalEndpoint(host, port)
	}
	return canonicalEndpoint(authority, defaultEndpointPort("", protocol))
}

func normalizeHost(host string) string {
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.String()
	}
	// Drop every trailing root dot, so the key normalizes to itself ("a.." and
	// "a." both become "a"; ".." is no host at all). What is left may be an IP
	// literal ("::0." is "::").
	host = strings.TrimRight(strings.ToLower(host), ".")
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.String()
	}
	return host
}

func canonicalEndpoint(host, port string) string {
	host = normalizeHost(host)
	n, err := strconv.Atoi(port)
	if host == "" || err != nil || n < 1 || n > 65535 {
		return ""
	}
	if !keyableHost(host) {
		return ""
	}
	return net.JoinHostPort(host, strconv.Itoa(n))
}

func defaultEndpointPort(scheme, protocol string) string {
	switch strings.ToLower(scheme) {
	case "http", "ws":
		return "80"
	case "https", "wss":
		return "443"
	}
	switch strings.ToLower(protocol) {
	case "http":
		return "80"
	case "https":
		return "443"
	case "ssl", "tls":
		return "443"
	case "dns":
		return "53"
	case "whois":
		return "43"
	default:
		return ""
	}
}

// keyableHost reports whether a normalized host can be keyed. No host holds
// whitespace, control characters or URL delimiters, and only an IP literal may
// carry a colon or a zone ("%eth0", made of interface-name characters).
// Anything else (e.g. ":0:[0" or "::%[0" from a malformed record) is not a
// host, and keying it would yield a key that does not map back to itself.
func keyableHost(host string) bool {
	if strings.IndexFunc(host, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 ||
		strings.ContainsAny(host, "[]/?#@") {
		return false
	}
	if !strings.ContainsAny(host, ":%") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return strings.IndexFunc(addr.Zone(), func(r rune) bool {
		return !(r < utf8.RuneSelf && (r == '.' || r == '_' || r == '-' ||
			'0' <= r && r <= '9' || 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z'))
	}) < 0
}
