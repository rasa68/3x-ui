package clientip

import (
	"net/netip"
	"strings"
)

// Official Cloudflare proxy IPv4 and IPv6 ranges (https://www.cloudflare.com/ips-v4,
// https://www.cloudflare.com/ips-v6). End-user WARP ranges (e.g. 2a09:bac5::)
// are intentionally excluded.
var cloudflarePrefixes = mustParsePrefixes([]string{
	// IPv4
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
	// IPv6
	"2400:cb00::/32",
	"2606:4700::/32",
	"2803:f800::/32",
	"2405:b500::/32",
	"2405:8100::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
})

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// IsCloudflareIP reports whether addr belongs to Cloudflare's reverse-proxy ranges.
func IsCloudflareIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, p := range cloudflarePrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// IsCloudflarePrefix reports whether a stored CIDR label (e.g. "172.71.172.0/24")
// or bare IP belongs to Cloudflare's reverse-proxy ranges.
func IsCloudflarePrefix(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return IsCloudflareIP(p.Addr())
	}
	if ip, ok := Parse(s); ok {
		return IsCloudflareIP(ip)
	}
	return false
}

// ResolveThroughProxies resolves the real client IP across direct connections,
// configured trusted proxies (Nginx/Caddy), and Cloudflare CDN hops without
// letting unproxied callers spoof forwarded headers.
//
// It returns:
//   - clientIP: best verified client IP ("" when remoteAddr is empty/invalid)
//   - viaProxy: true when the connection arrived through a trusted proxy or Cloudflare
//   - viaCloudflare: true when Cloudflare was verified on the hop chain
func ResolveThroughProxies(remoteAddr, xRealIP, xForwardedFor, cfConnectingIP, trustedCIDRs string) (clientIP string, viaProxy bool, viaCloudflare bool) {
	remoteIP, ok := Parse(remoteAddr)
	if !ok {
		return "", false, false
	}
	remoteTrusted := Trusted(remoteIP, trustedCIDRs)
	remoteCF := IsCloudflareIP(remoteIP)
	if !remoteTrusted && !remoteCF {
		return remoteIP.String(), false, false
	}

	isProxyHop := func(ip netip.Addr) bool {
		return Trusted(ip, trustedCIDRs) || IsCloudflareIP(ip)
	}

	realIP, hasReal := Parse(xRealIP)
	sawCF := remoteCF
	if hasReal && IsCloudflareIP(realIP) {
		sawCF = true
	}

	var fwdClient netip.Addr
	hasFwd := false
	if strings.TrimSpace(xForwardedFor) != "" {
		parts := strings.Split(xForwardedFor, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			ip, parsed := Parse(parts[i])
			if !parsed {
				break
			}
			if IsCloudflareIP(ip) {
				sawCF = true
			}
			fwdClient, hasFwd = ip, true
			if !isProxyHop(ip) {
				break
			}
		}
	}

	if sawCF {
		if cfIP, ok := Parse(cfConnectingIP); ok && !isProxyHop(cfIP) {
			return cfIP.String(), true, true
		}
		if hasFwd && !isProxyHop(fwdClient) {
			return fwdClient.String(), true, true
		}
		if hasReal && !isProxyHop(realIP) {
			return realIP.String(), true, true
		}
		return remoteIP.String(), true, true
	}

	resolved := Resolve(remoteAddr, xRealIP, xForwardedFor, trustedCIDRs)
	if resolved == "unknown" {
		return "", true, false
	}
	return resolved, true, false
}
