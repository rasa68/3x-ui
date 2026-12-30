package clientip

import (
	"net/netip"
	"testing"
)

func TestIsCloudflareIPAndPrefix(t *testing.T) {
	for _, yes := range []string{"172.71.172.5", "172.64.223.9", "104.23.239.1", "104.23.122.4", "2606:4700::1"} {
		if !IsCloudflareIP(netip.MustParseAddr(yes)) {
			t.Fatalf("%s should be recognized as Cloudflare proxy IP", yes)
		}
	}
	for _, yes := range []string{"172.71.172.0/24", "104.23.239.0/24", "2400:cb00::/64"} {
		if !IsCloudflarePrefix(yes) {
			t.Fatalf("%s should be recognized as Cloudflare prefix", yes)
		}
	}
	// Public DNS (1.1.1.1), normal ISP IPs, and WARP egress (2a09:bac5::) must NOT match.
	for _, no := range []string{"1.1.1.1", "78.39.14.22", "2a09:bac5:31cc:2db9::1", "127.0.0.1"} {
		if IsCloudflareIP(netip.MustParseAddr(no)) {
			t.Fatalf("%s must not be treated as Cloudflare proxy IP", no)
		}
	}
}

func TestResolveThroughProxies(t *testing.T) {
	cases := []struct {
		name           string
		remoteAddr     string
		xReal          string
		xFwd           string
		cfIP           string
		trusted        string
		wantIP         string
		wantProxy      bool
		wantCloudflare bool
	}{
		{
			name:       "direct unproxied ignores spoofed CF headers",
			remoteAddr: "78.39.14.10:5555",
			xFwd:       "1.2.3.4",
			cfIP:       "9.9.9.9",
			trusted:    "127.0.0.1/32,::1/128",
			wantIP:     "78.39.14.10",
		},
		{
			name:           "direct Cloudflare to panel returns real user IP",
			remoteAddr:     "172.71.172.12:44321",
			xFwd:           "78.39.14.10",
			cfIP:           "78.39.14.10",
			trusted:        "127.0.0.1/32,::1/128",
			wantIP:         "78.39.14.10",
			wantProxy:      true,
			wantCloudflare: true,
		},
		{
			name:           "Cloudflare behind Nginx even with CF edge IP in X-Real-IP",
			remoteAddr:     "127.0.0.1:45678",
			xReal:          "104.23.239.5",
			xFwd:           "78.39.14.10, 104.23.239.5",
			cfIP:           "78.39.14.10",
			trusted:        "127.0.0.1/32,::1/128",
			wantIP:         "78.39.14.10",
			wantProxy:      true,
			wantCloudflare: true,
		},
		{
			name:           "Cloudflare behind Nginx when X-Real-IP is already real IP",
			remoteAddr:     "127.0.0.1:45678",
			xReal:          "78.39.14.10",
			xFwd:           "78.39.14.10, 172.64.223.8",
			cfIP:           "78.39.14.10",
			trusted:        "127.0.0.1/32,::1/128",
			wantIP:         "78.39.14.10",
			wantProxy:      true,
			wantCloudflare: true,
		},
		{
			name:       "direct user behind Nginx cannot spoof CF-Connecting-IP",
			remoteAddr: "127.0.0.1:45678",
			xReal:      "78.39.14.10",
			xFwd:       "78.39.14.10",
			cfIP:       "9.9.9.9",
			trusted:    "127.0.0.1/32,::1/128",
			wantIP:     "78.39.14.10",
			wantProxy:  true,
		},
		{
			name:       "empty remote address returns blank",
			remoteAddr: "",
			trusted:    "127.0.0.1/32",
			wantIP:     "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip, proxy, cf := ResolveThroughProxies(tc.remoteAddr, tc.xReal, tc.xFwd, tc.cfIP, tc.trusted)
			if ip != tc.wantIP || proxy != tc.wantProxy || cf != tc.wantCloudflare {
				t.Fatalf("got (%q, proxy=%v, cf=%v), want (%q, proxy=%v, cf=%v)", ip, proxy, cf, tc.wantIP, tc.wantProxy, tc.wantCloudflare)
			}
		})
	}
}
