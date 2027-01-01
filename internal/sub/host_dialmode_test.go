package sub

import (
	"net/url"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestHostDialModeRawAndStreamOverrides(t *testing.T) {
	h := &model.Host{
		Remark:   "dm-host",
		Address:  "edge.example.com",
		Port:     443,
		Security: "tls",
		DialMode: "  Decoy222.auto.example.org  ",
		// Ensure dialMode merges into existing sockoptParams rather than clobbering it.
		SockoptParams: `{"domainStrategy":"UseIP"}`,
	}

	ep := hostToExternalProxyMap(h, "origin.example.com", 8443)
	if got, _ := ep["dialMode"].(string); got != "Decoy222.auto.example.org" {
		t.Fatalf("ep[dialMode] = %q, want Decoy222.auto.example.org", got)
	}

	stream := map[string]any{"network": "tcp", "security": "tls"}
	applyHostStreamOverrides(ep, stream)
	sockopt, _ := stream["sockopt"].(map[string]any)
	if sockopt["domainStrategy"] != "UseIP" || sockopt["dialMode"] != "Decoy222.auto.example.org" {
		t.Fatalf("stream sockopt = %#v", sockopt)
	}

	svc := &SubService{}
	shareEp := externalProxyToEndpoint(ep)
	link := svc.buildEndpointLinks(
		[]ShareEndpoint{shareEp},
		map[string]string{"type": "tcp"},
		"tls",
		func(e ShareEndpoint) string {
			return "vless://11111111-1111-1111-1111-111111111111@" + joinHostPort(e.Address, e.Port)
		},
		func(e ShareEndpoint) string {
			return e.Remark
		},
	)
	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatalf("parse link %q: %v", link, err)
	}
	if got := parsed.Query().Get("dialMode"); got != "Decoy222.auto.example.org" {
		t.Fatalf("raw link dialMode = %q, link=%q", got, link)
	}

	// Empty dialMode must not add a query param or create sockopt.
	emptyEp := hostToExternalProxyMap(&model.Host{Address: "plain.example.com", Port: 443, Security: "tls"}, "origin.example.com", 8443)
	plainStream := map[string]any{"network": "tcp", "security": "tls"}
	applyHostStreamOverrides(emptyEp, plainStream)
	if _, exists := plainStream["sockopt"]; exists {
		t.Fatalf("empty dialMode created sockopt: %#v", plainStream["sockopt"])
	}
	plainLink := svc.buildEndpointLinks(
		[]ShareEndpoint{externalProxyToEndpoint(emptyEp)},
		map[string]string{"type": "tcp"},
		"tls",
		func(e ShareEndpoint) string {
			return "vless://11111111-1111-1111-1111-111111111111@" + joinHostPort(e.Address, e.Port)
		},
		func(e ShareEndpoint) string {
			return "plain"
		},
	)
	if strings.Contains(plainLink, "dialMode") {
		t.Fatalf("empty dialMode leaked into link: %q", plainLink)
	}
}
