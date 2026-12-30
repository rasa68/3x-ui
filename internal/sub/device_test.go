package sub

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestResolveDeviceFromUserAgent(t *testing.T) {
	d := func(model, os, ver, app string) resolvedDevice {
		return resolvedDevice{Model: model, OS: os, OsVersion: ver, App: app}
	}
	cases := []struct {
		name string
		ua   string
		want resolvedDevice
	}{
		{"iPhone via identifier and Darwin", "Happ/2.1.0 CFNetwork/1485 Darwin/23.1.0 iPhone15,2", d("iPhone 14 Pro", "iOS", "17", "Happ 2.1.0")},
		{"explicit iOS version wins", "Quantumult%20X/1.4.1 (iPhone14,5; iOS 16.6)", d("iPhone 13", "iOS", "16.6", "Quantumult X 1.4.1")},
		{"iPad", "Shadowrocket/2.2.40 iPad13,1 iPadOS 16.1", d("iPad Air (4th gen)", "iPadOS", "16.1", "Shadowrocket 2.2.40")},
		{"unknown apple identifier kept", "Streisand/1.5 iPhone99,9", d("iPhone99,9", "iOS", "", "Streisand 1.5")},
		{"darwin only is treated as iOS", "Streisand/1.5 CFNetwork/1568.100.1 Darwin/24.0.0", d("", "iOS", "18", "Streisand 1.5")},
		{"samsung model number", "v2rayNG/1.8.5 Mozilla/5.0 (Linux; Android 14; SM-S928B Build/UP1A.231005.007)", d("Samsung Galaxy S24 Ultra", "Android", "14", "v2rayNG 1.8.5")},
		{"pixel without android version", "Hiddify/2.0.5 (android; Pixel 8 Pro)", d("Google Pixel 8 Pro", "Android", "", "Hiddify 2.0.5")},
		{"redmi", "Mozilla/5.0 (Linux; Android 13; Redmi Note 12 Build/TKQ1.221114.001)", d("Xiaomi Redmi Note 12", "Android", "13", "")},
		{"windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Clash-verge/1.7.7", d("Windows PC", "Windows", "10/11", "Clash Verge 1.7.7")},
		{"intel mac", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15", d("Mac (Intel)", "macOS", "10.15.7", "")},
		{"linux", "Mozilla/5.0 (X11; Linux x86_64)", d("Linux PC", "Linux", "", "")},
		{"curl is not an app", "curl/8.4.0", d("", "", "", "")},
		{"generic app fallback", "MyVPN/3.2.1 (custom)", d("", "", "", "MyVPN 3.2.1")},
		{"flclash is not plain clash", "FlClash/0.8.60", d("", "", "", "FlClash 0.8.60")},
		{"matsuri", "Matsuri/0.8.1 Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A)", d("Google Pixel 7", "Android", "13", "Matsuri 0.8.1")},
		{"sing-box SFI", "SFI/1.10.0 (iPhone16,1; iOS 18.0)", d("iPhone 15 Pro", "iOS", "18.0", "sing-box (SFI) 1.10.0")},
		{"incy", "Incy/1.2.3 CFNetwork/1496 Darwin/23.5.0", d("", "iOS", "17", "Incy 1.2.3")},
		{"v2rayTun", "v2rayTun/2.4.1 (Android 14; 2312DRA50G)", d("Xiaomi 2312DRA50G", "Android", "14", "v2rayTun 2.4.1")},
		{"huawei code", "v2rayNG/1.9.0 (Linux; Android 12; ALT-L29 Build/HUAWEIALT-L29)", d("Huawei/Honor ALT-L29", "Android", "12", "v2rayNG 1.9.0")},
		{"koala clash", "Koala Clash/0.2.5", d("", "", "", "Koala Clash 0.2.5")},
		{"clashx pro", "ClashX Pro/1.118.0", d("", "", "", "ClashX 1.118.0")},
		{"passwall without version", "PassWall subscription fetch", d("", "", "", "PassWall")},
		{"empty", "", d("", "", "", "")},
	}
	for _, c := range cases {
		if got := resolveDeviceFromUserAgent(c.ua); got != c.want {
			t.Errorf("%s:\n got  %+v\n want %+v", c.name, got, c.want)
		}
	}
}

func TestIosVersionFromDarwin(t *testing.T) {
	for in, want := range map[string]string{"24": "18", "23": "17", "22": "16", "25": "26", "26": "27", "x": "", "5": ""} {
		if got := iosVersionFromDarwin(in); got != want {
			t.Errorf("iosVersionFromDarwin(%q) = %q, want %q", in, got, want)
		}
	}
}

func newHwidTestContext(rawURL string, headers map[string]string) *gin.Context {
	gin.SetMode(gin.TestMode)
	req := httptest.NewRequest(http.MethodGet, rawURL, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = req
	return c
}

func TestHwidRequestFromContext(t *testing.T) {
	t.Run("query aliases", func(t *testing.T) {
		got := hwidRequestFromContext(newHwidTestContext("/sub/x?deviceId=abc12345&phone=MyPhone", nil))
		if got.Hwid != "abc12345" || got.DeviceModel != "MyPhone" {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("header alias beats query", func(t *testing.T) {
		got := hwidRequestFromContext(newHwidTestContext("/sub/x?hwid=fromquery1", map[string]string{"X-Device-ID": "fromheader1", "Device-Model": "HdrModel"}))
		if got.Hwid != "fromheader1" || got.DeviceModel != "HdrModel" {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("explicit model beats user agent", func(t *testing.T) {
		got := hwidRequestFromContext(newHwidTestContext("/sub/x?model=Custom", map[string]string{
			"User-Agent": "v2rayNG/1.8.5 Mozilla/5.0 (Linux; Android 14; SM-S928B Build/UP1A)",
		}))
		if got.DeviceModel != "Custom" || got.DeviceOS != "Android" || got.OsVersion != "14" || got.ClientApp != "v2rayNG 1.8.5" {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("user agent fills blanks", func(t *testing.T) {
		got := hwidRequestFromContext(newHwidTestContext("/sub/x", map[string]string{
			"X-HWID": "hwid-123456", "User-Agent": "Happ/2.1.0 CFNetwork/1485 Darwin/23.1.0 iPhone15,2",
		}))
		if got.DeviceModel != "iPhone 14 Pro" || got.DeviceOS != "iOS" || got.OsVersion != "17" {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("explicit os headers kept", func(t *testing.T) {
		got := hwidRequestFromContext(newHwidTestContext("/sub/x", map[string]string{"X-Device-OS": "android", "X-Ver-OS": "15"}))
		if got.DeviceOS != "android" || got.OsVersion != "15" {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("tx-ui style extra aliases", func(t *testing.T) {
		got := hwidRequestFromContext(newHwidTestContext("/sub/x?clientId=dev-12345&deviceModel=Mate60&os=HarmonyOS&app=MyApp%201.0", nil))
		if got.Hwid != "dev-12345" || got.DeviceModel != "Mate60" || got.DeviceOS != "HarmonyOS" || got.ClientApp != "MyApp 1.0" {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("extra headers", func(t *testing.T) {
		got := hwidRequestFromContext(newHwidTestContext("/sub/x", map[string]string{"Device-Id": "hdr-device-1", "X-Client-OS": "Android", "X-Client-App": "Custom 2.0"}))
		if got.Hwid != "hdr-device-1" || got.DeviceOS != "Android" || got.ClientApp != "Custom 2.0" {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("client hints and accept language", func(t *testing.T) {
		got := hwidRequestFromContextWithOptions(newHwidTestContext("/sub/x?device_os=&os_version=", map[string]string{
			"User-Agent":                 "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
			"Sec-CH-UA-Platform-Version": `"15.0.0"`,
			"Accept-Language":            "fa-IR,fa;q=0.9,en-US;q=0.8",
		}), "clash", "")
		if got.DeviceOS != "Windows" || got.OsVersion != "11" || got.AcceptLang != "fa-ir" || got.SubFormat != "clash" {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("trusted proxy resolves real ip and tls fp", func(t *testing.T) {
		untrusted := newHwidTestContext("/sub/x", map[string]string{
			"X-Forwarded-For": "203.0.113.5",
			"CF-JA4":          "t13d1516h2_spoofed_111111111111",
		})
		untrusted.Request.RemoteAddr = "198.51.100.7:12345"
		gotU := hwidRequestFromContextWithOptions(untrusted, "raw", "127.0.0.1/32")
		if gotU.ClientIP != "198.51.100.7" || gotU.TlsFingerprint != "" {
			t.Errorf("untrusted proxy leaked spoofed headers: %+v", gotU)
		}

		trusted := newHwidTestContext("/sub/x", map[string]string{
			"X-Forwarded-For":  "203.0.113.9, 172.64.223.8",
			"CF-Connecting-IP": "203.0.113.9",
			"CF-JA4":           "t13d1516h2_real12345678_abcdef123456",
		})
		trusted.Request.RemoteAddr = "127.0.0.1:44321"
		gotT := hwidRequestFromContextWithOptions(trusted, "raw", "127.0.0.1/32")
		if gotT.ClientIP != "203.0.113.9" || gotT.TlsFingerprint != "t13d1516h2_real12345678_abcdef123456" {
			t.Errorf("trusted proxy ignored headers: %+v", gotT)
		}

		// Cloudflare directly to panel (default trustedProxyCIDRs = loopback only).
		cfDirect := newHwidTestContext("/sub/x", map[string]string{
			"CF-Connecting-IP": "78.39.14.22",
			"X-Forwarded-For":  "78.39.14.22",
		})
		cfDirect.Request.RemoteAddr = "172.71.172.5:44300"
		gotCF := hwidRequestFromContextWithOptions(cfDirect, "raw", "127.0.0.1/32,::1/128")
		if gotCF.ClientIP != "78.39.14.22" || gotCF.TlsFingerprint != "" {
			t.Errorf("Cloudflare request failed to extract real IP or kept edge TLS FP: %+v", gotCF)
		}
	})
}
