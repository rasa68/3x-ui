package network

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	tlsRecordHeaderLen = 5
	tlsContentHandshk  = 0x16
	tlsHandshkClient   = 0x01
	maxTlsRecordLen    = 16384
	maxTlsPeekBytes    = tlsRecordHeaderLen + maxTlsRecordLen
)

type tlsFPContextKey struct{}

// TlsFingerprintHolder carries a connection's lazily captured TLS ClientHello
// fingerprint into HTTP request handlers without maps or locks.
type TlsFingerprintHolder struct {
	fp atomic.Pointer[string]
}

// Get returns the captured fingerprint, or "" when unavailable (plain HTTP or
// malformed/non-standard ClientHello).
func (h *TlsFingerprintHolder) Get() string {
	if h == nil {
		return ""
	}
	if p := h.fp.Load(); p != nil {
		return *p
	}
	return ""
}

func (h *TlsFingerprintHolder) set(val string) {
	if h == nil || val == "" {
		return
	}
	s := val
	h.fp.Store(&s)
}

// TlsFingerprintListener wraps a net.Listener (typically after AutoHttpsListener
// and before tls.NewListener) so each HTTPS connection exposes a JA4-style
// ClientHello fingerprint via WithTlsFingerprintContext / TlsFingerprintFromContext.
type TlsFingerprintListener struct {
	net.Listener
}

// NewTlsFingerprintListener wraps listener to capture TLS ClientHello fingerprints.
func NewTlsFingerprintListener(listener net.Listener) net.Listener {
	return &TlsFingerprintListener{Listener: listener}
}

func (l *TlsFingerprintListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return NewTlsFingerprintConn(conn), nil
}

// TlsFingerprintConn peeks at the first TLS ClientHello record without altering
// the bytes delivered to tls.Conn.
type TlsFingerprintConn struct {
	net.Conn
	holder *TlsFingerprintHolder

	peekOnce sync.Once
	buf      []byte
	offset   int
	peekErr  error
}

// NewTlsFingerprintConn wraps conn with non-destructive TLS ClientHello peeking.
func NewTlsFingerprintConn(conn net.Conn) *TlsFingerprintConn {
	return &TlsFingerprintConn{
		Conn:   conn,
		holder: &TlsFingerprintHolder{},
	}
}

// Fingerprint returns the parsed JA4-style fingerprint once the ClientHello has been read.
func (c *TlsFingerprintConn) Fingerprint() string {
	return c.holder.Get()
}

func (c *TlsFingerprintConn) peekClientHello() {
	tmp := make([]byte, 2048)
	n, err := c.Conn.Read(tmp)
	if n > 0 {
		c.buf = append(c.buf, tmp[:n]...)
	}
	if err != nil {
		c.peekErr = err
	}
	// Only buffer further when the connection starts with a valid TLS handshake record.
	if len(c.buf) >= tlsRecordHeaderLen && c.buf[0] == tlsContentHandshk && c.buf[1] == 0x03 && c.buf[2] <= 0x04 {
		recLen := int(binary.BigEndian.Uint16(c.buf[3:5]))
		if recLen > 0 && recLen <= maxTlsRecordLen {
			target := tlsRecordHeaderLen + recLen
			if target > maxTlsPeekBytes {
				target = maxTlsPeekBytes
			}
			for len(c.buf) < target && c.peekErr == nil {
				rem := target - len(c.buf)
				if rem > len(tmp) {
					rem = len(tmp)
				}
				n, err = c.Conn.Read(tmp[:rem])
				if n > 0 {
					c.buf = append(c.buf, tmp[:n]...)
				}
				if err != nil {
					c.peekErr = err
					break
				}
			}
			if len(c.buf) >= target {
				c.holder.set(ParseTLSClientHelloFingerprint(c.buf[:target]))
			}
		}
	}
}

func (c *TlsFingerprintConn) Read(p []byte) (int, error) {
	c.peekOnce.Do(c.peekClientHello)
	if c.offset < len(c.buf) {
		n := copy(p, c.buf[c.offset:])
		c.offset += n
		if c.offset >= len(c.buf) {
			c.buf = nil
			c.offset = 0
		}
		return n, nil
	}
	if c.peekErr != nil {
		err := c.peekErr
		c.peekErr = nil
		return 0, err
	}
	return c.Conn.Read(p)
}

// WithTlsFingerprintContext attaches the connection's fingerprint holder to the
// HTTP server context. Safe to assign directly to http.Server.ConnContext.
func WithTlsFingerprintContext(ctx context.Context, conn net.Conn) context.Context {
	if fpConn := unwrapTlsFingerprintConn(conn); fpConn != nil {
		return context.WithValue(ctx, tlsFPContextKey{}, fpConn.holder)
	}
	return ctx
}

// TlsFingerprintFromContext reads the JA4-style fingerprint attached to ctx.
func TlsFingerprintFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	holder, _ := ctx.Value(tlsFPContextKey{}).(*TlsFingerprintHolder)
	return holder.Get()
}

func unwrapTlsFingerprintConn(conn net.Conn) *TlsFingerprintConn {
	type netConnUnwrapper interface {
		NetConn() net.Conn
	}
	for range 8 {
		if conn == nil {
			return nil
		}
		if fpConn, ok := conn.(*TlsFingerprintConn); ok {
			return fpConn
		}
		u, ok := conn.(netConnUnwrapper)
		if !ok {
			return nil
		}
		next := u.NetConn()
		if next == conn {
			return nil
		}
		conn = next
	}
	return nil
}

func isGREASE(v uint16) bool {
	return (v & 0x0f0f) == 0x0a0a
}

func tlsVersionTag(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	default:
		return "00"
	}
}

func shortSha256Hex(raw string) string {
	if raw == "" {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])[:12]
}

func alpnTwoChar(proto string) string {
	switch proto {
	case "":
		return "00"
	case "h2":
		return "h2"
	case "h3":
		return "h3"
	case "http/1.1":
		return "h1"
	case "http/1.0":
		return "h0"
	}
	clean := make([]byte, 0, len(proto))
	for i := range len(proto) {
		b := proto[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
			clean = append(clean, b)
		}
	}
	if len(clean) == 0 {
		return "00"
	}
	if len(clean) == 1 {
		return strings.ToLower(string([]byte{clean[0], clean[0]}))
	}
	return strings.ToLower(string([]byte{clean[0], clean[len(clean)-1]}))
}

// ParseTLSClientHelloFingerprint computes a compact JA4-style fingerprint from
// a raw TLS handshake record containing a ClientHello message. Returns "" on
// invalid or truncated input without panicking.
func ParseTLSClientHelloFingerprint(record []byte) string {
	if len(record) < tlsRecordHeaderLen+4 || record[0] != tlsContentHandshk || record[1] != 0x03 || record[2] > 0x04 {
		return ""
	}
	recLen := int(binary.BigEndian.Uint16(record[3:5]))
	if recLen < 4 || tlsRecordHeaderLen+recLen > len(record) {
		return ""
	}
	payload := record[tlsRecordHeaderLen : tlsRecordHeaderLen+recLen]
	if payload[0] != tlsHandshkClient {
		return ""
	}
	hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if hsLen < 38 || 4+hsLen > len(payload) {
		return ""
	}
	body := payload[4 : 4+hsLen]
	legacyVer := binary.BigEndian.Uint16(body[0:2])
	// Skip legacy version (2) + random (32).
	pos := 34
	if pos >= len(body) {
		return ""
	}
	sessLen := int(body[pos])
	pos++
	if pos+sessLen+2 > len(body) {
		return ""
	}
	pos += sessLen

	cipherLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if cipherLen%2 != 0 || pos+cipherLen+1 > len(body) {
		return ""
	}
	ciphers := make([]uint16, 0, cipherLen/2)
	for i := 0; i < cipherLen; i += 2 {
		cs := binary.BigEndian.Uint16(body[pos+i : pos+i+2])
		if !isGREASE(cs) {
			ciphers = append(ciphers, cs)
		}
	}
	pos += cipherLen

	compLen := int(body[pos])
	pos++
	if pos+compLen > len(body) {
		return ""
	}
	pos += compLen

	sniFlag := "i"
	alpn := "00"
	negotiatedVer := legacyVer
	var exts []uint16
	var totalExtCount int
	var sigAlgs []string

	if pos+2 <= len(body) {
		extTotal := int(binary.BigEndian.Uint16(body[pos : pos+2]))
		pos += 2
		extEnd := min(pos+extTotal, len(body))
		for pos+4 <= extEnd {
			extType := binary.BigEndian.Uint16(body[pos : pos+2])
			extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
			pos += 4
			if pos+extLen > extEnd {
				return ""
			}
			extData := body[pos : pos+extLen]
			pos += extLen
			if isGREASE(extType) {
				continue
			}
			totalExtCount++
			switch extType {
			case 0x0000:
				sniFlag = "d"
			case 0x0010:
				if len(extData) >= 3 {
					listLen := int(binary.BigEndian.Uint16(extData[0:2]))
					if listLen > 0 && 2+listLen <= len(extData) {
						protoLen := int(extData[2])
						if protoLen > 0 && 3+protoLen <= 2+listLen {
							alpn = alpnTwoChar(string(extData[3 : 3+protoLen]))
						}
					}
				}
			case 0x002b:
				if len(extData) >= 3 {
					listLen := int(extData[0])
					if listLen%2 == 0 && 1+listLen <= len(extData) {
						var best uint16
						for i := 1; i < 1+listLen; i += 2 {
							v := binary.BigEndian.Uint16(extData[i : i+2])
							if !isGREASE(v) && v > best {
								best = v
							}
						}
						if best != 0 {
							negotiatedVer = best
						}
					}
				}
			case 0x000d:
				if len(extData) >= 4 {
					listLen := int(binary.BigEndian.Uint16(extData[0:2]))
					if listLen%2 == 0 && 2+listLen <= len(extData) {
						for i := 2; i < 2+listLen; i += 2 {
							sig := binary.BigEndian.Uint16(extData[i : i+2])
							sigAlgs = append(sigAlgs, fmt.Sprintf("%04x", sig))
						}
					}
				}
			}
			if extType != 0x0000 && extType != 0x0010 {
				exts = append(exts, extType)
			}
		}
	}

	slices.Sort(ciphers)
	cipherParts := make([]string, len(ciphers))
	for i, cs := range ciphers {
		cipherParts[i] = fmt.Sprintf("%04x", cs)
	}
	slices.Sort(exts)
	extParts := make([]string, len(exts))
	for i, e := range exts {
		extParts[i] = fmt.Sprintf("%04x", e)
	}
	extSig := strings.Join(extParts, ",")
	if len(sigAlgs) > 0 {
		extSig += "_" + strings.Join(sigAlgs, ",")
	}
	return fmt.Sprintf("t%s%s%02d%02d%s_%s_%s",
		tlsVersionTag(negotiatedVer),
		sniFlag,
		min(len(ciphers), 99),
		min(totalExtCount, 99),
		alpn,
		shortSha256Hex(strings.Join(cipherParts, ",")),
		shortSha256Hex(extSig),
	)
}
