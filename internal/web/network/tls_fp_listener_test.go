package network

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
)

func buildTestClientHello(ciphers []uint16, alpn string, includeSNI bool, supportedVer uint16) []byte {
	var exts bytes.Buffer
	writeExt := func(t uint16, data []byte) {
		_ = binary.Write(&exts, binary.BigEndian, t)
		_ = binary.Write(&exts, binary.BigEndian, uint16(len(data)))
		exts.Write(data)
	}
	if includeSNI {
		host := "sub.example.com"
		var sni bytes.Buffer
		_ = binary.Write(&sni, binary.BigEndian, uint16(len(host)+3))
		sni.WriteByte(0)
		_ = binary.Write(&sni, binary.BigEndian, uint16(len(host)))
		sni.WriteString(host)
		writeExt(0x0000, sni.Bytes())
	}
	if alpn != "" {
		var a bytes.Buffer
		_ = binary.Write(&a, binary.BigEndian, uint16(len(alpn)+1))
		a.WriteByte(byte(len(alpn)))
		a.WriteString(alpn)
		writeExt(0x0010, a.Bytes())
	}
	if supportedVer != 0 {
		var sv bytes.Buffer
		sv.WriteByte(2)
		_ = binary.Write(&sv, binary.BigEndian, supportedVer)
		writeExt(0x002b, sv.Bytes())
	}
	// GREASE extension must be ignored.
	writeExt(0x0a0a, []byte{0})

	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, uint16(0x0303))
	body.Write(make([]byte, 32))
	body.WriteByte(0)
	_ = binary.Write(&body, binary.BigEndian, uint16(len(ciphers)*2))
	for _, cs := range ciphers {
		_ = binary.Write(&body, binary.BigEndian, cs)
	}
	body.Write([]byte{1, 0})
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01)
	l := body.Len()
	hs.Write([]byte{byte(l >> 16), byte(l >> 8), byte(l)})
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func TestParseTLSClientHelloFingerprint(t *testing.T) {
	a := buildTestClientHello([]uint16{0x0a0a, 0x1301, 0x1302}, "h2", true, 0x0304)
	b := buildTestClientHello([]uint16{0x1302, 0x1301}, "h2", true, 0x0304)
	c := buildTestClientHello([]uint16{0x1301, 0x1302}, "http/1.1", true, 0x0303)

	fpA := ParseTLSClientHelloFingerprint(a)
	fpB := ParseTLSClientHelloFingerprint(b)
	fpC := ParseTLSClientHelloFingerprint(c)

	if !strings.HasPrefix(fpA, "t13d0203h2_") {
		t.Fatalf("unexpected fpA = %q", fpA)
	}
	if fpA != fpB {
		t.Fatalf("GREASE and cipher order must normalize: %q vs %q", fpA, fpB)
	}
	if fpA == fpC {
		t.Fatalf("different ALPN/version must differ: %q vs %q", fpA, fpC)
	}
	if got := ParseTLSClientHelloFingerprint([]byte("GET / HTTP/1.1\r\n")); got != "" {
		t.Fatalf("plain HTTP must yield empty fingerprint, got %q", got)
	}
	if got := ParseTLSClientHelloFingerprint(a[:10]); got != "" {
		t.Fatalf("truncated record must yield empty fingerprint, got %q", got)
	}
}

func TestTlsFingerprintConnReplaysExactBytes(t *testing.T) {
	raw := buildTestClientHello([]uint16{0x1301, 0x1303}, "h2", true, 0x0304)
	serverSide, clientSide := net.Pipe()
	defer serverSide.Close()
	defer clientSide.Close()

	wrapped := NewTlsFingerprintConn(serverSide)
	ctx := WithTlsFingerprintContext(context.Background(), wrapped)

	go func() {
		_, _ = clientSide.Write(raw[:12])
		_, _ = clientSide.Write(raw[12:])
		_ = clientSide.Close()
	}()

	got, err := io.ReadAll(wrapped)
	if err != nil {
		t.Fatalf("read wrapped conn: %v", err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("replayed bytes differ: got %d want %d", len(got), len(raw))
	}
	if fp := TlsFingerprintFromContext(ctx); !strings.HasPrefix(fp, "t13d0203h2_") {
		t.Fatalf("context fingerprint = %q", fp)
	}
}
