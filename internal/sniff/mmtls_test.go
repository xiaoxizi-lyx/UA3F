package sniff

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/http/httptest"
	"testing"
	"testing/iotest"
)

func TestSniffMMTLS(t *testing.T) {
	for _, tt := range []struct {
		name string
		data []byte
		want Protocol
	}{
		{"handshake", []byte{0x16, 0xf1, 0x04, 0x01, 0x6e, 0, 0, 1, 0x6a}, MMTLS},
		{"resumption", []byte{0x19, 0xf1, 0x04, 0, 0xa1}, MMTLS},
		{"data", []byte{0x17, 0xf1, 0x04, 0, 0x20}, MMTLS},
		{"alert", []byte{0x15, 0xf1, 0x04, 0, 0x17}, MMTLS},
		{"earlier version", []byte{0x16, 0xf1, 0x03, 1, 0}, MMTLS},
		{"unknown type", []byte{0xff, 0xf1, 0x04, 0, 0x20}, TCP},
		{"unknown version", []byte{0x16, 0xf1, 0x05, 0, 0x20}, TCP},
		{"empty record", []byte{0x16, 0xf1, 0x04, 0, 0}, TCP},
		{"TLS", buildClientHello("example.org"), TLS},
		{"SSH", []byte("SSH-2.0-OpenSSH\r\n"), SSH},
		{"HTTP", []byte("POST /mmtls/demo HTTP/1.1\r\n\r\n"), HTTP},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if matched := IsMMTLSRecord(tt.data); matched != (tt.want == MMTLS) {
				t.Errorf("IsMMTLSRecord = %v for %s", matched, tt.want)
			}
			reader := bufio.NewReader(iotest.OneByteReader(bytes.NewReader(tt.data)))
			got, err := SniffProtocol(reader)
			if err != nil || got != tt.want {
				t.Fatalf("SniffProtocol = %q, %v, want %q", got, err, tt.want)
			}
			if data, err := io.ReadAll(reader); err != nil || !bytes.Equal(data, tt.data) {
				t.Fatalf("stream after sniffing = %x, %v", data, err)
			}
		})
	}
}

func TestSniffMMTLSTruncatedHeader(t *testing.T) {
	header := []byte{0x16, 0xf1, 0x04, 1, 0x6e}
	for n := range header {
		if IsMMTLSRecord(header[:n]) {
			t.Errorf("matched %d-byte packet", n)
		}
		reader := bufio.NewReader(bytes.NewReader(header[:n]))
		if ok, err := SniffMMTLS(reader); ok || !errors.Is(err, io.EOF) {
			t.Fatalf("header size %d: SniffMMTLS = %v, %v", n, ok, err)
		}
		if reader.Buffered() != n {
			t.Fatalf("header size %d: only %d bytes left", n, reader.Buffered())
		}
	}
}

func TestSniffMMTLSRequest(t *testing.T) {
	body := append([]byte{0x19, 0xf1, 0x04, 0, 0xa1}, make([]byte, 0xa1)...)
	for _, tt := range []struct {
		method, path string
		data         []byte
		want         bool
	}{
		{"POST", "/mmtls/1234?x=1", body, true},
		{"POST", "/mmtls", body, true},
		{"POST", "/mmtls/1234", []byte("plain HTTP body"), false},
		{"POST", "/mmtls/1234", body[:4], false},
		{"POST", "/mmtls/1234", body[:8], false},
		{"POST", "/mmtls-other", body, false},
		{"GET", "/mmtls/1234", body, false},
	} {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, bytes.NewReader(tt.data))
			if got := SniffMMTLSRequest(req); got != tt.want {
				t.Errorf("SniffMMTLSRequest = %v, want %v", got, tt.want)
			}
			if data, err := io.ReadAll(req.Body); err != nil || !bytes.Equal(data, tt.data) {
				t.Fatalf("body after sniffing = %x, %v", data, err)
			}
		})
	}
}

func TestSniffMMTLSExpectContinue(t *testing.T) {
	req := httptest.NewRequest("POST", "/mmtls/test", bytes.NewReader([]byte{0x16, 0xf1, 4, 0, 1, 0}))
	req.Header.Set("Expect", "100-continue")
	body := req.Body
	if SniffMMTLSRequest(req) || req.Body != body {
		t.Fatal("request with Expect should defer body reads to the HTTP handler")
	}
}
