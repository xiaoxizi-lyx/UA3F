package sniff

import (
	"bufio"
	"encoding/binary"
	"io"
	"net/http"
	"strings"
)

const mmtlsHeaderLen = 5

func isMMTLSRecordType(recordType byte) bool {
	switch recordType {
	case 0x15, 0x16, 0x17, 0x19: // Alert, handshake, application data, resumption.
		return true
	default:
		return false
	}
}

func isMMTLSVersion(major, minor byte) bool {
	return major == 0xf1 && (minor == 0x03 || minor == 0x04)
}

// IsMMTLSRecord checks a complete record header at the start of a TCP payload.
// The rest of the record may arrive in later TCP segments.
func IsMMTLSRecord(data []byte) bool {
	return len(data) >= mmtlsHeaderLen && isMMTLSRecordType(data[0]) &&
		isMMTLSVersion(data[1], data[2]) && binary.BigEndian.Uint16(data[3:5]) != 0
}

// SniffMMTLS peeks at the record header without consuming stream data.
func SniffMMTLS(reader *bufio.Reader) (bool, error) {
	first, err := reader.Peek(1)
	if err != nil || !isMMTLSRecordType(first[0]) {
		return false, err
	}
	prefix, err := reader.Peek(3)
	if err != nil || !isMMTLSVersion(prefix[1], prefix[2]) {
		return false, err
	}
	header, err := reader.Peek(mmtlsHeaderLen)
	return err == nil && binary.BigEndian.Uint16(header[3:5]) != 0, err
}

// SniffMMTLSRequest checks the record inside an HTTP shortlink. Keep the
// original body closer and replay all buffered bytes to the HTTP handler.
func SniffMMTLSRequest(req *http.Request) bool {
	if req.Method != http.MethodPost || req.URL == nil || req.Body == nil || req.Body == http.NoBody {
		return false
	}
	if path := req.URL.Path; path != "/mmtls" && !strings.HasPrefix(path, "/mmtls/") {
		return false
	}
	// The client may be waiting for an interim response before sending a body.
	if req.Header.Get("Expect") != "" {
		return false
	}
	body := bufio.NewReaderSize(req.Body, mmtlsHeaderLen)
	req.Body = struct {
		io.Reader
		io.Closer
	}{body, req.Body}
	header, _ := body.Peek(mmtlsHeaderLen)
	if !IsMMTLSRecord(header) {
		return false
	}
	// A shortlink can contain several records, all within the same POST.
	recordSize := mmtlsHeaderLen + int64(binary.BigEndian.Uint16(header[3:5]))
	return req.ContentLength <= 0 || recordSize <= req.ContentLength
}
