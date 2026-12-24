package desync

import (
	"bytes"
	"crypto/tls"
	"net"
	"strings"
	"testing"
)

// writeHello sends wire through WrapConn in one Write and returns what the
// socket got.
func writeHello(t *testing.T, opts Options, wire []byte) []byte {
	t.Helper()
	near, far := net.Pipe()
	defer near.Close()
	rc := &recConn{Conn: near}
	go func() {
		buf := make([]byte, 64<<10)
		for {
			if _, err := far.Read(buf); err != nil {
				return
			}
		}
	}()
	if n, err := WrapConn(rc, opts).Write(wire); err != nil || n != len(wire) {
		t.Fatalf("Write = %d, %v; want %d", n, err, len(wire))
	}
	_ = far.Close()
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return bytes.Join(rc.segs, nil)
}

// Only the version bytes of the hello's own records change: not the
// handshake, not what follows it, not the caller's buffer.
func TestRecordVersionChangesOnlyTheHelloRecords(t *testing.T) {
	hello := captureHello(t, "www.example.com")
	twoRecords := FragmentRecord(hello, []int{40})
	tail := []byte{0x16, 3, 1, 0, 1, 0xff} // another record in the same Write
	for name, tc := range map[string]struct {
		wire    []byte
		opts    Options
		records int
	}{
		"alone":           {hello, Options{}, 1},
		"two records":     {twoRecords, Options{}, 2},
		"split by TLSRec": {hello, Options{TLSRec: []Pos{{1, true}}}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			wire := append(append([]byte(nil), tc.wire...), tail...)
			before := append([]byte(nil), wire...)
			plain := tc.opts
			tc.opts.RecordVersion = VersionTLS13Record
			got := writeHello(t, tc.opts, wire)
			if !bytes.Equal(wire, before) {
				t.Fatal("the caller's buffer was changed")
			}
			want := before
			if plain.Enabled() {
				want = writeHello(t, plain, wire)
			}
			want = append([]byte(nil), want...)
			at := 0
			for i := 0; i < tc.records; i++ {
				if want[at+2] == 4 {
					t.Fatal("the reference already has the version")
				}
				want[at+1], want[at+2] = 3, 4
				at += recordHeaderLen + int(want[at+3])<<8 + int(want[at+4])
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("sent\n% x\nwant\n% x", got, want)
			}
			if !bytes.HasSuffix(got, tail) {
				t.Fatal("the bytes after the hello were changed")
			}
		})
	}
}

// A connection that is not TLS stays as it is.
func TestRecordVersionLeavesOtherTrafficAlone(t *testing.T) {
	data := []byte("GET / HTTP/1.1\r\n\r\n")
	if got := writeHello(t, Options{RecordVersion: VersionTLS13Record}, data); !bytes.Equal(got, data) {
		t.Fatalf("%q", got)
	}
}

func TestRecordVersionHandshake(t *testing.T) {
	cert := selfSigned(t)
	for _, version := range []uint16{0x0301, 0x0302, 0x0303, 0x0304} {
		for _, max := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			near, far := net.Pipe()
			done := make(chan error, 1)
			go func() {
				done <- tls.Server(far, &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: max}).Handshake()
			}()
			opts := Options{RecordVersion: version, TLSRec: []Pos{{1, true}}}
			c := tls.Client(WrapConn(near, opts), &tls.Config{ServerName: "www.example.com", InsecureSkipVerify: true})
			if err := c.Handshake(); err != nil {
				t.Fatalf("record version %#x, TLS up to %#x: client: %v", version, max, err)
			}
			go func() { _, _ = c.Read(make([]byte, 1)) }() // session tickets
			if err := <-done; err != nil {
				t.Fatalf("record version %#x, TLS up to %#x: server: %v", version, max, err)
			}
			_ = near.Close()
			_ = far.Close()
		}
	}
}

func TestRecordVersionOptions(t *testing.T) {
	for v, ok := range map[uint16]bool{0: true, 0x0301: true, 0x0304: true, 0x0300: false, 0x0305: false, 4: false} {
		if err := (Options{RecordVersion: v}).Validate(); (err == nil) != ok {
			t.Errorf("Validate(%#x) = %v", v, err)
		}
	}
	if !(Options{RecordVersion: 0x0304}).Enabled() {
		t.Error("not enabled")
	}
	plain, a, b := Options{}.Key(), Options{RecordVersion: 0x0303}.Key(), Options{RecordVersion: 0x0304}.Key()
	if a == plain || a == b || strings.Contains(plain, "recver") {
		t.Errorf("keys %q %q %q", plain, a, b)
	}
}
