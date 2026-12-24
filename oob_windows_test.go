//go:build windows

package desync

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

// fullSocketPair returns a connection whose send buffer is full because the
// peer reads nothing.
func fullSocketPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if client, err = net.Dial("tcp", ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	if server, err = ln.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	chunk := make([]byte, 1<<20)
	for {
		if err := client.SetWriteDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write(chunk); err != nil {
			break
		}
	}
	if err := client.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	return client, server
}

// The urgent send of a full socket ends at the write deadline, at a deadline
// set while it waits, and at Close of the wrapper or of the socket.
func TestWindowsOOBFullSocketInterrupted(t *testing.T) {
	for name, tc := range map[string]struct {
		before, during func(w, raw net.Conn) error
		want           error
	}{
		"deadline":       {before: func(w, _ net.Conn) error { return w.SetWriteDeadline(time.Now().Add(200 * time.Millisecond)) }, want: os.ErrDeadlineExceeded},
		"later deadline": {during: func(w, _ net.Conn) error { return w.SetWriteDeadline(time.Now()) }, want: os.ErrDeadlineExceeded},
		"close":          {during: func(w, _ net.Conn) error { return w.Close() }, want: net.ErrClosed},
		"socket close":   {during: func(_, raw net.Conn) error { return raw.Close() }, want: net.ErrClosed},
	} {
		tc := tc
		t.Run(name, func(t *testing.T) {
			raw, server := fullSocketPair(t)
			w := WrapConn(raw, Options{Split: []Pos{{Offset: 1}}, OOB: &OOBOptions{}})
			if tc.before != nil {
				if err := tc.before(w, raw); err != nil {
					t.Fatal(err)
				}
			}
			out := make(chan error, 2)
			go func() { _, err := w.Write(defaultFakeTLS()); out <- err }()
			// Unblocks a send that ignores the interruption, so that the
			// test fails instead of hanging in Close.
			defer func() { go io.Copy(io.Discard, server) }()
			if tc.during != nil {
				time.Sleep(200 * time.Millisecond)
				select {
				case err := <-out:
					t.Fatalf("the socket was not full: %v", err)
				default:
				}
				done := make(chan error, 1)
				go func() { done <- tc.during(w, raw) }()
				select {
				case err := <-done:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("the interruption itself blocked")
				}
			}
			select {
			case err := <-out:
				if !errors.Is(err, tc.want) {
					t.Fatalf("got %v, want %v", err, tc.want)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("the urgent send ignored the interruption")
			}
		})
	}
}

// An urgent send that has to wait for the peer still delivers the exact
// stream, without the urgent byte.
func TestWindowsOOBWaitsForSpace(t *testing.T) {
	raw, server := fullSocketPair(t)
	w := WrapConn(raw, Options{Split: []Pos{{Offset: 1}}, OOB: &OOBOptions{}})
	hello := defaultFakeTLS()
	out := make(chan error, 1)
	go func() {
		n, err := w.Write(hello)
		if err == nil && n != len(hello) {
			err = io.ErrShortWrite
		}
		out <- errors.Join(err, w.Close())
	}()
	time.Sleep(200 * time.Millisecond)
	select {
	case err := <-out:
		t.Fatalf("the socket was not full: %v", err)
	default:
	}
	got, err := io.ReadAll(server)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-out; err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(got, append(make([]byte, 64), hello...)) {
		t.Fatal("the server did not read the exact ClientHello")
	}
}
