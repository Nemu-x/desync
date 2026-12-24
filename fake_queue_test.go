//go:build windows || linux

package desync

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

// occupyFakeQueue takes every place, as the fakes of other connections do.
func occupyFakeQueue(t *testing.T) (free func()) {
	t.Helper()
	q := fakeQueue()
	if len(q) != 0 {
		t.Fatal("pending fakes before test")
	}
	for i := 0; i < cap(q); i++ {
		q <- struct{}{}
	}
	return func() {
		for i := 0; i < cap(q); i++ {
			<-q
		}
	}
}

// However the wait for a turn ends, the caller can tell it from a failure of
// the strategy.
func TestFakeQueueIsNotTheStrategysFailure(t *testing.T) {
	defer occupyFakeQueue(t)()
	hello := captureHello(t, "example.test")
	for name, c := range map[string]struct {
		timeout time.Duration
		end     func(net.Conn)
		want    error
	}{
		"fake timeout":   {50 * time.Millisecond, func(net.Conn) {}, nil},
		"write deadline": {0, func(c net.Conn) { _ = c.SetWriteDeadline(time.Now().Add(50 * time.Millisecond)) }, os.ErrDeadlineExceeded},
		"later deadline": {0, func(c net.Conn) {
			time.AfterFunc(50*time.Millisecond, func() { _ = c.SetDeadline(time.Now()) })
		}, os.ErrDeadlineExceeded},
		"close": {0, func(c net.Conn) { time.AfterFunc(50*time.Millisecond, func() { _ = c.Close() }) }, net.ErrClosed},
	} {
		t.Run(name, func(t *testing.T) {
			client, _ := loopbackPair(t, "tcp4")
			w := WrapConn(client, Options{Fake: &FakeOptions{TTL: 4, Timeout: c.timeout}}).(*Conn)
			c.end(w)
			_, err := w.Write(hello)
			if !errors.Is(err, ErrFakeBusy) || c.want != nil && !errors.Is(err, c.want) {
				t.Errorf("Write: %v, want ErrFakeBusy and %v", err, c.want)
			}
			if !w.FakeQueued() {
				t.Error("FakeQueued is false")
			}
		})
	}
	t.Run("deadline passed before", func(t *testing.T) {
		client, _ := loopbackPair(t, "tcp4")
		w := WrapConn(client, Options{Fake: &FakeOptions{TTL: 4}}).(*Conn)
		_ = w.SetWriteDeadline(time.Now().Add(-time.Second))
		if _, err := w.Write(hello); !errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, ErrFakeBusy) || w.FakeQueued() {
			t.Errorf("never waited: %v, queued %v", err, w.FakeQueued())
		}
	})
	// crypto/tls returns the context's error and drops the one of the write.
	t.Run("handshake context", func(t *testing.T) {
		client, _ := loopbackPair(t, "tcp4")
		w := WrapConn(client, Options{Fake: &FakeOptions{TTL: 4}}).(*Conn)
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		err := tls.Client(w, &tls.Config{InsecureSkipVerify: true}).HandshakeContext(ctx)
		if err == nil || !w.FakeQueued() {
			t.Errorf("handshake: %v, queued %v", err, w.FakeQueued())
		}
	})
}

// A fake that got its turn is not marked, whether it had to wait or not.
func TestFakeQueuedEndsWithTheTurn(t *testing.T) {
	hello := captureHello(t, "example.test")
	for _, wait := range []bool{false, true} {
		client, server := loopbackPair(t, "tcp4")
		go func() { _, _ = io.Copy(io.Discard, server) }()
		w := WrapConn(client, Options{Fake: &FakeOptions{TTL: 64, Payload: hello}}).(*Conn)
		if wait {
			time.AfterFunc(50*time.Millisecond, occupyFakeQueue(t))
		}
		if _, err := w.Write(hello); err != nil || w.FakeQueued() {
			t.Errorf("wait %v: %v, queued %v", wait, err, w.FakeQueued())
		}
	}
}
