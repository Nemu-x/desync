//go:build linux

package desync

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func forgetFakePaths(t testing.TB) {
	t.Helper()
	forget := func() {
		fakePaths.mu.Lock()
		fakePaths.paths = nil
		fakePaths.mu.Unlock()
	}
	forget()
	t.Cleanup(forget)
}

// On loopback every hop limit reaches the server, like a fixed TTL does with
// a server a few hops away. One connection finds out and says so; the next
// ones must work. Without the check every connection delivered the decoy to
// the server and failed.
func TestLinuxFakeReachesServer(t *testing.T) {
	garbage := bytes.Repeat([]byte{'X'}, 600)
	split := []Pos{{Offset: 1, FromSNI: true}}
	for name, opts := range map[string]Options{
		"fake":           {Fake: &FakeOptions{TTL: 3, Payload: garbage}},
		"fake-prefix":    {Fake: &FakeOptions{TTL: 3, Payload: garbage, Prefix: 40}},
		"fake-tlsrec":    {TLSRec: split, Fake: &FakeOptions{TTL: 3, Payload: garbage}},
		"split-fake":     {Split: split, Fake: &FakeOptions{TTL: 3, Payload: garbage}},
		"fake-split":     {Split: split, Fake: &FakeOptions{TTL: 3, Payload: garbage, Prefix: 20}},
		"fake-sni":       {Fake: &FakeOptions{TTL: 3, SNI: []string{"decoy.example"}, Randomize: true}},
		"oob-split-fake": {Split: split, OOB: &OOBOptions{}, Fake: &FakeOptions{TTL: 3, Payload: garbage}},
	} {
		for _, network := range []string{"tcp4", "tcp6"} {
			opts := opts
			t.Run(name+"/"+network, func(t *testing.T) {
				forgetFakePaths(t)
				fds := openFDs(t)
				hello := captureHello(t, "example.test")
				client, server := loopbackPair(t, network)
				go func() { _, _ = io.Copy(io.Discard, server) }()
				w := WrapConn(client, opts)
				_ = w.SetDeadline(time.Now().Add(5 * time.Second))
				if n, err := w.Write(hello); !errors.Is(err, ErrFakeReachedServer) || n >= len(hello) {
					t.Fatalf("Write: %d %v, want ErrFakeReachedServer", n, err)
				}
				if _, err := client.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
					t.Fatalf("the corrupted connection is still open: %v", err)
				}
				_ = server.Close()
				for i := 0; i < 3; i++ {
					linuxFakeStream(t, network, opts, false)
				}
				if len(fakeSlots) != 0 {
					t.Fatalf("pending fake resources: %d", len(fakeSlots))
				}
				if after := openFDs(t); after > fds+8 { // the pairs close with the test
					t.Fatalf("file descriptors leaked: %d -> %d", fds, after)
				}
			})
		}
	}
}

// linuxFakeStream sends a hello and a tail and checks the bytes the server
// reads; the fake payload is left as it is.
func linuxFakeStream(t *testing.T, network string, opts Options, drop bool) *net.TCPConn {
	t.Helper()
	client, server := loopbackPair(t, network)
	if drop {
		dropLowHop(t, server, network == "tcp6")
	}
	hello, tail := captureHello(t, "example.test"), []byte("after the hello")
	want := FragmentRecord(hello, resolve(opts.TLSRec, mustParse(t, hello), recordHeaderLen, len(hello)))
	want = append(append([]byte(nil), want...), tail...)
	read := readUntil(server, tail)
	w := WrapConn(client, opts)
	_ = w.SetWriteDeadline(time.Now().Add(10 * time.Second))
	for _, p := range [][]byte{hello, tail} {
		if n, err := w.Write(p); err != nil || n != len(p) {
			t.Fatalf("Write: %d %v", n, err)
		}
	}
	if got := <-read; !bytes.Equal(got, want) {
		t.Fatalf("server stream changed: got %q, want %q", got, want)
	}
	return client
}

func fakePathKnown(t *testing.T, c net.Conn, ttl int) bool {
	t.Helper()
	key, ok := fakePathOf(c)
	if !ok {
		t.Fatal("no path")
	}
	return fakePaths.reaches(key, ttl, time.Now())
}

// A path that became longer than the remembered one must get its decoys back,
// and an expired fake must not be taken for one that arrived.
func TestLinuxLowHopFakePathGrows(t *testing.T) {
	garbage := bytes.Repeat([]byte{'X'}, 600)
	for name, opts := range map[string]Options{
		"fake":       {Fake: &FakeOptions{TTL: 3, Payload: garbage}},
		"split-fake": {Split: []Pos{{Offset: 1, FromSNI: true}}, Fake: &FakeOptions{TTL: 3, Payload: garbage}},
	} {
		opts := opts
		t.Run(name, func(t *testing.T) {
			forgetFakePaths(t)
			client, server := loopbackPair(t, "tcp4")
			go func() { _, _ = io.Copy(io.Discard, server) }()
			if _, err := WrapConn(client, opts).Write(captureHello(t, "example.test")); !errors.Is(err, ErrFakeReachedServer) {
				t.Fatalf("Write: %v, want ErrFakeReachedServer", err)
			}
			for i := 0; i < 5; i++ {
				c := linuxFakeStream(t, "tcp4", opts, true)
				if known := fakePathKnown(t, c, 3); known != (i < fakePathMisses-1) {
					t.Fatalf("connection %d: path remembered as short: %v", i, known)
				}
			}
		})
	}
	t.Run("disorder-fake", func(t *testing.T) {
		forgetFakePaths(t)
		opts := Options{Split: []Pos{{Offset: 1, FromSNI: true}}, Disorder: true, Fake: &FakeOptions{TTL: 3, Payload: garbage}}
		for i := 0; i < 20; i++ {
			c := linuxFakeStream(t, "tcp4", opts, true)
			if fakePathKnown(t, c, 3) {
				t.Fatalf("connection %d: an expired fake was taken for one that arrived", i)
			}
		}
	})
}

// Behind a lost first piece the server can only acknowledge selectively. Once
// the round trip outlasts the kernel's own handling of that acknowledgement,
// the wrapper sees the state in between, where Linux has merged the expired
// fake into the retransmitted first piece. On plain loopback that state never
// shows: CI runs this test on a delayed one as well.
func TestLinuxLowHopDisorderVerdict(t *testing.T) {
	garbage := bytes.Repeat([]byte{'X'}, 600)
	for name, opts := range map[string]Options{
		"split-1": {Split: []Pos{{Offset: 1}}, Disorder: true, Fake: &FakeOptions{TTL: 3, Prefix: -1, Payload: garbage}},
		"sni":     {Split: []Pos{{Offset: 1, FromSNI: true}}, Disorder: true, Fake: &FakeOptions{TTL: 3, Payload: garbage}},
		"no-hold": {Split: []Pos{{Offset: 1}}, Disorder: true, Fake: &FakeOptions{TTL: 3, Payload: garbage, Hold: time.Microsecond}},
	} {
		opts := opts
		for _, network := range []string{"tcp4", "tcp6"} {
			network := network
			t.Run("expired/"+name+"/"+network, func(t *testing.T) {
				forgetFakePaths(t)
				for i := 0; i < 5; i++ {
					if fakePathKnown(t, linuxFakeStream(t, network, opts, true), 3) {
						t.Fatalf("connection %d: an expired fake was taken for one that arrived", i)
					}
				}
			})
			t.Run("arrived/"+name+"/"+network, func(t *testing.T) {
				for i := 0; i < 5; i++ {
					forgetFakePaths(t)
					client, server := loopbackPair(t, network)
					go func() { _, _ = io.Copy(io.Discard, server) }()
					w := WrapConn(client, opts)
					_ = w.SetDeadline(time.Now().Add(5 * time.Second))
					if _, err := w.Write(captureHello(t, "example.test")); !errors.Is(err, ErrFakeReachedServer) {
						t.Fatalf("connection %d: %v, want ErrFakeReachedServer", i, err)
					}
				}
			})
		}
	}
}

// The wait for the verdict ends with the deadline and Close, and never turns
// a hello that was sent into an error.
func TestLinuxFakeVerdictWaitBounded(t *testing.T) {
	forgetFakePaths(t)
	client, server := loopbackPair(t, "tcp4")
	obs, err := newAckObserver(must(client.SyscallConn()))
	if err != nil {
		t.Fatal(err)
	}
	w := WrapConn(client, Options{Fake: &FakeOptions{TTL: 3}}).(*Conn)
	watch := newFakeWatch(obs)
	if watch == nil {
		t.Skip("TCP_INFO has no tcpi_bytes_acked")
	}
	watch.restored()
	_ = server
	start := time.Now()
	if v := w.awaitVerdict(watch); v != fakeUnknown {
		t.Fatalf("verdict %d without any transmission", v)
	}
	if d := time.Since(start); d > 2*fakeVerdictWaitMax {
		t.Fatalf("waited %v", d)
	}
	_ = w.Close()
	start = time.Now()
	if v := w.awaitVerdict(watch); v != fakeUnknown || time.Since(start) > fakeVerdictWaitMax {
		t.Fatalf("after Close: verdict %d in %v", v, time.Since(start))
	}
}

// Behind a lost first piece an expired fake gives no verdict: the wait must end
// when the server acknowledged everything, not at its limit, because the
// caller's next flight waits for this Write.
func TestLinuxLowHopVerdictWaitEndsWithAck(t *testing.T) {
	forgetFakePaths(t)
	opts := Options{Split: []Pos{{Offset: 1, FromSNI: true}}, Disorder: true, Fake: &FakeOptions{TTL: 3, Payload: bytes.Repeat([]byte{'X'}, 600), Hold: time.Millisecond}}
	quick := 0
	for i := 0; i < 10; i++ {
		client, server := loopbackPair(t, "tcp4")
		dropLowHop(t, server, false)
		go func() { _, _ = io.Copy(io.Discard, server) }()
		obs := must(newAckObserver(must(client.SyscallConn()))).(*linuxAck)
		w := WrapConn(client, opts)
		var acked time.Time
		stop := make(chan struct{})
		go func() {
			defer close(stop)
			hello, _, _ := obs.streamEnd()
			for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Microsecond) {
				if p, ok := obs.progress(); ok && p.acked > hello+100 && p.unacked == 0 {
					acked = time.Now()
					return
				}
			}
		}()
		time.Sleep(time.Millisecond)
		if _, err := w.Write(captureHello(t, "example.test")); err != nil {
			t.Fatal(err)
		}
		returned := time.Now()
		<-stop
		if acked.IsZero() {
			t.Fatal("the hello was never acknowledged")
		}
		if returned.Sub(acked) < fakeVerdictWait/2 {
			quick++
		}
	}
	if quick < 8 {
		t.Fatalf("Write returned with the acknowledgement on %d of 10 connections", quick)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestFakeWatchJudge(t *testing.T) {
	for _, tc := range []struct {
		name        string
		queued, low bool
		p           tcpProgress
		want        fakeVerdict
	}{
		{"nothing yet", false, true, tcpProgress{acked: 100, unacked: 1}, fakeUnknown},
		{"acked in the hold", false, true, tcpProgress{acked: 101}, fakeReached},
		{"acked in the hold after a low-hop probe", false, true, tcpProgress{acked: 101, retrans: 8}, fakeReached},
		{"later segment sacked in the hold", false, true, tcpProgress{acked: 100, unacked: 2, sacked: 1}, fakeReached},
		{"acked after the hold", false, false, tcpProgress{acked: 300, retrans: 7}, fakeReached},
		{"retransmitted, then acked", false, false, tcpProgress{acked: 300, retrans: 8}, fakeExpired},
		{"tail sacked, not yet retransmitted", false, false, tcpProgress{acked: 100, unacked: 2, sacked: 1, retrans: 7}, fakeUnknown},
		{"tail sacked, retransmitted", false, false, tcpProgress{acked: 100, unacked: 2, sacked: 1, retrans: 8}, fakeExpired},
		// Disorder: the piece before the fake is lost.
		{"disorder: fake sacked", true, true, tcpProgress{acked: 50, unacked: 2, sacked: 1}, fakeReached},
		{"disorder: fake and tail sacked", true, false, tcpProgress{acked: 50, unacked: 3, sacked: 2, retrans: 8, resentBytes: 1050, hasResentBytes: true}, fakeReached},
		{"disorder: fake and tail sacked, first not yet retransmitted", true, false, tcpProgress{acked: 50, unacked: 3, sacked: 2, retrans: 7}, fakeReached},
		{"disorder: fake retransmitted within the first segment", true, false, tcpProgress{acked: 50, unacked: 2, sacked: 1, retrans: 8, resentBytes: 1051, hasResentBytes: true}, fakeUnknown},
		{"disorder: kernel without tcpi_bytes_retrans", true, false, tcpProgress{acked: 50, unacked: 2, sacked: 1, retrans: 8}, fakeUnknown},
		{"disorder: only the tail sacked", true, false, tcpProgress{acked: 50, unacked: 3, sacked: 1, retrans: 8}, fakeUnknown},
		{"disorder: both retransmitted, first lost again", true, false, tcpProgress{acked: 50, unacked: 3, sacked: 2, retrans: 9}, fakeUnknown},
		{"disorder: all acked", true, false, tcpProgress{acked: 300, retrans: 9}, fakeUnknown},
		{"split: first piece acked, fake retransmitted", true, false, tcpProgress{acked: 100, unacked: 2, sacked: 1, retrans: 8, resentBytes: 1200, hasResentBytes: true}, fakeExpired},
		{"split: only the first piece retransmitted", true, false, tcpProgress{acked: 300, retrans: 8, resentBytes: 1050, hasResentBytes: true}, fakeUnknown},
	} {
		w := &fakeWatch{start: 100, low: tc.low, retrans: 7, resentBytes: 1000}
		if tc.queued {
			w.ahead = 50
		}
		if got := w.judge(tc.p); got != tc.want {
			t.Errorf("%s: verdict %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestFakePathCache(t *testing.T) {
	now := time.Now()
	key := func(i int) fakePathKey {
		return fakePathKey{remote: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24)}
	}
	var f fakePathCache
	record := func(k fakePathKey, ttl int, v fakeVerdict) {
		now = now.Add(time.Millisecond)
		f.record(k, ttl, v, now, now)
	}
	want := func(k fakePathKey, ttl int, at time.Time, reaches bool) {
		t.Helper()
		if got := f.reaches(k, ttl, at); got != reaches {
			t.Fatalf("ttl %d: %v, want %v", ttl, got, reaches)
		}
	}
	record(key(0), 5, fakeExpired)
	record(key(0), 5, fakeUnknown)
	want(key(0), 5, now, false)
	record(key(0), 5, fakeReached)
	want(key(0), 4, now, false)
	want(key(0), 5, now, true)
	want(key(0), 8, now, true)
	want(key(1), 8, now, false)
	want(key(0), 5, now.Add(fakePathTTL), false)
	record(key(0), 8, fakeReached)
	want(key(0), 5, now, true)
	for i := 0; i < 5; i++ { // a lower hop limit says nothing about this one
		record(key(0), 4, fakeExpired)
	}
	want(key(0), 5, now, true)
	for i := 0; i < 5; i++ { // single losses
		record(key(0), 5, fakeExpired)
		record(key(0), 5, fakeReached)
	}
	want(key(0), 5, now, true)
	sent := now
	for i := 0; i < 10; i++ { // one burst of loss on parallel connections
		now = now.Add(time.Millisecond)
		f.record(key(0), 5, fakeExpired, sent, now)
	}
	want(key(0), 5, now, true)
	for i := 1; i < fakePathMisses; i++ {
		record(key(0), 5, fakeExpired)
	}
	want(key(0), 5, now, false)
	for i := 0; i < 3*fakePathsMax; i++ {
		record(key(i), 5, fakeReached)
	}
	if n := len(f.paths); n != fakePathsMax {
		t.Fatalf("%d paths, want %d", n, fakePathsMax)
	}
	want(key(3*fakePathsMax-1), 5, now, true)

	for _, tc := range []struct{ remote, prefix string }{
		{"192.0.2.77", "192.0.2.0/24"}, {"::ffff:192.0.2.77", "192.0.2.0/24"}, {"2001:db8:1:2::3", "2001:db8:1::/48"},
	} {
		k, ok := fakePathOf(addrConn{remote: &net.TCPAddr{IP: net.ParseIP(tc.remote)}, local: &net.TCPAddr{IP: net.ParseIP("10.0.0.1")}})
		if got := fmt.Sprint(k.local, " ", k.remote); !ok || got != "10.0.0.1 "+tc.prefix {
			t.Fatalf("%s: %s %v", tc.remote, got, ok)
		}
	}
}

type addrConn struct {
	net.Conn
	local, remote net.Addr
}

func (c addrConn) LocalAddr() net.Addr  { return c.local }
func (c addrConn) RemoteAddr() net.Addr { return c.remote }
