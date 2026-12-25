//go:build linux

package desync

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// A fake whose hop limit is large enough to reach the server corrupts the
// stream: the server's TCP accepts the decoy bytes, acknowledges them, and
// ignores the retransmission with the original ones. Every connection to that
// server then fails its handshake, however often it is retried.
//
// Whether that happened is observable. A fake that expired on the way is
// acknowledged only after TCP retransmitted the piece, so an acknowledgement
// without a retransmission proves that the low-hop segment arrived. The
// connection that finds out fails with ErrFakeReachedServer, and fakePaths
// remembers the path: later fakes to it carry the original bytes, still at the
// low hop limit. Those connections keep checking, so a path that became longer
// gets its decoys back.

var errFakeNoVerdict = errors.New("desync: no fake verdict")

// tcpProgress is the part of TCP_INFO that tells how far a piece got.
type tcpProgress struct {
	closed          bool
	unacked, sacked uint32 // segments
	retrans         uint32 // tcpi_total_retrans
	acked           uint64 // tcpi_bytes_acked
	resentBytes     uint64 // tcpi_bytes_retrans
	hasResentBytes  bool   // false before Linux 4.19
	rtt, rttvar     time.Duration
}

// progress reads TCP_INFO; ok is false when the kernel's tcp_info ends before
// tcpi_bytes_acked (Linux before 4.1) or cannot be read.
func (o *linuxAck) progress() (p tcpProgress, ok bool) {
	var buf [tcpInfoBytesRetransEnd]byte
	err := o.raw.Control(func(fd uintptr) {
		n, err := o.q.getsockopt(fd, syscall.IPPROTO_TCP, syscall.TCP_INFO, buf[:])
		if err == nil && n >= 0 && n <= len(buf) {
			p, ok = parseTCPProgress(buf[:n], nativeEndian)
		}
	})
	return p, ok && err == nil
}

// streamEnd returns the value tcpi_bytes_acked will have once everything
// written so far is acknowledged, and how many bytes of that are not
// acknowledged yet. The two counters are read separately, so it repeats until
// no acknowledgement arrived in between.
func (o *linuxAck) streamEnd() (end, unacked uint64, ok bool) {
	for i := 0; i < 8; i++ {
		before, ok := o.progress()
		if !ok {
			return 0, 0, false
		}
		s, err := o.read(true, false)
		if err != nil || s.Unacked < 0 {
			return 0, 0, false
		}
		after, ok := o.progress()
		if !ok {
			return 0, 0, false
		}
		if before.acked == after.acked {
			return after.acked + uint64(s.Unacked), uint64(s.Unacked), true
		}
	}
	return 0, 0, false
}

// fakeVerdict says what became of the low-hop transmission.
type fakeVerdict uint8

const (
	fakeUnknown fakeVerdict = iota
	fakeReached             // the server's TCP has it
	fakeExpired             // it was lost, normally at its last hop
)

// fakeWatch follows one fake piece.
type fakeWatch struct {
	obs   *linuxAck
	start uint64 // tcpi_bytes_acked when all bytes before the piece are acknowledged
	ahead uint64 // bytes before the piece that were unacknowledged when it was sent
	// retrans is tcpi_total_retrans when the original bytes were put back;
	// until then (low set) even a retransmission carries the fake bytes at
	// the low hop limit.
	retrans     uint32
	resentBytes uint64 // tcpi_bytes_retrans at that time
	low         bool
}

// newFakeWatch must run before the piece is written. It returns nil on a
// socket that does not report its progress.
func newFakeWatch(obs ackObserver) *fakeWatch {
	o, ok := obs.(*linuxAck)
	if !ok {
		return nil
	}
	start, ahead, ok := o.streamEnd()
	if !ok {
		return nil
	}
	return &fakeWatch{obs: o, start: start, ahead: ahead, low: true}
}

// restored records that later retransmissions carry the original bytes.
func (w *fakeWatch) restored() {
	if p, ok := w.obs.progress(); ok {
		w.retrans, w.resentBytes = p.retrans, p.resentBytes
	}
	w.low = false
}

func (w *fakeWatch) verdict() (fakeVerdict, tcpProgress) {
	p, ok := w.obs.progress()
	if !ok {
		return fakeUnknown, tcpProgress{closed: true}
	}
	return w.judge(p), p
}

func (w *fakeWatch) judge(p tcpProgress) fakeVerdict {
	resent := p.retrans - w.retrans
	if w.low {
		resent = 0
	}
	switch {
	case p.acked > w.start:
		// The server has at least the first byte of the piece.
		if resent == 0 {
			return fakeReached
		}
	case w.ahead > 0 && p.acked < w.start:
		// An earlier piece is still missing at the server (Disorder), so
		// the piece can only be acknowledged selectively. When everything
		// but the first segment is, the piece is as well, unless it was
		// retransmitted. The number of retransmissions does not tell: the
		// kernel merges the lost first segment with the lost piece behind
		// it (tcp_retrans_collapse) and sends both as one. Then more bytes
		// were sent again than there are before the piece.
		if p.sacked == 0 || p.sacked+1 < p.unacked {
			return fakeUnknown
		}
		if w.low || resent == 0 || resent == 1 && p.hasResentBytes && p.resentBytes-w.resentBytes <= w.ahead {
			return fakeReached
		}
		return fakeUnknown
	case w.low && p.sacked > 0:
		return fakeReached // a later segment of the piece
	}
	// The bytes before the piece may have been the ones sent again, unless
	// more was than they are.
	if resent > 0 && (w.ahead == 0 || p.hasResentBytes && p.resentBytes-w.resentBytes > w.ahead) {
		return fakeExpired
	}
	return fakeUnknown
}

const (
	fakePathTTL    = 10 * time.Minute
	fakePathsMax   = 1024
	fakePathMisses = 3
	// fakeVerdictWait is added to the round trips that a verdict takes.
	fakeVerdictWait    = 50 * time.Millisecond
	fakeVerdictWaitMax = time.Second
)

// fakePathKey names a path: the local address, which changes with the
// network, and the server's network, whose hosts share the route.
type fakePathKey struct {
	local  netip.Addr
	remote netip.Prefix
}

func fakePathOf(c net.Conn) (fakePathKey, bool) {
	remote, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return fakePathKey{}, false
	}
	ip, ok := netip.AddrFromSlice(remote.IP)
	if !ok {
		return fakePathKey{}, false
	}
	ip = ip.Unmap()
	bits := 24
	if ip.Is6() {
		bits = 48
	}
	key := fakePathKey{remote: netip.PrefixFrom(ip, bits).Masked()}
	if local, ok := c.LocalAddr().(*net.TCPAddr); ok {
		if a, ok := netip.AddrFromSlice(local.IP); ok {
			key.local = a.Unmap()
		}
	}
	return key, true
}

// fakePath holds the lowest hop limit that reached the server. It is
// forgotten fakePathTTL after it was last seen, or after fakePathMisses
// losses in a row: fewer may be ordinary packet loss. Segments that were
// already on their way when a loss was noticed do not count as another one,
// as a burst of loss hits parallel connections together.
type fakePath struct {
	ttl      int
	seen     time.Time
	misses   int
	missedAt time.Time
}

type fakePathCache struct {
	mu    sync.Mutex
	paths map[fakePathKey]fakePath
}

var fakePaths fakePathCache

// reaches reports whether a segment sent with ttl is known to reach the
// server.
func (f *fakePathCache) reaches(key fakePathKey, ttl int, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.paths[key]
	return ok && ttl >= p.ttl && now.Sub(p.seen) < fakePathTTL
}

// record updates the path with the verdict on a segment sent with ttl at sent.
func (f *fakePathCache) record(key fakePathKey, ttl int, v fakeVerdict, sent, now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, known := f.paths[key]
	switch v {
	case fakeReached:
		if !known || ttl < p.ttl || now.Sub(p.seen) >= fakePathTTL {
			p.ttl = ttl
		}
		p.seen, p.misses = now, 0
	case fakeExpired:
		if !known || ttl < p.ttl || !sent.After(p.missedAt) {
			return
		}
		p.missedAt = now
		if p.misses++; p.misses >= fakePathMisses {
			delete(f.paths, key)
			return
		}
	default:
		return
	}
	if !known && len(f.paths) >= fakePathsMax {
		f.evict(now)
	}
	if f.paths == nil {
		f.paths = make(map[fakePathKey]fakePath)
	}
	f.paths[key] = p
}

// evict drops the outdated paths, or the least recently seen one.
func (f *fakePathCache) evict(now time.Time) {
	var oldest fakePathKey
	var oldestAt time.Time
	for k, p := range f.paths {
		if now.Sub(p.seen) >= fakePathTTL {
			delete(f.paths, k)
		} else if oldestAt.IsZero() || p.seen.Before(oldestAt) {
			oldest, oldestAt = k, p.seen
		}
	}
	if len(f.paths) >= fakePathsMax {
		delete(f.paths, oldest)
	}
}

// awaitVerdict watches the piece after all pieces were written. Nothing waits
// for it on the wire, and the server's answer takes a round trip as well. A
// deadline or Close ends it without a verdict: the hello was sent.
func (c *Conn) awaitVerdict(w *fakeWatch) fakeVerdict {
	v, p := w.verdict()
	wait := 2*p.rtt + 4*p.rttvar + fakeVerdictWait
	if wait > fakeVerdictWaitMax {
		wait = fakeVerdictWaitMax
	}
	_ = c.poll(wait, errFakeNoVerdict, "fake verdict", func() (bool, error) {
		if v == fakeUnknown && !p.closed {
			v, p = w.verdict()
		}
		// Once the piece is acknowledged there is nothing more to learn.
		return v != fakeUnknown || p.closed || p.acked > w.start, nil
	})
	return v
}

func parseTCPProgress(b []byte, order binary.ByteOrder) (tcpProgress, bool) {
	if len(b) < tcpInfoBytesAckedEnd {
		return tcpProgress{}, false
	}
	micros := func(at int) time.Duration { return time.Duration(order.Uint32(b[at:])) * time.Microsecond }
	p := tcpProgress{
		closed:  b[0] == tcpStateClose,
		unacked: order.Uint32(b[tcpInfoUnackedOffset:]),
		sacked:  order.Uint32(b[tcpInfoSackedOffset:]),
		retrans: order.Uint32(b[tcpInfoTotalRetransOffset:]),
		acked:   order.Uint64(b[tcpInfoBytesAckedOffset:]),
		rtt:     micros(tcpInfoRTTOffset),
		rttvar:  micros(tcpInfoRTTVarOffset),
	}
	if len(b) >= tcpInfoBytesRetransEnd {
		p.resentBytes, p.hasResentBytes = order.Uint64(b[tcpInfoBytesRetransOffset:]), true
	}
	return p, true
}
