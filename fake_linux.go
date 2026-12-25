//go:build linux

package desync

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
	"unsafe"
)

const supportsFake = true

// fakeObservesSent: the fake keeps its bytes and the low hop limit until the
// send queue reports them transmitted (and for FakeOptions.Hold after it), so it needs the socket's unsent-byte
// count (SIOCOUTQNSD, or TCP_INFO where that is denied, as on Android).
const fakeObservesSent = true

// prepareFake checks, before any piece is written, that the socket can
// report its unsent bytes; a socket that cannot fails here, never with a
// fake sent without that observation.
func (c *Conn) prepareFake() error {
	_, _, err := c.fakeObserver()
	return err
}

func (c *Conn) fakeObserver() (syscall.RawConn, ackObserver, error) {
	raw, err := socketOf(c.Conn)
	if err != nil {
		return nil, nil, ErrFakeRequiresTCP
	}
	obs, err := c.observer(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("desync: TCP fake: %w", err)
	}
	if err := requireSent(obs, ErrFakeUnsupported); err != nil {
		return nil, nil, err
	}
	return raw, obs, nil
}

// fakeUnsupportedReason is unused on Linux, where the fake is implemented.
const fakeUnsupportedReason = ""

// fakeSlots bounds the pages and pipes held by concurrent fake operations.
var fakeSlots = make(chan struct{}, 64)

// acquireFakeSlot waits for one of fakeSlots. Every operation keeps its slot
// for at least FakeOptions.Hold, so a burst of connections queues here instead
// of failing; Fake.Timeout, the write deadline and Close bound the wait.
func (c *Conn) acquireFakeSlot() error {
	timeout := time.NewTimer(c.fakeTimeout())
	defer timeout.Stop()
	for {
		deadline, changed, err := c.writeState()
		if err != nil {
			if c.fakeQueued.Load() {
				return queueError(err)
			}
			return err
		}
		select {
		case fakeSlots <- struct{}{}:
			c.fakeQueued.Store(false)
			return nil
		default:
			c.fakeQueued.Store(true)
		}
		var expired <-chan time.Time
		var timer *time.Timer
		if !deadline.IsZero() {
			timer = time.NewTimer(time.Until(deadline))
			expired = timer.C
		}
		acquired, busy := false, false
		select {
		case fakeSlots <- struct{}{}:
			acquired = true
		case <-timeout.C:
			busy = true
		case <-c.closed:
		case <-changed:
		case <-expired:
		}
		if timer != nil {
			timer.Stop()
		}
		if acquired {
			c.fakeQueued.Store(false)
			return nil
		}
		if busy {
			return ErrFakeBusy
		}
	}
}

const (
	spliceFMove     = 0x1 // linux/splice.h SPLICE_F_MOVE
	spliceFNonblock = 0x2 // SPLICE_F_NONBLOCK
	spliceFGift     = 0x8 // SPLICE_F_GIFT
	// spliceChunk stays within a default pipe (16 buffers of at least 4 KiB).
	spliceChunk = 64 << 10
)

// spliceFake owns one shared anonymous mapping holding the prefix and a pipe.
//
// The mechanism follows ByeDPI v0.17.3 (desync.c send_fake, MIT; see
// third_party/BYEDPI-LICENSE): vmsplice puts references to the mapping's
// pages into the pipe, and splice moves those references into the socket's
// send queue without copying. The queued segment therefore reads the page
// whenever it is transmitted. The page holds the fake bytes during the first,
// low-hop transmission and the original bytes before the hop limit is
// restored, so a retransmission carries the original. "Transmitted" is only
// observable as having left TCP; a qdisc or driver queue reads the page later,
// which is what FakeOptions.Hold allows for. Unlike ByeDPI the
// mapping is MAP_SHARED: a fork cannot make it copy-on-write, which would
// leave the kernel's reference on a page still holding the fake bytes.
type spliceFake struct {
	page      []byte
	pipe      [2]int
	restored  bool
	unmapped  bool
	pipesOpen bool
}

func newSpliceFake(payload []byte) (*spliceFake, error) {
	size := len(payload)
	pageSize := os.Getpagesize()
	size = (size + pageSize - 1) / pageSize * pageSize
	page, err := syscall.Mmap(-1, 0, size, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED|syscall.MAP_ANON)
	if err != nil {
		return nil, os.NewSyscallError("mmap(fake)", err)
	}
	o := &spliceFake{page: page}
	copy(o.page, payload)
	var p [2]int
	if err := syscall.Pipe2(p[:], syscall.O_CLOEXEC|syscall.O_NONBLOCK); err != nil {
		o.restored = true // nothing references the page yet
		o.release()
		return nil, os.NewSyscallError("pipe2(fake)", err)
	}
	o.pipe, o.pipesOpen = p, true
	return o, nil
}

// restore writes the original bytes over the page the kernel may reference.
func (o *spliceFake) restore(real []byte) {
	copy(o.page, real)
	o.restored = true
}

// release closes the pipe (dropping references it still holds) and unmaps
// the page. The kernel keeps its own page references alive; their content is
// the original bytes written by restore.
func (o *spliceFake) release() {
	if o.pipesOpen {
		_ = syscall.Close(o.pipe[0])
		_ = syscall.Close(o.pipe[1])
		o.pipesOpen = false
	}
	if !o.unmapped && o.restored {
		_ = syscall.Munmap(o.page)
		o.unmapped = true
	}
}

func vmsplice(fd int, p []byte, flags int) (int, error) {
	iov := syscall.Iovec{Base: &p[0]}
	iov.SetLen(len(p))
	n, _, errno := syscall.Syscall6(syscall.SYS_VMSPLICE, uintptr(fd), uintptr(unsafe.Pointer(&iov)), 1, uintptr(flags), 0, 0)
	if errno != 0 {
		return 0, errno
	}
	return int(n), nil
}

// step moves up to one chunk from the page through the pipe into the socket.
// It returns the bytes that reached the socket and whether it must wait for
// socket space.
func (o *spliceFake) step(fd uintptr, sent, inPipe, total int) (moved, piped int, again bool, err error) {
	if inPipe == 0 {
		end := sent + spliceChunk
		if end > total {
			end = total
		}
		n, err := vmsplice(o.pipe[1], o.page[sent:end], spliceFGift|spliceFNonblock)
		if err != nil {
			return 0, 0, false, os.NewSyscallError("vmsplice(fake)", err)
		}
		if n <= 0 {
			return 0, 0, false, os.NewSyscallError("vmsplice(fake)", syscall.EIO)
		}
		inPipe, piped = n, n
	}
	n, err := syscall.Splice(o.pipe[0], nil, int(fd), nil, inPipe, spliceFMove|spliceFNonblock)
	if err == syscall.EAGAIN || err == syscall.EINTR {
		return 0, piped, true, nil
	}
	if err != nil {
		return 0, piped, false, os.NewSyscallError("splice(fake)", err)
	}
	if n <= 0 {
		return 0, piped, false, os.NewSyscallError("splice(fake)", syscall.EIO)
	}
	return int(n), piped, false, nil
}

// sendFakePiece sends real as the fake piece, then runs rest, which writes
// the pieces after it with the original page in place and the hop limit
// restored. When queued, bytes were written before the piece: the hop limit
// is lowered only once SIOCOUTQNSD reports them transmitted, so none of them
// goes out with it (ByeDPI waits for sock_has_notsent between parts). A rest
// error is returned as is.
func (c *Conn) sendFakePiece(real, payload []byte, queued bool, rest func() error) error {
	start := time.Now()
	if err := c.fakeAbort(start); err != nil {
		return err
	}
	raw, obs, err := c.fakeObserver()
	if err != nil {
		return err
	}
	ttl, err := c.fakeTTL(raw)
	if err != nil {
		return err
	}
	if queued {
		if err := c.poll(c.fakeTimeout()-time.Since(start), os.ErrDeadlineExceeded, "TCP fake: wait for earlier pieces", func() (bool, error) {
			return obs.reached(SplitWaitSent, 0)
		}); err != nil {
			return err
		}
	}
	path, pathOK := fakePathOf(c.Conn)
	sent := time.Now() // a lower bound
	watch, harmless, err := c.transmitFake(raw, obs, path, real, payload, ttl)
	if err != nil {
		if errors.Is(err, ErrFakeReachedServer) && pathOK {
			fakePaths.record(path, ttl, fakeReached, sent, time.Now())
		}
		return err
	}
	// The original piece is in place and the hop limit restored: the later
	// pieces and every retransmission go out normally.
	if err := rest(); err != nil || watch == nil {
		return err
	}
	verdict := c.awaitVerdict(watch)
	if pathOK {
		fakePaths.record(path, ttl, verdict, sent, time.Now())
	}
	if verdict == fakeReached && !harmless {
		return ErrFakeReachedServer
	}
	return nil
}

// transmitFake sends the piece with payload at the low hop limit and leaves
// the original bytes in its place. It holds a fake slot meanwhile. On a path
// that ttl is known to reach, the decoy would replace the hello at the server:
// the original bytes are sent at the same hop limit instead, and arrive as the
// decoy did, or show that the path is longer now. harmless reports that the
// bytes sent were the original ones. The watch is nil on a socket that does
// not report its progress.
func (c *Conn) transmitFake(raw syscall.RawConn, obs ackObserver, path fakePathKey, real, payload []byte, ttl int) (watch *fakeWatch, harmless bool, err error) {
	if err := c.acquireFakeSlot(); err != nil {
		return nil, false, err
	}
	defer func() { <-fakeSlots }()
	start := time.Now() // the wait for a slot is not part of the operation
	if fakePaths.reaches(path, ttl, start) {
		payload = real
	}
	op, err := newSpliceFake(payload)
	if err != nil {
		return nil, false, err
	}
	watch = newFakeWatch(obs)
	if err := c.spliceFake(raw, obs, op, watch, real, ttl, start); err != nil {
		if err == ErrFakeReachedServer {
			return nil, false, err
		}
		return nil, false, fmt.Errorf("desync: TCP fake: %w", err)
	}
	return watch, bytes.Equal(payload, real), nil
}

// spliceFake transmits the fake prefix with the low hop limit. Whatever
// happens, the page is rewritten with the original bytes, then the hop limit
// is restored, then the resources are released.
func (c *Conn) spliceFake(raw syscall.RawConn, obs ackObserver, op *spliceFake, watch *fakeWatch, real []byte, ttl int, start time.Time) (err error) {
	defer func() {
		op.restore(real)
		op.release()
	}()
	harmless := bytes.Equal(op.page[:len(real)], real)
	saved, err := lowerHop(raw, ttl)
	if err != nil {
		return err
	}
	defer func() {
		// The page must hold the original bytes before a normal hop limit
		// lets a retransmission reach the server.
		op.restore(real)
		if watch != nil {
			watch.restored()
		}
		if restoreErr := restoreHop(raw, saved); restoreErr != nil {
			err = errors.Join(err, restoreErr)
		}
	}()
	timeout := c.fakeTimeout()
	remaining := func() time.Duration { return timeout - time.Since(start) }
	sent, inPipe := 0, 0
	err = c.poll(remaining(), os.ErrDeadlineExceeded, "splice", func() (bool, error) {
		var opErr error
		controlErr := raw.Control(func(fd uintptr) {
			for sent < len(real) {
				moved, piped, again, e := op.step(fd, sent, inPipe, len(real))
				inPipe += piped - moved
				sent += moved
				if e != nil || again {
					opErr = e
					return
				}
			}
		})
		if controlErr != nil {
			return false, controlErr
		}
		return sent == len(real), opErr
	})
	if err != nil {
		return err
	}
	// Keep the fake bytes and low hop limit until the whole prefix left TCP
	// once (SIOCOUTQNSD is zero).
	if err := c.poll(remaining(), os.ErrDeadlineExceeded, "fake transmission", func() (bool, error) {
		return obs.reached(SplitWaitSent, int64(len(real)))
	}); err != nil {
		return err
	}
	// The segment may still wait in a local egress queue, which reads the
	// page when it sends it. The fake was handed over in time, so running out
	// of Timeout only shortens the hold. Bytes that equal the original need
	// none.
	hold := c.opts.Fake.hold()
	if left := remaining(); hold > left {
		hold = left
	}
	if hold <= 0 || harmless {
		return nil
	}
	if watch == nil {
		return c.waitWriteDelay(hold)
	}
	verdict := fakeUnknown
	err = c.poll(hold, errFakeNoVerdict, "fake hold", func() (bool, error) {
		verdict, _ = watch.verdict()
		return verdict == fakeReached, nil
	})
	if err == errFakeNoVerdict {
		return nil // held for the whole time
	}
	if err == nil {
		return ErrFakeReachedServer
	}
	return err
}
