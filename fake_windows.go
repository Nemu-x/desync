//go:build windows

package desync

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const supportsFake = true

// fakeUnsupportedReason is unused on Windows, where the fake is implemented.
const fakeUnsupportedReason = ""
const wsaIOIncomplete = syscall.Errno(996)

var fakeSlots = make(chan struct{}, 64)

// Windows client editions process at most two TransmitFile requests at once;
// a third one is not started until one of them completes. Avoid restoring TTL while an initial transmission is
// still queued behind another request. A slot is therefore held until the
// kernel completed the request, and a request that does not complete within
// Fake.Timeout is cancelled by closing its connection: nothing else frees the
// kernel's place for the next one.
var fakeTransmitSlots = make(chan struct{}, 2)

// acquireTransmitSlot waits for one of fakeTransmitSlots. Channel senders are
// served in order, so later connections cannot overtake a waiting one.
// Fake.Timeout, the write deadline and Close bound the wait.
func (c *Conn) acquireTransmitSlot() error {
	limit := c.fakeTimeout()
	timeout := time.NewTimer(limit)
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
		case fakeTransmitSlots <- struct{}{}:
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
		case fakeTransmitSlots <- struct{}{}:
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
			// Also a timeout, as this wait has always been reported.
			return fmt.Errorf("%w: no TransmitFile slot within %v: %w", ErrFakeBusy, limit, os.ErrDeadlineExceeded)
		}
	}
}

var kernel32Fake = syscall.NewLazyDLL("kernel32.dll")
var createEventFake = kernel32Fake.NewProc("CreateEventW")
var overlappedResultFake = syscall.NewLazyDLL("ws2_32.dll").NewProc("WSAGetOverlappedResult")

type nativeFake struct {
	file         syscall.Handle
	event        syscall.Handle
	overlap      syscall.Overlapped
	once         sync.Once
	transmitSlot atomic.Bool // holds one of fakeTransmitSlots
}

// releaseTransmitSlot frees the slot once. The kernel must be done with the
// request, or the request must never have been submitted.
func (o *nativeFake) releaseTransmitSlot() {
	if o.transmitSlot.Swap(false) {
		<-fakeTransmitSlots
	}
}

// completed reports whether the kernel is done with the submitted request.
func (o *nativeFake) completed() bool {
	state, err := syscall.WaitForSingleObject(o.event, 0)
	return err == nil && state == syscall.WAIT_OBJECT_0
}

// watch frees the transmit slot as soon as the request completes, while the
// pieces after the fake are still being written, and calls expire when it did
// not complete by end. stop ends the watch and waits for it; it reports
// whether expire was called.
func (o *nativeFake) watch(end time.Time, expire func()) (stop func() bool) {
	quit, done := make(chan struct{}), make(chan struct{})
	expired := false
	go func() {
		defer close(done)
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-quit:
				return
			case now := <-ticker.C:
				if o.completed() {
					o.releaseTransmitSlot()
					return
				}
				if !now.Before(end) {
					expired = true
					expire()
					return
				}
			}
		}
	}()
	return func() bool {
		close(quit)
		<-done
		return expired
	}
}

func (o *nativeFake) cleanup() {
	o.once.Do(func() {
		if o.file != syscall.InvalidHandle {
			_ = syscall.CloseHandle(o.file)
		}
		if o.event != 0 {
			_ = syscall.CloseHandle(o.event)
		}
		<-fakeSlots
		o.releaseTransmitSlot()
	})
	runtime.KeepAlive(o)
}

func newNativeFake(payload []byte) (*nativeFake, error) {
	select {
	case fakeSlots <- struct{}{}:
	default:
		return nil, ErrFakeBusy
	}
	o := &nativeFake{file: syscall.InvalidHandle}
	ok := false
	defer func() {
		if !ok {
			o.cleanup()
		}
	}()
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	path := filepath.Join(os.TempDir(), "desync-fake-"+hex.EncodeToString(random[:])+".tmp")
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// CREATE_NEW is atomic; DELETE_ON_CLOSE also covers process termination.
	o.file, err = syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.CREATE_NEW, 0x100|0x04000000, 0)
	if err != nil {
		return nil, os.NewSyscallError("CreateFile(fake)", err)
	}
	if err := o.rewrite(payload); err != nil {
		return nil, err
	}
	event, _, eventErr := createEventFake.Call(0, 1, 0, 0)
	if event == 0 {
		return nil, os.NewSyscallError("CreateEventW", eventErr)
	}
	o.event = syscall.Handle(event)
	// The socket belongs to Go's IOCP. Its poller must never receive our
	// foreign OVERLAPPED pointer. Windows suppresses the packet with bit 0.
	o.overlap.HEvent = o.event | 1
	ok = true
	return o, nil
}

func (o *nativeFake) rewrite(p []byte) error {
	if _, err := syscall.Seek(o.file, 0, io.SeekStart); err != nil {
		return err
	}
	for len(p) > 0 {
		var n uint32
		if err := syscall.WriteFile(o.file, p, &n, nil); err != nil {
			return os.NewSyscallError("WriteFile(fake)", err)
		}
		if n == 0 || int(n) > len(p) {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

func (o *nativeFake) result(socket syscall.Handle) (uint32, error) {
	var transferred, flags uint32
	r, _, err := overlappedResultFake.Call(uintptr(socket), uintptr(unsafe.Pointer(&o.overlap)),
		uintptr(unsafe.Pointer(&transferred)), 0, uintptr(unsafe.Pointer(&flags)))
	runtime.KeepAlive(o)
	if r == 0 {
		if err == syscall.Errno(0) {
			err = syscall.EINVAL
		}
		return 0, err
	}
	return transferred, nil
}

type savedTTL struct{ level, option, value int }

func restoreFakeTTL(socket syscall.Handle, saved []savedTTL) error {
	var first error
	for _, v := range saved {
		if err := syscall.SetsockoptInt(socket, v.level, v.option, v.value); err != nil && first == nil {
			first = os.NewSyscallError("restore socket TTL", err)
		}
	}
	return first
}

func setFakeTTL(socket syscall.Handle, ttl int) ([]savedTTL, error) {
	peer, err := syscall.Getpeername(socket)
	if err != nil {
		return nil, os.NewSyscallError("read fake TCP peer", err)
	}
	option := savedTTL{level: syscall.IPPROTO_IP, option: syscall.IP_TTL}
	switch addr := peer.(type) {
	case *syscall.SockaddrInet4:
	case *syscall.SockaddrInet6:
		if net.IP(addr.Addr[:]).To4() == nil {
			option.level, option.option = syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS
		}
	default:
		return nil, fmt.Errorf("desync: fake TCP peer has unsupported address family")
	}
	// Reading IP_TTL can succeed on an IPv6-only Windows socket even though
	// setting it fails. A connected TCP socket has one peer family: change
	// only its applicable option, including IPv4-mapped dual-stack peers.
	old, err := getsockoptInt(socket, option.level, option.option)
	if err != nil {
		return nil, os.NewSyscallError("read fake TTL", err)
	}
	option.value = old
	saved := []savedTTL{option}
	if err := syscall.SetsockoptInt(socket, option.level, option.option, ttl); err != nil {
		if restoreErr := restoreFakeTTL(socket, saved); restoreErr != nil {
			return nil, fmt.Errorf("set TTL: %v; restore: %w", err, restoreErr)
		}
		return nil, os.NewSyscallError("set fake TTL", err)
	}
	return saved, nil
}

// reap retains all kernel-referenced memory until cancellation completes.
// It never accesses the socket, whose handle may have been closed/reused.
func (o *nativeFake) reap() {
	for {
		state, err := syscall.WaitForSingleObject(o.event, syscall.INFINITE)
		if err == nil && state == syscall.WAIT_OBJECT_0 {
			o.cleanup()
			return
		}
		time.Sleep(time.Second)
	}
}

// sendFakePiece sends real as the fake piece and runs rest, which writes the
// pieces after it, as soon as the native request is submitted. queued (bytes
// written before the piece) needs nothing here: Winsock captures the TTL per
// send request, as ByeDPI's Windows path relies on. A rest error is returned
// as is, joined with a native error if both occur.
func (c *Conn) sendFakePiece(real, payload []byte, queued bool, rest func() error) error {
	start := time.Now()
	if err := c.fakeAbort(start); err != nil {
		return err
	}
	socketConn, ok := c.Conn.(syscall.Conn)
	if !ok {
		return ErrFakeRequiresTCP
	}
	raw, err := socketConn.SyscallConn()
	if err != nil {
		return err
	}
	ttl, err := c.fakeTTL(raw)
	if err != nil {
		return err
	}
	if err := c.acquireTransmitSlot(); err != nil {
		return err
	}
	start = time.Now() // the wait for a slot is not part of the operation
	op, err := newNativeFake(payload)
	if err != nil {
		<-fakeTransmitSlots
		return err
	}
	op.transmitSlot.Store(true)
	detached := false
	defer func() {
		if !detached {
			op.cleanup()
		}
	}()
	var nativeErr error
	submitted := false
	err = raw.Control(func(fd uintptr) {
		socket := syscall.Handle(fd)
		if nativeErr = c.fakeAbort(start); nativeErr != nil {
			return
		}
		nativeErr = func() (callErr error) {
			saved, ttlErr := setFakeTTL(socket, ttl)
			if ttlErr != nil {
				return ttlErr
			}
			defer func() {
				if restoreErr := restoreFakeTTL(socket, saved); restoreErr != nil {
					if callErr != nil {
						callErr = fmt.Errorf("%v; %w", callErr, restoreErr)
					} else {
						callErr = restoreErr
					}
				}
			}()
			if _, seekErr := syscall.Seek(op.file, 0, io.SeekStart); seekErr != nil {
				return seekErr
			}
			callErr = syscall.TransmitFile(socket, op.file, uint32(len(real)), uint32(len(real)),
				&op.overlap, nil, syscall.TF_USE_KERNEL_APC|syscall.TF_WRITE_BEHIND)
			if callErr != nil && !errors.Is(callErr, syscall.ERROR_IO_PENDING) {
				return os.NewSyscallError("TransmitFile(fake)", callErr)
			}
			submitted = true
			// Replace the file cache with original bytes before retransmission.
			// This follows the Windows mechanism documented by ByeDPI v0.17.3.
			return op.rewrite(real)
		}()
	})
	if err != nil {
		return err
	}
	if !submitted {
		return nativeErr
	}
	// ByeDPI sends this normal-TTL tail immediately after restoring the file
	// cache and TTL. Waiting for the prefix first can block until timeout:
	// the initial low-TTL data may require TCP retransmission and tail ACKs.
	// The slot must not be held past Fake.Timeout by a tail that cannot be
	// written either (the peer's window is full, no write deadline is set):
	// then the connection is closed, which cancels the request and wakes the
	// writes in rest.
	var restErr error
	if nativeErr == nil {
		stop := op.watch(start.Add(c.fakeTimeout()), func() { _ = c.Close() })
		restErr = rest()
		if stop() {
			// Report the cause, not the closed connection it led to.
			restErr, nativeErr = nil, os.ErrDeadlineExceeded
		}
	}
	err = raw.Control(func(fd uintptr) {
		socket := syscall.Handle(fd)
		for nativeErr == nil && restErr == nil {
			n, resultErr := op.result(socket)
			if !errors.Is(resultErr, wsaIOIncomplete) {
				if resultErr != nil {
					nativeErr = os.NewSyscallError("WSAGetOverlappedResult(fake)", resultErr)
				}
				if nativeErr == nil && n != uint32(len(real)) {
					nativeErr = io.ErrShortWrite
				}
				return
			}
			if nativeErr = c.fakeAbort(start); nativeErr != nil {
				break
			}
			if _, waitErr := syscall.WaitForSingleObject(op.event, 10); waitErr != nil {
				nativeErr = waitErr
				break
			}
		}
		// Returning the error makes Conn close the socket, interrupting other
		// reads/writes too. A cancelled OVERLAPPED may outlive this callback.
		_ = syscall.CancelIoEx(socket, &op.overlap)
		if _, resultErr := op.result(socket); errors.Is(resultErr, wsaIOIncomplete) {
			detached = true
			go op.reap()
		}
	})
	runtime.KeepAlive(op)
	if err != nil {
		// Close can make the second Control fail while TransmitFile is still
		// pending. Keep its file/event/OVERLAPPED alive until the close cancels
		// it; the reaper must not touch a potentially reused socket handle.
		if !detached {
			detached = true
			go op.reap()
		}
		if nativeErr == nil {
			nativeErr = err
		}
	}
	if nativeErr != nil {
		nativeErr = fmt.Errorf("desync: TCP fake: %w", nativeErr)
	}
	return errors.Join(restErr, nativeErr)
}

// fakeObservesSent is false: the Windows fake does not read the send queue
// (see fake_linux.go).
const fakeObservesSent = false

func (c *Conn) prepareFake() error { return nil }
