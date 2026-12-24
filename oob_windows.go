//go:build windows

package desync

import (
	"errors"
	"net"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

const supportsOOB = true

const msgOOB = 0x1 // winsock2.h MSG_OOB

// oobSend is one overlapped MSG_OOB send. The kernel references it until the
// request completes, so it is never freed earlier.
type oobSend struct {
	data    []byte
	buf     syscall.WSABuf
	overlap syscall.Overlapped
	event   syscall.Handle
}

func (o *oobSend) close() {
	_ = syscall.CloseHandle(o.event)
	runtime.KeepAlive(o)
}

// wait reports whether the request completed within d.
func (o *oobSend) wait(d uint32) bool {
	state, err := syscall.WaitForSingleObject(o.event, d)
	return err == nil && state == syscall.WAIT_OBJECT_0
}

// reap keeps the request's memory until the kernel is done with it.
func (o *oobSend) reap() {
	for !o.wait(syscall.INFINITE) {
		time.Sleep(time.Second)
	}
	o.close()
}

// sendOOB writes p with MSG_OOB, which marks its last byte as urgent data.
// Sockets of the net package are in blocking mode, so a synchronous WSASend
// would wait for buffer space past the deadline and Close. The send is
// overlapped instead and is canceled once abort returns an error, which
// sendOOB returns. The low bit of the event keeps the completion away from
// the runtime's completion port.
func sendOOB(raw syscall.RawConn, p []byte, abort func() error) (int, error) {
	if err := abort(); err != nil {
		return 0, err
	}
	event, _, eventErr := createEventFake.Call(0, 1, 0, 0)
	if event == 0 {
		return 0, os.NewSyscallError("CreateEventW", eventErr)
	}
	o := &oobSend{data: append([]byte(nil), p...), event: syscall.Handle(event)}
	o.buf = syscall.WSABuf{Len: uint32(len(o.data)), Buf: &o.data[0]}
	o.overlap.HEvent = o.event | 1
	var sent uint32
	var opErr error
	err := raw.Control(func(fd uintptr) {
		opErr = syscall.WSASend(syscall.Handle(fd), &o.buf, 1, &sent, msgOOB, &o.overlap, nil)
	})
	if err != nil || opErr == nil || !errors.Is(opErr, syscall.ERROR_IO_PENDING) {
		o.close()
		if err == nil && opErr != nil {
			err = os.NewSyscallError("WSASend MSG_OOB", opErr)
		}
		return int(sent), err
	}
	// The wait runs outside Control, so it does not hold back a Close of the
	// socket; closing the handle completes the request.
	var abortErr error
	for !o.wait(10) {
		if abortErr = abort(); abortErr == nil {
			continue
		}
		_ = raw.Control(func(fd uintptr) { _ = syscall.CancelIoEx(syscall.Handle(fd), &o.overlap) })
		if !o.wait(100) {
			go o.reap()
			return 0, abortErr
		}
		break
	}
	defer o.close()
	err = raw.Control(func(fd uintptr) {
		var flags uint32
		r, _, resultErr := overlappedResultFake.Call(fd, uintptr(unsafe.Pointer(&o.overlap)),
			uintptr(unsafe.Pointer(&sent)), 0, uintptr(unsafe.Pointer(&flags)))
		if r == 0 {
			opErr = os.NewSyscallError("WSASend MSG_OOB", resultErr)
		} else {
			opErr = nil
		}
	})
	switch {
	case abortErr != nil:
		return int(sent), abortErr
	case err != nil:
		// The socket was closed under the request.
		return 0, net.ErrClosed
	}
	return int(sent), opErr
}
