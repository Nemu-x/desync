//go:build linux

package desync

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// tunSegment is a TCP data segment that left the TUN device.
type tunSegment struct {
	ttl  byte
	data []byte
	at   time.Time
}

// openTestTun creates a TUN device with 192.0.2.1/24 (TEST-NET-1).
func openTestTun(t *testing.T) *os.File {
	t.Helper()
	unavailable := func(what string, err error) {
		t.Helper()
		if os.Getenv("DESYNC_REQUIRE_LOWHOP") == "" {
			t.Skipf("%s: %v; needs NET_ADMIN and /dev/net/tun", what, err)
		}
		t.Fatalf("%s: %v", what, err)
	}
	fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		unavailable("open /dev/net/tun", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = syscall.Close(fd)
		}
	}()
	ioctl := func(fd int, req uintptr, ifreq *[40]byte) error {
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(unsafe.Pointer(ifreq))); errno != 0 {
			return errno
		}
		return nil
	}
	const tunSetIff = 0x400454ca
	var link [40]byte
	copy(link[:], "desynctest%d")
	nativeEndian.PutUint16(link[16:], syscall.IFF_TUN|syscall.IFF_NO_PI)
	if err := ioctl(fd, tunSetIff, &link); err != nil {
		unavailable("TUNSETIFF", err)
	}
	control, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(control)
	for _, a := range []struct {
		req uintptr
		ip  [4]byte
	}{{syscall.SIOCSIFADDR, [4]byte{192, 0, 2, 1}}, {syscall.SIOCSIFNETMASK, [4]byte{255, 255, 255, 0}}} {
		var r [40]byte
		copy(r[:16], link[:16])
		nativeEndian.PutUint16(r[16:], syscall.AF_INET)
		copy(r[20:], a.ip[:])
		if err := ioctl(control, a.req, &r); err != nil {
			unavailable("configure TUN", err)
		}
	}
	nativeEndian.PutUint16(link[16:], syscall.IFF_UP|syscall.IFF_RUNNING)
	if err := ioctl(control, syscall.SIOCSIFFLAGS, &link); err != nil {
		unavailable("configure TUN", err)
	}
	ok = true
	f := os.NewFile(uintptr(fd), "tun")
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func inetChecksum(sum uint32, parts ...[]byte) uint16 {
	for _, b := range parts {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// serveTun answers every SYN and acknowledges nothing else, so the client
// retransmits. It takes each data packet off the device queue only after
// delay. Reading a TUN device copies the packet then, as a network card does
// when a queued packet reaches it.
func serveTun(tun *os.File, delay time.Duration, segments chan<- tunSegment) {
	b := make([]byte, 65536)
	for {
		n, err := tun.Read(b)
		if err != nil {
			return
		}
		if n < 40 || b[0] != 0x45 || b[9] != syscall.IPPROTO_TCP {
			continue
		}
		ip, tcp := b[:20], b[20:n]
		if tcp[13]&2 == 0 { // not a SYN
			if off := int(tcp[12]>>4) * 4; len(tcp) > off {
				segments <- tunSegment{ttl: ip[8], data: append([]byte(nil), tcp[off:]...), at: time.Now()}
			}
			continue
		}
		r := make([]byte, 40)
		r[0], r[3], r[8], r[9] = 0x45, 40, 64, syscall.IPPROTO_TCP
		copy(r[12:16], ip[16:20])
		copy(r[16:20], ip[12:16])
		copy(r[20:22], tcp[2:4])
		copy(r[22:24], tcp[0:2])
		binary.BigEndian.PutUint32(r[24:], 1000)
		binary.BigEndian.PutUint32(r[28:], binary.BigEndian.Uint32(tcp[4:])+1)
		r[32], r[33] = 5<<4, 0x12 // SYN, ACK
		binary.BigEndian.PutUint16(r[34:], 60000)
		binary.BigEndian.PutUint16(r[10:], inetChecksum(0, r[:20]))
		binary.BigEndian.PutUint16(r[36:], inetChecksum(syscall.IPPROTO_TCP+20, r[12:20], r[20:]))
		if _, err := tun.Write(r); err != nil {
			return
		}
		if delay > 0 {
			waitTunQueued(tun)
			time.Sleep(delay)
		}
	}
}

// waitTunQueued takes the client's bare ACK off the queue and returns once
// the packet after it, the fake piece, is queued.
func waitTunQueued(tun *os.File) {
	b := make([]byte, 128)
	_, _ = tun.Read(b)
	raw, err := tun.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Read(func(fd uintptr) bool {
		var set syscall.FdSet
		if int(fd) >= syscall.FD_SETSIZE {
			return true
		}
		bits := 8 * int(unsafe.Sizeof(set.Bits[0]))
		set.Bits[int(fd)/bits] |= 1 << (uint(fd) % uint(bits))
		n, err := syscall.Select(int(fd)+1, &set, nil, nil, &syscall.Timeval{})
		return n > 0 || err != nil
	})
}

// A fake piece that waits in a local egress queue after it left TCP must
// still reach the wire as the fake, and only a retransmission at the normal
// hop limit may carry the original bytes.
func testLinuxFakeEgressQueue(t *testing.T) {
	const lowTTL = 3
	hello := captureHello(t, "example.test")
	hello[len(hello)-1] = 0 // random otherwise; it leaves alone, and 'X' marks the fake
	garbage := bytes.Repeat([]byte{'X'}, len(hello))
	for _, tc := range []struct {
		name        string
		delay, hold time.Duration
		repeats     bool // the hold outlasts a retransmission timeout
	}{
		{name: "default-hold", delay: 3 * time.Millisecond},
		{name: "long-hold", delay: 50 * time.Millisecond, hold: 700 * time.Millisecond, repeats: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			segments := make(chan tunSegment, 64)
			go serveTun(openTestTun(t), tc.delay, segments)
			const conns = 5
			fakes := 0
			for i := 0; i < conns; i++ {
				c, err := net.DialTimeout("tcp4", "192.0.2.2:443", 5*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				w := WrapConn(c, Options{Fake: &FakeOptions{TTL: lowTTL, Payload: garbage, Hold: tc.hold}})
				_ = w.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if _, err := w.Write(hello); err != nil {
					t.Fatal(err)
				}
				var low, lowFakes int
				var first time.Time
				timeout := time.After(10 * time.Second)
				for done := false; !done; {
					select {
					case s := <-segments:
						if first.IsZero() {
							first = s.at
						}
						switch {
						case s.ttl == lowTTL && s.data[0] == 'X':
							low++
							lowFakes++
						case s.ttl == lowTTL:
							low++
						case s.data[0] == 'X':
							t.Fatalf("the fake left with TTL %d", s.ttl)
						case len(s.data) >= len(hello)-1 && bytes.HasPrefix(hello, s.data):
							done = true // the original, retransmitted at the normal hop limit
						}
					case <-timeout:
						t.Fatal("no retransmission with the original bytes")
					}
				}
				if low > 0 && lowFakes == low {
					fakes++
				}
				if tc.repeats && low < 2 {
					t.Errorf("connection %d: %d low-hop segments, want a retransmission during the hold", i, low)
				}
				_ = c.(*net.TCPConn).SetLinger(0)
				_ = w.Close()
				for len(segments) > 0 {
					<-segments
				}
			}
			t.Logf("%d of %d connections sent only the fake at the low hop limit", fakes, conns)
			// One late reader wakeup on a loaded machine may exceed the default hold.
			if min := conns - 1; fakes < min {
				t.Fatalf("the original ClientHello left in the low-hop segment: %d of %d fakes", fakes, conns)
			}
		})
	}
}

// The hold keeps the low hop limit and delays the tail; Fake.Timeout cuts it
// short, and the write deadline and Close end it with everything restored.
func TestLinuxLowHopFakeHold(t *testing.T) {
	real, fake, tail := bytes.Repeat([]byte{'r'}, 300), bytes.Repeat([]byte{'f'}, 300), []byte("tail")
	for _, tc := range []struct {
		name          string
		hold, timeout time.Duration
		stop          string
		min, max      time.Duration
		want          error
	}{
		{name: "default", min: defaultFakeHold, max: 2 * time.Second},
		{name: "set", hold: 150 * time.Millisecond, min: 150 * time.Millisecond, max: 2 * time.Second},
		{name: "timeout-cuts-default", timeout: 5 * time.Millisecond, max: 2 * time.Second},
		{name: "deadline", hold: 20 * time.Second, timeout: time.Minute, stop: "deadline", min: 100 * time.Millisecond, max: 10 * time.Second, want: os.ErrDeadlineExceeded},
		{name: "close", hold: 20 * time.Second, timeout: time.Minute, stop: "close", min: 100 * time.Millisecond, max: 10 * time.Second, want: net.ErrClosed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := loopbackPair(t, "tcp4")
			dropLowHop(t, server, false) // an arriving fake ends the hold
			before := tcpHop(t, client)
			w := WrapConn(client, Options{Fake: &FakeOptions{TTL: 3, Hold: tc.hold, Timeout: tc.timeout}}).(*Conn)
			start := time.Now()
			switch tc.stop {
			case "deadline":
				_ = w.SetWriteDeadline(start.Add(100 * time.Millisecond))
			case "close":
				time.AfterFunc(100*time.Millisecond, func() { w.Close() })
			}
			held := make(chan int, 1)
			if tc.hold > 0 {
				time.AfterFunc(50*time.Millisecond, func() { c, _ := ProbeConn(client); held <- c.TTL })
			}
			err := w.sendFake(real, fake, tail)
			took := time.Since(start)
			if !errors.Is(err, tc.want) {
				t.Fatalf("sendFake: %v, want %v", err, tc.want)
			}
			if took < tc.min || took > tc.max {
				t.Fatalf("took %v, want %v..%v", took, tc.min, tc.max)
			}
			if tc.hold > 0 {
				if hop := <-held; hop != 3 {
					t.Fatalf("hop limit %d during the hold", hop)
				}
			}
			if tc.stop != "close" {
				if after := tcpHop(t, client); after != before {
					t.Fatalf("hop limit not restored: %d -> %d", before, after)
				}
			}
			if len(fakeSlots) != 0 {
				t.Fatalf("pending fake resources: %d", len(fakeSlots))
			}
		})
	}
}
