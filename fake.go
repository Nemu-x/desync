package desync

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"
)

var (
	ErrFakeUnsupported = errors.New("desync: TCP fake is not implemented on this platform")
	ErrFakeRequiresTCP = errors.New("desync: TCP fake requires a connection exposing SyscallConn")
	// ErrFakeBusy reports that the connection ended while its fake waited
	// behind the fakes of other connections. No byte of the fake piece was
	// sent, so it says nothing about the strategy or the server: do not count
	// it against either. When the write deadline or Close ended the wait, the
	// error matches os.ErrDeadlineExceeded or net.ErrClosed as well. See
	// Conn.FakeQueued for callers that do not get to see this error.
	ErrFakeBusy = errors.New("desync: too many pending TCP fake operations")
	// ErrFakeFirstPiece reports that, for this ClientHello, the fake piece
	// would be the first TCP piece, which Disorder or OOB already sends. It
	// is returned before any byte is written.
	ErrFakeFirstPiece = errors.New("desync: the fake piece is the first TCP piece, which Disorder/OOB send; add a split position before the fake prefix")
	// ErrFakePrefix reports that Fake.Prefix does not leave bytes on both
	// sides within this ClientHello. It is returned before any byte is
	// written; the hello is not sent without the configured fake. Validate
	// returns it for a prefix that fits no ClientHello.
	ErrFakePrefix = errors.New("desync: the fake prefix is outside the ClientHello")
	// ErrFakeReachedServer reports that the server received the fake bytes:
	// the fake's hop limit is not below the length of the path. The handshake
	// on this connection cannot succeed and the connection is closed; nothing
	// of the hello was understood by the server, so a new connection may send
	// it again. The next fakes on this path carry the original bytes instead
	// (see FakeOptions). Reported on Linux and Android only.
	ErrFakeReachedServer = errors.New("desync: the fake reached the server; its TTL is too high for this path")
)

// FakeOptions changes one TCP piece's initial transmission to low-TTL decoy
// bytes while retaining the original piece for TCP retransmission. It does
// not insert bytes into the application's stream. Implemented on Windows and
// Linux (including Android); see PlatformCapabilities for the macOS reason.
//
// Without Split the fake piece is the prefix [0, Prefix). With Split or
// Random.Split positions the prefix end is one more cut, and the fake piece
// is the piece that ends there (ByeDPI --fake as one of several parts): the
// pieces before it and after it are ordinary writes, Disorder/OOB still act
// on the first piece, and SplitDelay/SplitWaitSent apply between pieces.
type FakeOptions struct {
	// TTL expires the fake before the server (1..255). With AutoTTL it is
	// the fallback used when the path cannot be observed; 0 then fails the
	// write instead.
	TTL int
	// AutoTTL derives the TTL from the TTL of the server's packets on this
	// connection (see AutoTTL, ControlAutoTTL and
	// PlatformCapabilities().AutoTTL).
	AutoTTL *AutoTTL
	// Prefix is the end of the fake piece, measured after TLS record
	// fragmentation. Negative offsets count from the end; zero defaults to
	// -1 (all but the last byte). ClientHello sizes differ between clients
	// and connections: a prefix outside the hello fails the write with
	// ErrFakePrefix before any byte is sent. Negative offsets close to the
	// end fit every hello.
	Prefix int
	// Payload defaults to ByeDPI v0.17.3's MIT-licensed TLS template.
	// It is zero-padded or truncated to the fake piece's length.
	Payload []byte
	// Timeout defaults to 3 seconds for native queue/completion waits. On
	// Windows it bounds the wait for one of the two process-wide transmit
	// slots (ErrFakeBusy) and then, separately, the transmission: a piece the
	// server has not acknowledged by then closes the connection, so that it
	// does not keep the slot from others.
	// Normal tail writes obey the connection's write deadline. A deadline on
	// the wrapper can shorten native waits; Close interrupts them.
	Timeout time.Duration
	// Hold (Linux and Android; ignored elsewhere) is how long the fake bytes
	// and the low hop limit stay in place after the kernel reports the piece
	// as sent. That report only means the segment left TCP: it can still wait
	// in a local egress queue, and a segment whose page is rewritten there
	// goes out with the original bytes. Hold is a minimum residence time, not
	// proof of transmission: a queue that holds the segment longer still
	// sends the original bytes at the low hop limit. The pieces after the
	// fake wait for it, so it adds that much latency to the handshake.
	// 0 selects 20 ms. A set Hold must be below Timeout; keep it below the
	// minimum retransmission timeout too (200 ms on Linux), because a
	// retransmission during the hold repeats the low-hop fake. The write
	// deadline and Close interrupt it.
	Hold time.Duration

	// Decoy ClientHello (ByeDPI --fake-sni, --fake-tls-mod, --fake-offset).
	// With any of SNI, FromOriginal or Randomize the decoy is re-encoded per
	// connection as a valid ClientHello with every length recomputed, then
	// padded/truncated to the fake piece like Payload.

	// SNI replaces the decoy's server name. With several names one is drawn
	// per connection. In a name '*' becomes a random letter or digit, '?' a
	// random letter and '#' a random digit. Names must be DNS host names
	// (at most 64 names). A template's padding extension absorbs the length
	// change, so the template keeps its 517 bytes.
	SNI []string
	// FromOriginal builds the decoy from the connection's own ClientHello
	// (ByeDPI --fake-tls-mod orig) instead of Payload or the template. It
	// needs SNI or Randomize and excludes Payload.
	FromOriginal bool
	// Randomize replaces the decoy's random, session ID and key share values
	// with fresh random bytes per connection (ByeDPI --fake-tls-mod rand).
	// It needs a ClientHello decoy (the template, a ClientHello Payload or
	// FromOriginal).
	Randomize bool
	// Offset starts the decoy transmission at this byte of the decoy
	// (ByeDPI --fake-offset), for example to align a decoy with a fake
	// piece that does not start the stream. 0 starts at its first byte.
	Offset int
}

// SupportsFake reports platform availability, not effectiveness on a network.
func SupportsFake() bool { return supportsFake }

// maxTransformedHello is the size no transformed ClientHello reaches: the
// largest accepted input plus a header for every possible record cut.
func (o Options) maxTransformedHello() int {
	cuts := len(o.TLSRec)
	if o.Random != nil {
		cuts += randomCutCapacity(o.Random.TLSRec)
	}
	return o.ClientHello.limits().wireSize() + recordHeaderLen*cuts + 1
}

func (o Options) Validate() error {
	if o.SplitDelay < 0 {
		return fmt.Errorf("desync: split delay must not be negative")
	}
	if v := o.RecordVersion; v != 0 && (v < 0x0301 || v > VersionTLS13Record) {
		return fmt.Errorf("desync: record version %#04x is not 0x0301 to 0x0304", v)
	}
	if err := o.ClientHello.validate(); err != nil {
		return err
	}
	if err := o.Random.validate(o.ClientHello.limits()); err != nil {
		return err
	}
	if err := o.validateSplitWait(); err != nil {
		return err
	}
	if err := o.validateSocketMethods(); err != nil {
		return err
	}
	if o.Fake == nil {
		return nil
	}
	if err := o.Fake.validateTTL(); err != nil {
		return err
	}
	if max := o.maxTransformedHello(); o.Fake.Prefix >= max || o.Fake.Prefix <= -max {
		return fmt.Errorf("%w: prefix %d is outside every ClientHello of at most %d bytes", ErrFakePrefix, o.Fake.Prefix, max-1)
	}
	if o.Fake.Timeout < 0 {
		return fmt.Errorf("desync: fake timeout must not be negative")
	}
	if err := o.Fake.validateHold(); err != nil {
		return err
	}
	if err := o.Fake.validateDecoy(); err != nil {
		return err
	}
	if o.splits() && o.SplitWait == SplitWaitAcked {
		// The low-hop fake piece is acknowledged only after its
		// retransmission, so the wait after it would last a retransmission
		// timeout and undo the order the fake relies on.
		return fmt.Errorf("desync: fake cannot be combined with SplitWaitAcked")
	}
	if !SupportsFake() {
		return ErrFakeUnsupported
	}
	return nil
}

func fakePrefixLength(size, pos int) (int, error) {
	if pos == 0 {
		pos = -1
	}
	at := pos
	if at < 0 {
		at += size
	}
	if at <= 0 || at >= size {
		return 0, fmt.Errorf("%w: prefix %d, ClientHello %d bytes", ErrFakePrefix, pos, size)
	}
	return at, nil
}

func fakePayload(data []byte, size int) []byte {
	if len(data) == 0 {
		data = defaultFakeTLS()
	}
	return fakeBytes(data, 0, size)
}

// sendFake sends real as the fake piece and then tail as an ordinary write.
func (c *Conn) sendFake(real, payload, tail []byte) error {
	return c.sendFakePiece(real, payload, false, func() error {
		if err := writeAll(c.Conn, tail); err != nil {
			return fmt.Errorf("desync: TCP fake: write original tail: %w", err)
		}
		return nil
	})
}

func (c *Conn) fakeAbort(start time.Time) error {
	select {
	case <-c.closed:
		return net.ErrClosed
	default:
	}
	timeout := c.fakeTimeout()
	c.deadlineMu.Lock()
	deadline := c.writeDeadline
	c.deadlineMu.Unlock()
	now := time.Now()
	if now.Sub(start) >= timeout || (!deadline.IsZero() && !now.Before(deadline)) {
		return os.ErrDeadlineExceeded
	}
	return nil
}

const (
	defaultFakeTimeout = 3 * time.Second
	defaultFakeHold    = 20 * time.Millisecond
)

// FakeQueued reports whether the fake of this connection waits for its turn
// behind the fakes of others, or did so until the connection ended. Every
// failure is then one of the queue (ErrFakeBusy), also when the caller only
// sees its own timeout: crypto/tls, for example, returns the context's error
// and drops the one of the write.
func (c *Conn) FakeQueued() bool { return c.fakeQueued.Load() }

// queueError is err, which ended the wait for a fake slot, marked as
// ErrFakeBusy.
func queueError(err error) error {
	return fmt.Errorf("%w: gave up waiting: %w", ErrFakeBusy, err)
}

// fakeTimeout is Fake.Timeout or its 3-second default.
func (c *Conn) fakeTimeout() time.Duration { return c.opts.Fake.timeout() }

func (f *FakeOptions) timeout() time.Duration {
	if f.Timeout == 0 {
		return defaultFakeTimeout
	}
	return f.Timeout
}

// hold is Fake.Hold or its default.
func (f *FakeOptions) hold() time.Duration {
	if f.Hold == 0 {
		return defaultFakeHold
	}
	return f.Hold
}

func (f *FakeOptions) validateHold() error {
	if f.Hold < 0 {
		return fmt.Errorf("desync: fake hold must not be negative")
	}
	if f.Hold >= f.timeout() {
		return fmt.Errorf("desync: fake hold must be below the fake timeout (%v)", f.timeout())
	}
	return nil
}
