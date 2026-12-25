# desync

[![CI](https://github.com/Nemu-x/desync/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Nemu-x/desync/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/Nemu-x/desync.svg)](https://pkg.go.dev/github.com/Nemu-x/desync)
[![Go 1.20+](https://img.shields.io/badge/go-1.20%2B-00ADD8?logo=go)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

A Go library that adapts direct TCP and UDP connections to networks with deep packet inspection.

`desync` wraps a socket your program already owns and reshapes how the first TLS ClientHello goes out on the wire. The server still receives the exact same handshake. It is not a VPN or a proxy service, needs no driver or administrator rights, and depends only on the Go standard library.

```go
conn := desync.WrapConn(raw, desync.Options{
    TLSRec: []desync.Pos{{Offset: 1, FromSNI: true}}, // split the ClientHello right after the start of the server name
})
```

## Why

A filter on the path and the destination server can read the same bytes differently. Where the TLS records end, how the bytes are split into writes, and what the first transmission of a segment contains can change what the filter sees, while the server reassembles an identical handshake.

## Methods

| Method | What it does | Windows | Linux | Android | macOS |
| --- | --- | :---: | :---: | :---: | :---: |
| TLS record fragmentation (`TLSRec`) | Splits the ClientHello into several valid TLS records | ✓ | ✓ | ✓ | ✓ |
| TLS record version (`RecordVersion`) | Changes the version in the record headers of the ClientHello, which servers ignore and some filters match | ✓ | ✓ | ✓ | ✓ |
| TCP write splitting (`Split`, `SplitDelay`) | Sends the ClientHello in separate writes, optionally with a pause | ✓ | ✓ | ✓ | ✓ |
| Split wait (`SplitWait`) | Before each further piece, waits until the kernel reports the previous bytes as sent or acknowledged | sent, acked¹ | sent, acked | acked, sent⁴ | acked |
| Disorder (`Disorder`) | The first TCP piece goes out with hop limit 1 and expires; TCP retransmits it after the later pieces | ✓¹ | ✓ | ✓⁴ | ✓² |
| Out-of-band byte (`OOB`) | One urgent byte follows the first TCP piece; the server's TCP removes it from the stream | ✓ | ✓ | ✓ | ✓ |
| Low-TTL fake piece (`Fake`) | First transmission of a prefix, or of one split piece, carries other bytes with a short hop limit; a retransmission carries the original | ✓ | ✓ | ✓⁴ | —³ |
| Decoy ClientHello (`Fake.SNI`, `FromOriginal`, `Randomize`) | The fake bytes are a valid ClientHello for another server name, built from the template or the real hello | ✓ | ✓ | ✓⁴ | —³ |
| Fake with split pieces (`Fake` + `Split`, `Disorder`, `OOB`) | The piece ending at the fake prefix is the fake; the pieces around it are ordinary, disorder or out-of-band | ✓ | ✓ | ✓⁴ | —³ |
| Low-TTL UDP burst (`WrapPacketConn`) | Bounded low-TTL datagrams before the first datagrams to each peer; originals are unchanged | ✓ | ✓ | ✓ | ✓ |
| QUIC Initial decoy (`UDPOptions.Template`, `QUICOnly`) | The burst datagrams are QUIC v1 Initials for another server name; optionally only QUIC Initials get a burst | ✓ | ✓ | ✓ | ✓ |

¹ Inferred from counters, not reliable; see [platform capabilities](#platform-capabilities-and-split-wait). ² The transmission before the hop limit is restored is inferred, not observed; see [disorder](#disorder-and-out-of-band-byte). ³ Not implementable: macOS cannot make a retransmission carry other bytes than the first transmission; see [connection I/O](docs/connection-io.md#macos-tcp-fake). ⁴ Per socket: Android does not let apps read `SIOCOUTQNSD` (AOSP sepolicy, `priv_sock_ioctls`), so unsent bytes come from `TCP_INFO` `tcpi_notsent_bytes`, which needs Linux 4.6 or later. `PlatformCapabilities()` therefore lists these methods in `Conditional` (and `Unsupported`) instead of claiming them; `ProbeCapabilities(conn)` decides them on a live socket, and a socket without the field fails the first `Write` with `ErrSplitWaitUnsupported`, `ErrDisorderUnsupported` or `ErrFakeUnsupported` before any byte is sent. See [platform capabilities](#platform-capabilities-and-split-wait).

Only a connection that starts with a TLS ClientHello is transformed. Any other traffic, and everything after the ClientHello, passes through untouched. Unsupported methods return an explicit error, never a silent fallback to another method. `PlatformCapabilities()` reports what this build implements on the current OS, and `ProbeConn` / `ProbeCapabilities` check an actual socket.

## Install

```sh
go get github.com/Nemu-x/desync
```

## Usage

Wrap the connection before the first TLS byte is written:

```go
func connect(ctx context.Context, address, serverName string) (*tls.Conn, error) {
    raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
    if err != nil {
        return nil, err
    }

    opts := desync.Options{
        TLSRec: []desync.Pos{{Offset: 3, FromSNI: true}},
    }
    if err := opts.Validate(); err != nil {
        raw.Close()
        return nil, err
    }

    conn := tls.Client(desync.WrapConn(raw, opts), &tls.Config{ServerName: serverName})
    if err := conn.HandshakeContext(ctx); err != nil {
        conn.Close()
        return nil, err
    }
    return conn, nil
}
```

`WrapConn` returns the connection itself when no method is enabled. Options are copied on wrap, so changing them later does not affect an existing connection. Buffered and partial writes, deadlines and closing are specified in [connection I/O contracts](docs/connection-io.md).

### Positions

| Value | `ParsePos` | Meaning |
| --- | --- | --- |
| `Pos{Offset: 3}` | `"3"` | Byte 3 of the TLS input, counting from the first record header |
| `Pos{Offset: 1, FromSNI: true}` | `"1+s"` | One handshake byte after the start of the server name |
| `Pos{Offset: -2, FromSNI: true}` | `"-2+s"` | Two bytes before the server name |

SNI-relative positions skip existing record headers. Positions without an SNI, outside the ClientHello, or on an existing record boundary are ignored. `TLSRec` positions choose record boundaries; `Split` positions choose write boundaries. A position that cannot cut any ClientHello, such as an absolute `-1` or a `TLSRec` position inside the first record header (`0` to `5`), passes `Validate` and does nothing. `Options.InertPositions()` lists such positions, so an application can warn about a strategy that would send the hello unchanged; `desync-socks` and `desync-probe` log them.

### Record version

`RecordVersion: desync.VersionTLS13Record` (`0x0304`) replaces the version in the headers of the records that carry the ClientHello; clients normally send `0x0301`. The field is outside the handshake transcript, and TLS 1.3 servers must ignore it, so the handshake itself does not change. An old server or a middlebox may refuse an unusual value, so test it before relying on it. It combines with every other method; a `Fake` decoy keeps its own version.

### Random cuts

`Options.Random` adds bounded random record and write cuts on top of the fixed positions; nil keeps a strategy fully deterministic. Each `RandomCut` draws `Count` cuts uniformly from the inclusive range `From`..`To` (both absolute or both SNI-relative), at least `MinPiece` bytes apart:

```go
opts := desync.Options{
    TLSRec: []desync.Pos{{Offset: 1, FromSNI: true}},
    Random: &desync.RandomOptions{
        TLSRec: []desync.RandomCut{{From: desync.Pos{Offset: -8, FromSNI: true}, To: desync.Pos{Offset: 8, FromSNI: true}, Count: 2, MinPiece: 2}},
        Split:  []desync.RandomCut{{From: desync.Pos{Offset: 1}, To: desync.Pos{Offset: 120}}},
        Seed:   0, // 0: a new seed per connection; nonzero: the same cuts on every connection
    },
}
```

Random cuts never change handshake bytes, create empty records or writes, or add delays beyond `SplitDelay`. A nonzero `Seed` reproduces a test or a bug report. `opts.Key()` is a stable description of every option, the random policy and seed included: derive cached strategy IDs from it so an ID never silently changes meaning.

A ClientHello may arrive across several records and `Write` calls. Assembly is bounded by default to a 64 KiB handshake, 256 records and a 5-second timeout for incomplete input; `Options.ClientHello` changes these limits. A complete ClientHello written at once starts no timer.

### Platform capabilities and split wait

```go
caps := desync.PlatformCapabilities()
// windows: {FakeTCP:true FakeUDP:true TTLControl:true OOB:true
//           Disorder:{Supported:true Mechanism:SIO_TCP_INFO Observed:true Reliable:false}
//           Ack:{Mechanism:SIO_TCP_INFO Sent:true Acked:true Reliable:false}}
// linux:   {FakeTCP:true FakeUDP:true TTLControl:true OOB:true
//           Disorder:{Supported:true Mechanism:SIOCOUTQNSD Observed:true Reliable:true}
//           Ack:{Mechanism:SIOCOUTQ/SIOCOUTQNSD Sent:true Acked:true Reliable:true}}
// darwin:  {FakeUDP:true TTLControl:true OOB:true Disorder:{Supported:true Mechanism:SO_NWRITE}
//           Ack:{Mechanism:SO_NWRITE Acked:true Reliable:true} Unsupported:map[fake-tcp:no splice: ...]}
// android: {FakeUDP:true TTLControl:true OOB:true Ack:{Mechanism:SIOCOUTQ Acked:true Reliable:true}
//           Conditional:map[disorder:... fake-tcp:... split-wait-sent:...]} (also in Unsupported)
//
// Android decides some methods per socket; probe one (a loopback connection works):
caps, err = desync.ProbeCapabilities(conn)
// android, kernel 4.6+: {FakeTCP:true ... Disorder:{Supported:true Mechanism:TCP_INFO Observed:true Reliable:true}
//           Ack:{Mechanism:SIOCOUTQ/TCP_INFO Sent:true Acked:true Reliable:true}}

opts := desync.Options{
    Split:            []desync.Pos{{Offset: 1, FromSNI: true}},
    SplitWait:        desync.SplitWaitAcked, // or SplitWaitSent
    SplitWaitTimeout: time.Second,           // per wait; default 2 s
}
if err := opts.Validate(); errors.Is(err, desync.ErrSplitWaitUnsupported) {
    // this OS cannot observe it; choose another strategy explicitly
}
```

`SplitWait` reads the socket's send queue between pieces: `SplitWaitSent` waits until every byte written so far was transmitted at least once, `SplitWaitAcked` until the peer acknowledged it. The wait ends as soon as the kernel reports the condition. It is not a delay, and it is never replaced by one: an OS or socket that cannot observe the condition fails `Validate` or the first `Write` with `ErrSplitWaitUnsupported` / `ErrSplitWaitRequiresTCP` before anything is sent. `SplitDelay` remains the separate, explicit pause and runs after the wait when both are set.

| OS | Interface | Sent | Acked | Reliable |
| --- | --- | :---: | :---: | :---: |
| Linux | `ioctl` `SIOCOUTQ` (unacknowledged bytes), `SIOCOUTQNSD` (unsent bytes); `TCP_INFO` `tcpi_notsent_bytes` for a socket where `SIOCOUTQNSD` is denied | ✓ | ✓ | ✓ |
| Android | `ioctl` `SIOCOUTQ`; unsent bytes from `TCP_INFO` `tcpi_notsent_bytes` (Linux 4.6+), per socket | per socket | ✓ | ✓ |
| macOS | `SO_NWRITE` (send-buffer bytes, kept until acknowledged; same value as `TCP_CONNECTION_INFO.tcpi_snd_sbbytes`) | — | ✓ | ✓ |
| Windows 10 1703+ | `SIO_TCP_INFO` counters (`BytesOut`, `BytesRetrans`, `BytesInFlight`) | ✓ | ✓ | — |

Reliable means the kernel's own queue state is read. Windows has no unsent-bytes value, so the wait compares counter growth with the bytes written; on loopback `BytesOut` exceeded the written bytes for large writes, so the wait can end early. Close, write deadlines (including changes to them) and `SplitWaitTimeout` bound every wait; a timeout returns `ErrSplitWaitTimeout` and closes the connection. Where the observation is reliable, `SplitWaitAcked` writes a piece only after every earlier byte was transmitted and acknowledged, so no segment carries bytes of two pieces; with `SplitWaitSent` a retransmission can still combine them. The OS still divides a piece into segments. Details and measurements: [connection I/O](docs/connection-io.md#split-wait), [validation](docs/validation.md#split-wait-latency-2026-10-29).

**Android.** An app's SELinux domain may issue `SIOCOUTQ` (it is `TIOCOUTQ`, in AOSP's `unpriv_tty_ioctls`) but not `SIOCOUTQNSD`, which `system/sepolicy` lists in `priv_sock_ioctls` (Android 8 and later, Termux included): the ioctl fails with `EACCES`. The wrapper then reads the unsent count from `getsockopt(TCP_INFO)` `tcpi_notsent_bytes`, which the kernel computes from the same `write_seq - snd_nxt` and which exists since Linux 4.6. That is decided per socket, when it is first observed, and also applies on Linux wherever `SIOCOUTQNSD` is denied (`EACCES`/`EPERM`). On a kernel without the field, `SplitWaitSent`, `Disorder` and `Fake` cannot be honored: `Validate` accepts them (it cannot see the socket), and the first `Write` fails with `ErrSplitWaitUnsupported`, `ErrDisorderUnsupported` or `ErrFakeUnsupported` (wrapping the `EACCES`) before any byte is sent, never with a substitute. `PlatformCapabilities()` on Android reports only what holds on every socket and lists these three in `Conditional`; `ProbeCapabilities(conn)` returns the capabilities of a live socket, and `ProbeConn(conn)` its `Ack` mechanism (`SIOCOUTQ/SIOCOUTQNSD`, `SIOCOUTQ/TCP_INFO` or `SIOCOUTQ`) and `SentErr`. `desync-probe` probes a loopback connection for this.

### Disorder and out-of-band byte

```go
opts := desync.Options{
    Split:    []desync.Pos{{Offset: 1, FromSNI: true}},
    Disorder: true,                 // ByeDPI --disorder
    OOB:      &desync.OOBOptions{}, // ByeDPI --oob; both together: --disoob
}
```

- Both act on the first TCP piece, so they need `Split` or `Random.Split` positions; a ClientHello where no split position resolves is written in one piece, as with `Split` alone. `TLSRec`, `SplitDelay`, `SplitWaitSent` and `Fake` (on a later piece, see below) combine with them; `Disorder` rejects `SplitWaitAcked` (the dropped piece is acknowledged only after its retransmission).
- `Disorder` sets hop limit 1 for the first piece, so it expires at the first router. The hop limit is restored before the next piece and on every error, and TCP retransmits the piece with the normal limit after the server received the later pieces. On Linux and Windows the limit is restored only after the kernel reports the piece as transmitted (`SIOCOUTQNSD`, or `TCP_INFO` on Android; `SIO_TCP_INFO`), bounded by `SplitWaitTimeout` (`ErrSplitWaitTimeout`), the write deadline and `Close`. macOS cannot observe unsent bytes: the piece is written once `SO_NWRITE` reports an empty send buffer, so the kernel builds the segment inside the send call, and `Capabilities.Disorder.Observed` is false.
- `OOB` sends the first piece followed by one byte (`Byte`, default `'a'`) with `MSG_OOB`. The server's TCP takes that byte out of the stream as urgent data, so the application reads the original bytes; an inspecting device that ignores the urgent pointer sees one extra byte. A server using `SO_OOBINLINE`, or a middlebox that clears the URG flag, would put the byte into the stream and break the handshake.

### Low-TTL fake piece (Windows, Linux)

```go
opts := desync.Options{
    TLSRec: []desync.Pos{{Offset: 1, FromSNI: true}},
    Fake:   &desync.FakeOptions{TTL: 4, Prefix: -1},
}
```

- `TTL` must expire after the filter and before the server. It depends on the route; 4 is an example, not a default. `AutoTTL` derives it per connection where that can be observed, `FakeTTLCandidates` covers the rest (see [automatic TTL](#automatic-ttl)).
- Windows processes two fake transmissions at a time, so all connections of a process share two slots. A fake piece that the server has not accepted within `Timeout` closes its connection to free the slot; a connection that gets no slot within `Timeout` fails with `ErrFakeBusy`, which is no verdict on the strategy. See [transmit slots](docs/connection-io.md#windows-transmit-slots).
- `Prefix` is measured after record fragmentation. Negative values count from the end; `-1` leaves the last byte for a normal write. ClientHello sizes differ between clients and connections: when the prefix lies outside a hello, the write fails with `ErrFakePrefix` before any byte is sent, never with the hello in the clear. `Validate` rejects a prefix that fits no ClientHello.
- `Payload` replaces the bytes of the first transmission; by default an embedded TLS template is used, padded or truncated to the fake piece. `Offset` starts the decoy at a later byte (ByeDPI `--fake-offset`).
- `Timeout` (default 3 s) bounds the native waits. Write deadlines on the wrapper bound normal writes; `Close` interrupts both.
- `Hold` (Linux and Android, default 20 ms) keeps the fake bytes and the low hop limit in place for a minimum time after the kernel reports the piece as sent. The report only means that the segment left TCP; it can still wait in a local egress queue (qdisc, driver, Wi-Fi), which reads the page when it sends it. The hold is not proof of transmission: a queue longer than `Hold` still puts the original ClientHello on the wire, at the low hop limit. The rest of the ClientHello waits for it, so every faked connection takes that much longer. Raise it on a slow or busy uplink, but keep it below the 200 ms minimum retransmission timeout. Windows ignores it.
- A `TTL` that reaches the server (a cache or CDN node a few hops away) delivers the decoy to it, and the handshake cannot succeed. On Linux and Android the wrapper notices this: that write fails with `ErrFakeReachedServer`, and the next connections to the same network send the original bytes at the low hop limit instead of the decoy, so they work, but without a decoy. The decoy returns when the path becomes longer, or 10 minutes after the last such connection. See [a fake that reaches the server](docs/connection-io.md#a-fake-that-reaches-the-server). On Windows such a connection fails in the handshake.

Windows sends the prefix with `TransmitFile` from a delete-on-close temporary file, then puts the original bytes in the file cache for the retransmission and restores the socket's hop limits; native resources are kept until the operation completes or is cancelled. Linux and Android `vmsplice` a shared page holding the fake bytes into a pipe and `splice` it to the socket, so the send queue references the page instead of a copy; once `SIOCOUTQNSD` (on Android `TCP_INFO`) reports the prefix sent and `Hold` has passed, the page is overwritten with the original bytes, then the hop limit is restored. This needs a route whose device supports scatter-gather (loopback, Ethernet, Wi-Fi, tun and WireGuard do); otherwise the kernel copies the spliced bytes and the server receives the fake, which fails the handshake. An error after a transformed send is terminal for the connection. macOS reports it unsupported (`Capabilities.Unsupported["fake-tcp"]`).

Decoy ClientHello (ByeDPI `--fake-sni`, `--fake-tls-mod`):

```go
opts := desync.Options{
    Fake: &desync.FakeOptions{
        TTL:       4,
        SNI:       []string{"www.example.com", "cdn-##.example.net"}, // one per connection; * ? # are random
        Randomize: true, // fresh random, session ID and key shares per connection
        // FromOriginal: true, // build the decoy from the real ClientHello instead of the template
    },
}
```

- With `SNI`, `Randomize` or `FromOriginal` the decoy is decoded and re-encoded as a valid ClientHello with every length recomputed, then padded or truncated to the fake piece. The template's padding extension absorbs a longer or shorter name, so it keeps its 517 bytes; a decoy built from the real hello changes length with the name.
- Names must be DNS host names (no IP literals, at most 64 names); `*` becomes a random letter or digit, `?` a letter, `#` a digit. A custom `Payload` must then be a ClientHello. `FromOriginal` needs `SNI` or `Randomize` and excludes `Payload`.

Fake with split pieces (ByeDPI `--split`/`--disorder`/`--oob` followed by `--fake`):

```go
opts := desync.Options{
    Split:    []desync.Pos{{Offset: 1, FromSNI: true}},
    Disorder: true,                                   // optional: the first piece goes out with hop limit 1
    Fake:     &desync.FakeOptions{TTL: 4, Prefix: -1}, // the piece from 1+s to the last byte is the fake
}
```

- The fake prefix end is one more cut. The fake piece is the piece that ends there and starts at the previous split cut (or at 0); every other piece is an ordinary write, and `Disorder`/`OOB` still act on the first piece. If for a ClientHello the fake piece would be the first piece while `Disorder` or `OOB` is set, the write fails with `ErrFakeFirstPiece` before any byte is sent.
- `SplitDelay` and `SplitWaitSent` apply between all pieces; `SplitWaitAcked` is rejected (the fake piece is acknowledged only after its retransmission).
- Linux lowers the hop limit for the fake piece only once `SIOCOUTQNSD` (on Android `TCP_INFO`) reports the earlier pieces transmitted, so none of them goes out with it (ByeDPI waits the same way). Windows, like ByeDPI, does not wait: the TTL applies to the `TransmitFile` request. The pieces after the fake are written as soon as the native request is submitted.
- After an error at or after the fake piece, `Write` counts only the pieces before it.

### Automatic TTL

```go
dialer := net.Dialer{Control: desync.ControlAutoTTL} // before connect; no-op where unobservable
raw, err := dialer.Dial("tcp", "[2001:db8::1]:443")
if err != nil {
    return err
}
conn := desync.WrapConn(raw, desync.Options{
    Fake: &desync.FakeOptions{
        AutoTTL: &desync.AutoTTL{}, // Delta 1, Min 3, Max 20
        TTL:     4,                 // fallback where the path cannot be observed; 0: fail instead
    },
})
// after the first Write: ttl, auto := conn.(*desync.Conn).FakeTTL()
```

- The client reads the TTL of the server's SYN-ACK, guesses its initial value (64, 128 or 255; `EstimateHops`) and so the number of routers, and sends the fake with `hops - Delta`, clamped to `Min`..`Max` (zapret's `--dpi-desync-autottl`). A result that does not stay below the hop count is rejected: the fallback `TTL` is used, or the write fails with `ErrAutoTTLUnobserved` before anything is sent.
- Only **Linux/Android over IPv6** can observe it without privileges (`IPV6_RECVHOPLIMIT`, enabled by `ControlAutoTTL` before connect). Linux IPv4, Windows and macOS keep no received TTL for a TCP socket; `PlatformCapabilities().AutoTTL` and `Unsupported["auto-ttl-ipv4"]`/`["auto-ttl-ipv6"]` say why. There `AutoTTL` without a fallback `TTL` fails `Validate` (Windows) or the write (`ErrAutoTTLUnsupported`, Linux IPv4).
- `ObserveHops(conn)` returns the observed TTL and hops without changing anything, for diagnostics or to set `UDPOptions.TTL` with `AutoTTL{}.TTL(hops)`. The UDP burst itself has no automatic TTL: it precedes the peer's first reply.
- Where nothing can be observed, probe a range instead. `FakeTTLCandidates(base, 2, 8)` (and `UDPTTLCandidates`) return one option set per TTL, each with a stable, distinct `Key()`; register them as controller candidates and let discovery keep the one that verifies:

```go
candidates, err := desync.FakeTTLCandidates(desync.Options{Fake: &desync.FakeOptions{Prefix: -1}}, 2, 8)
// one strategy ID per candidate, e.g. "fake-ttl-" + strconv.Itoa(c.Fake.TTL);
// derive the controller's PolicyVersion from the candidates' Key() values
```

The estimate assumes that the return path is as long as the forward path and that the server uses a standard initial TTL; a CDN or middlebox answering with its own TTL, or an asymmetric route, makes it wrong. See [connection I/O](docs/connection-io.md#automatic-ttl).

### Low-TTL UDP burst (Windows, Linux, macOS)

```go
pc, err := net.ListenPacket("udp", ":0")
if err != nil {
    return err
}
packets, err := desync.WrapPacketConn(pc, desync.UDPOptions{TTL: 4, Repeats: 6, Packets: 3})
if err != nil {
    pc.Close()
    return err
}
defer packets.Close()

_, err = packets.WriteTo(datagram, peer)
```

- Needs an **unconnected** UDP socket that exposes `SyscallConn`. The wrapper owns all writes to it.
- `Repeats` (1–16, default 6) low-TTL datagrams go before each of the first `Packets` (1–8, default 3) datagrams to a peer. The default payload is 64 zero bytes.
- `Template: desync.UDPTemplateQUICInitial` generates a QUIC v1 client Initial per burst instead: long header, version 1, random 8-byte DCID and SCID, a CRYPTO frame with a ClientHello for `SNI` (default `www.wikipedia.org`, ALPN `h3`, QUIC transport parameters), PADDING to 1200 bytes, protected with the Initial keys of RFC 9001, so a device that decrypts Initials reads the decoy name. `desync.QUICInitialPayload(sni)` returns one such packet for a fixed `Payload`.
- `QUICOnly: true` gives a burst only to datagrams that look like a QUIC client Initial (long header, version 1, a draft or 2, Initial type, at least 1200 bytes); other datagrams pass untouched and do not count towards `Packets`.
- Originals keep their content, order and source port. The hop limit is restored before every original; if it cannot be restored, the socket is closed.
- Up to 64 peers per socket are tracked, with a 2-minute idle expiry; further peers pass through unchanged.
- TTL-expired ICMP replies do not surface as receive errors. Windows suppresses them on the socket (`SIO_UDP_NETRESET`); Linux reports them on an unconnected socket only with `IP_RECVERR`/`IPV6_RECVERR`, which the wrapper turns off if they were enabled; macOS never delivers them to an unconnected socket.
- `Counters()` reports original and fake datagrams, errors and peers. A shared `*UDPCounters` aggregates several sockets. Counters show what was sent, not whether it helped.

## Strategy catalog

The [`presets`](presets) package is the shared list of strategies: the TCP presets `desync-probe` tests and a set of UDP bursts, each with a name, a description, the options, the platform features it needs and a rank. Applications and `desync-probe` use the same catalog, so a strategy ID means the same transformation in a probe report, a controller cache and a saved setting.

```go
usable, skipped := presets.Available(desync.PlatformCapabilities())
for _, p := range presets.Ranked(usable) {
    fmt.Println(p.ID(), p.Name, p.Description) // p.Options goes to desync.WrapConn
}
for _, s := range skipped {
    fmt.Println("not here:", s.Name, s.Reason)
}

m, ok := presets.ByID("s30879a4293") // a saved choice; m.TCP or m.UDP is set
```

- **IDs.** `ID()` is `s` plus the first 10 hex digits of the SHA-256 of `Options.Key()` for TCP (`OptionsID`, the ID `desync-probe` reports) and `u` plus 10 for `UDPOptions.Key()` (`UDPOptionsID`). An ID changes exactly when the transformation changes, so an ID saved by an older version may not be found; fall back instead of guessing. Persist IDs, never options: the `presets.ID` type marshals as a JSON string, rejects malformed values, accepts unknown well-formed ones and resolves with `Lookup`.
- **Platforms.** `Available` keeps the presets whose features `Capabilities` provides and that `Validate` accepts on the running system; the others come back with the reason from `Capabilities.Unsupported`. `Filter` / `FilterUDP` look only at the capabilities, for example to show what another OS supports. `TCP()` and `UDP()` return the whole catalog in a stable order, the baseline `none` first.
- **Order.** `Ranked` sorts by `Rank`, catalog order within a rank. It is a suggestion for which strategy to try first, not a measured success rate: record splits (one ordinary write, no extra packets), then write splits (one extra segment), split waits (up to a round trip), disorder and the out-of-band byte (a retransmission, and a server that must discard urgent data), single fakes (a TTL that has to expire between the filter and the server, and that breaks the handshake when the fake reaches the server) then fakes combined with other methods, and last the presets added after v0.3.0. UDP bursts with fewer extra datagrams rank first.
- **Controller.** Use `presets.IDs(...)` as `controller.Config.Candidates` and `CatalogVersion` in its `PolicyVersion`; see [controller](docs/controller.md#probe-contract-and-cache-identity).
- **UDP.** `udp-zero-*` send 64 zero bytes before each of the first datagrams to a peer; `udp-quic-*` send QUIC Initial decoys only before QUIC client Initials and leave other UDP traffic alone.

TCP presets (`-list-presets` shows the ones your system supports):

| Name | ID | Rank | Needs |
| --- | --- | --- | --- |
| `none` | `s21c85503c1` | 0 | |
| `tlsrec-1s` | `s30879a4293` | 10 | |
| `tlsrec-3s` | `s15f5cfcd23` | 10 | |
| `tlsrec-before-sni` | `s1855283037` | 10 | |
| `tlsrec-multi` | `sf0976f29b4` | 10 | |
| `split-1` | `se00f908f95` | 20 | |
| `split-1s` | `saac5e9ce30` | 20 | |
| `tlsrec-1s-split-1` | `se37a819919` | 20 | |
| `random-tlsrec` | `s554e5bf206` | 10 | |
| `random-split` | `s5642b6c74f` | 20 | |
| `disorder-1` | `s49914f9987` | 40 | disorder |
| `disorder-1s` | `s03a1c27bb3` | 40 | disorder |
| `oob-1` | `s13ab09bb4d` | 40 | oob |
| `oob-1s` | `scacee1fcd5` | 40 | oob |
| `disoob-1s` | `s4797c0aa21` | 40 | disorder, oob |
| `split-1s-wait-sent` | `s09fcfddf9c` | 30 | split-wait-sent (not macOS) |
| `split-1s-wait-acked` | `s30e9c34c4a` | 30 | split-wait-acked |
| `fake-ttl3`, `fake-ttl5`, `fake-ttl8` | `s9e8b15049f`, `s62607cf66f`, `sbdf889895a` | 50 | fake-tcp (Windows, Linux) |
| `fake-ttl5-sni` | `s6aafd402a0` | 50 | fake-tcp |
| `split-1s-fake-ttl5` | `s6fae1e8a40` | 50 | fake-tcp |
| `disorder-1-fake-ttl5` | `s63fc503aca` | 60 | disorder, fake-tcp |
| `tlsrec-dense` | `s9b0f45579d` | 70 | |
| `tlsrec-dense-disorder-1` | `s6519de7964` | 70 | disorder |

The two `tlsrec-dense` presets cut a TLS record every 6 bytes through the server name, where the other record splits leave its end (`googlevideo.com`) whole. They come last so that the order of the older presets stays as it was; an application that knows its service can try them first. They do not suit every server: in a test on one network a small ClientHello with `tlsrec-dense` got no answer from `www.microsoft.com` (0 of 10), and Cloudflare gave none to any strategy with `disorder`, `disorder-1` included.

UDP presets (all need fake-udp: Windows, Linux, macOS):

| Name | ID | Rank | Burst |
| --- | --- | --- | --- |
| `udp-zero-ttl3`, `-ttl5`, `-ttl8` | `u6ebe839e20`, `ud13ae97453`, `u8c9983f843` | 20 | 6 zero-payload datagrams, TTL 3 / 5 / 8 |
| `udp-zero-ttl5-r2` | `uebdba14699` | 10 | 2, TTL 5 |
| `udp-zero-ttl5-r12` | `ufe49f977b8` | 30 | 12, TTL 5 |
| `udp-quic-ttl3`, `-ttl5`, `-ttl8` | `ud88b8db473`, `u9309af956b`, `u127438077f` | 20 | 6 QUIC Initial decoys, QUIC only, TTL 3 / 5 / 8 |
| `udp-quic-ttl5-r2` | `u044556c7c3` | 10 | 2, TTL 5 |

## Strategy controller

The optional [`controller`](docs/controller.md) package picks a verified strategy for a destination and network and caches it. It runs caller-supplied application probes with bounded concurrency, attempts and deadlines, shares discovery between callers, keeps negative results and a last-known-good ranking, and supports manual override and background revalidation. The connection wrapper does not depend on it, and it ships no probe targets of its own. A runnable example with a local HTTPS server is in [`controller/example_test.go`](controller/example_test.go).

## desync-socks

To find a strategy first, see [testing on your network](#testing-on-your-network).

A small proxy for trying methods on a real network. One port takes SOCKS5 (CONNECT only) and HTTP proxy clients:

```sh
go run ./cmd/desync-socks -listen 127.0.0.1:10802 -tlsrec 3+s
go run ./cmd/desync-socks -listen 127.0.0.1:10802 -record-version 0x0304
go run ./cmd/desync-socks -listen 127.0.0.1:10802 -split 1+s -split-wait acked
go run ./cmd/desync-socks -listen 127.0.0.1:10802 -split 1+s -disorder
go run ./cmd/desync-socks -listen 127.0.0.1:10802 -split 3+s -oob -oob-byte a
go run ./cmd/desync-socks -listen 127.0.0.1:10802 -tlsrec 1+s -fake -1 -ttl 4   # Windows, Linux
go run ./cmd/desync-socks -listen 127.0.0.1:10802 -fake -1 -ttl 4 -fake-sni www.example.com -fake-tls-mod rand
go run ./cmd/desync-socks -listen 127.0.0.1:10802 -split 1+s -disorder -fake -1 -ttl 4
```

Point the application or the browser at `127.0.0.1:10802` as a SOCKS5 or an HTTP proxy. It does not change system proxy settings and has no UDP. The methods apply to TLS connections; plain `http://` requests are passed on as they are.

**Name lookup.** Where the network forges DNS answers, `-doh` looks names up over HTTPS. Give the server by address, so that its own name needs no lookup:

```sh
go run ./cmd/desync-socks -tlsrec 1+s -doh https://1.1.1.1/dns-query
```

If that server fails, the connection fails: the system resolver is not asked instead. With SOCKS5 the client must leave the lookup to the proxy (`socks5h://` in curl); HTTP proxy clients always do.

**Other machines.** By default only this machine can connect. An address that others can reach, such as `:10802`, needs a password for both protocols, otherwise the program does not start:

```sh
DESYNC_PROXY_AUTH=user:password go run ./cmd/desync-socks -listen 192.168.1.2:10802 -tlsrec 1+s
```

`-auth user:password` does the same, but other users of the machine can read it in the process list. The password travels unencrypted, as SOCKS5 and HTTP proxies send it, so do not offer the proxy to the internet.

## Testing on your network

`desync-probe` measures which strategies open which sites on the network it runs on. It needs no installation, no administrator rights and no arguments: it tests a built-in list of commonly filtered sites (plus `ya.ru` and `example.com` as controls) with every strategy your system supports, prints a summary and writes `report.json` next to the program. A run takes a few minutes; blocked sites that never answer make it slower, and it stops after 20 minutes at most.

Before you start: run it on the network you want to test (home Wi-Fi, mobile data), and turn off any VPN or proxy app, otherwise you measure the VPN. Download the file for your system from the [latest release](https://github.com/Nemu-x/desync/releases/latest) (or the `desync-binaries` artifact of a CI run).

**Windows** (`desync-probe-windows-amd64.exe`; `-windows-arm64.exe` for ARM laptops): double-click it. If SmartScreen warns, choose *More info → Run anyway*. The window stays open until you press Enter. Or in PowerShell:

```powershell
cd $HOME\Downloads
.\desync-probe-windows-amd64.exe
```

**macOS** (`desync-probe-darwin-arm64` for Apple silicon, `-darwin-amd64` for Intel), in Terminal:

```sh
cd ~/Downloads
chmod +x desync-probe-darwin-arm64
xattr -d com.apple.quarantine desync-probe-darwin-arm64   # the binary is not notarized
./desync-probe-darwin-arm64
```

**Linux** (`desync-probe-linux-amd64` or `-linux-arm64`):

```sh
chmod +x desync-probe-linux-amd64
./desync-probe-linux-amd64
```

**Android** in [Termux](https://f-droid.org/packages/com.termux/) (`desync-probe-android-arm64`):

```sh
cd ~
curl -LO https://github.com/Nemu-x/desync/releases/latest/download/desync-probe-android-arm64
chmod +x desync-probe-android-arm64
./desync-probe-android-arm64
termux-setup-storage                     # once; allow access when asked
cp report.json ~/storage/downloads/      # now it is in the phone's Downloads folder
```

**Send back** `report.json` (the program prints where it wrote it) as a file in a messenger or by email, and say which network it was (provider, home or mobile). The report contains the site names, the server addresses they resolved to, which strategies worked, error classes (`reset`, `timeout`, `eof`, `cert`, ...), timings, the program version, OS and CPU type, and what the library supports on that OS. It does not contain your IP addresses (local or public), MAC address, computer name or user name; DNS answers that are not public addresses are written as `non-public`, and error texts are stripped of addresses.

Useful options (`-h` lists all): `-targets youtube.com,discord.com` or `-list sites.txt` to test other sites, `-presets tlsrec-1s,split-1s` to test fewer strategies (`-list-presets` shows them with their IDs), `-repeat 3` for more runs per pair, `-dns 1.1.1.1` to bypass the system resolver. A custom strategy uses the `desync-socks` flags, e.g. `-tlsrec 3+s -split 1+s -name mine`. The strategies and their IDs come from the shared [strategy catalog](#strategy-catalog); every ID is derived from `Options.Key()`, so the same ID in two reports, or in a report and an application setting, means the same transformation. The exit code is 0 whenever the measurement ran, however many sites were blocked.

How a run works: every name is resolved once; then each strategy dials the first IPv4 answer, wraps the socket with desync, completes a TLS handshake that verifies the real certificate for that name, and sends `HEAD /` over HTTP/1.1 or HTTP/2. A strategy *works* for a site when every repetition got an HTTP response, is *flaky* when some did, and *fails* when none did. The probe also implements `controller.Prober` (a working strategy yields `Application` proof), so the same measurement can later drive automatic discovery.

## Effectiveness

Whether a method works depends on the route and the filtering equipment. Test on the network you target, compare strategies on fresh connections (an established connection keeps its handshake), and keep the ordinary route available as a way back.

## Development

```sh
go test -count=1 -timeout=3m ./...
go vet ./...
go test -race -count=1 ./...
```

Fuzz targets, benchmarks and what has been verified are listed in [validation](docs/validation.md). Design notes: [architecture](docs/architecture.md), [roadmap](docs/vnext.md).

## License

MIT, see [LICENSE](LICENSE). The default fake TLS template, the fake, decoy, disorder and out-of-band mechanisms come from ByeDPI (MIT), the automatic TTL estimate from zapret (MIT); what was taken is listed in [third_party/NOTICE](third_party/NOTICE).
