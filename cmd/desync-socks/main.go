// Command desync-socks is a small SOCKS5 and HTTP proxy, both on one port, that
// applies desync.Options to every TLS connection made through it. SOCKS5 has
// CONNECT only. It exists to measure the
// library against a real network from any machine, the way ByeDPI's ciadpi is
// used; it is not meant for daily use.
//
//	desync-socks -listen 127.0.0.1:10802 -tlsrec 1+s
//	desync-socks -tlsrec 1+s,3+s -split 1+s
//	desync-socks -split 1+s -split-wait acked
//	desync-socks -record-version 0x0304 -tlsrec 1+s
//	desync-socks -split 1+s -disorder
//	desync-socks -split 3+s -oob
//	desync-socks -tlsrec 1+s -fake -1 -ttl 4
//	desync-socks -fake -1 -ttl 4 -fake-sni www.example.com,*.example.org -fake-tls-mod rand
//	desync-socks -split 1+s -fake -1 -ttl 4            (fake piece after the split)
//	desync-socks -split 1 -disorder -fake -1 -ttl 4    (ByeDPI -d 1 -f -1)
//
// It listens on this machine only. To listen elsewhere it needs a password:
//
//	DESYNC_PROXY_AUTH=user:password desync-socks -listen 192.168.1.2:10802 -tlsrec 1+s
//
// With -doh names are looked up over HTTPS, where the network forges DNS:
//
//	desync-socks -tlsrec 1+s -doh https://1.1.1.1/dns-query
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Nemu-x/desync"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:10802", "address to listen on, for SOCKS5 and HTTP proxy clients; one that other machines can reach needs a password")
	auth := flag.String("auth", "", "user:password that clients must give; other users of this machine can see it here, the environment variable DESYNC_PROXY_AUTH hides it")
	doh := flag.String("doh", "", "look names up at this DNS-over-HTTPS server, e.g. https://1.1.1.1/dns-query (default: the system resolver)")
	bootstrap := flag.String("bootstrap", "", "dial this host[:port] instead of resolving the DoH server's name, e.g. 1.1.1.1 (default: resolve normally)")
	tlsrec := flag.String("tlsrec", "", "split the ClientHello into TLS records at these positions, e.g. 1+s,3+s")
	recordVersion := flag.String("record-version", "", "version in the TLS record headers of the ClientHello, 0x0301 to 0x0304 (default: as the client sent it)")
	split := flag.String("split", "", "send the ClientHello in separate TCP writes at these positions")
	delay := flag.Duration("split-delay", 0, "pause between TCP pieces")
	wait := flag.String("split-wait", "none", "before each further TCP piece, wait until the previous bytes are sent or acked: none, sent, acked")
	waitTimeout := flag.Duration("split-wait-timeout", 0, "bound for each split wait (0: library default)")
	fake := flag.Int("fake", 0, "TCP fake (Windows, Linux): end of the fake piece, 0 disables, -1 means all but the last byte; with -split the fake piece is the piece ending here")
	ttl := flag.Int("ttl", 4, "TTL for a fake initial transmission")
	disorder := flag.Bool("disorder", false, "send the first TCP piece with hop limit 1 (needs -split)")
	oob := flag.Bool("oob", false, "send one out-of-band byte after the first TCP piece (needs -split; with -disorder: disoob)")
	oobByte := flag.String("oob-byte", "a", "the out-of-band byte: one character or a 0x-prefixed hex value (0x00 selects the default a)")
	fakeTimeout := flag.Duration("fake-timeout", 3*time.Second, "maximum duration of a native fake operation")
	fakeHold := flag.Duration("fake-hold", 0, "Linux: how long the fake bytes stay in place after the kernel took the fake piece, delaying the rest of the ClientHello (0: library default 20ms)")
	fakeSNI := flag.String("fake-sni", "", "server names for the decoy ClientHello, comma-separated, one drawn per connection; * ? # are random alphanumeric/letter/digit")
	fakeMod := flag.String("fake-tls-mod", "", "decoy ClientHello changes, comma-separated: rand (random, session ID, key shares), orig (build the decoy from the real ClientHello)")
	fakeOffset := flag.Int("fake-offset", 0, "start the decoy transmission at this byte of the decoy")
	verbose := flag.Bool("v", false, "log every connection")
	flag.Parse()

	opts := desync.Options{SplitDelay: *delay, SplitWaitTimeout: *waitTimeout, Disorder: *disorder}
	if *oob {
		b, err := parseByte(*oobByte)
		if err != nil {
			log.Fatal(err)
		}
		opts.OOB = &desync.OOBOptions{Byte: b}
	}
	if *fake != 0 {
		opts.Fake = &desync.FakeOptions{TTL: *ttl, Prefix: *fake, Timeout: *fakeTimeout, Hold: *fakeHold, Offset: *fakeOffset}
		opts.Fake.SNI = splitList(*fakeSNI)
		for _, m := range splitList(*fakeMod) {
			switch m {
			case "rand":
				opts.Fake.Randomize = true
			case "orig":
				opts.Fake.FromOriginal = true
			default:
				log.Fatalf("unknown -fake-tls-mod %q: want rand or orig", m)
			}
		}
	} else if *fakeSNI != "" || *fakeMod != "" || *fakeOffset != 0 || *fakeHold != 0 {
		log.Fatal("-fake-hold, -fake-sni, -fake-tls-mod and -fake-offset need -fake")
	}
	var err error
	if *recordVersion != "" {
		v, err := strconv.ParseUint(*recordVersion, 0, 16)
		if err != nil || v == 0 {
			log.Fatalf("bad -record-version %q: want 0x0301 to 0x0304", *recordVersion)
		}
		opts.RecordVersion = uint16(v)
	}
	if opts.SplitWait, err = desync.ParseSplitWait(*wait); err != nil {
		log.Fatal(err)
	}
	if opts.TLSRec, err = parseList(*tlsrec); err != nil {
		log.Fatal(err)
	}
	if opts.Split, err = parseList(*split); err != nil {
		log.Fatal(err)
	}
	if err := opts.Validate(); err != nil {
		log.Fatal(err)
	}
	for _, p := range opts.InertPositions() {
		log.Printf("warning: position %q never cuts a ClientHello and is ignored", p)
	}

	p := &proxy{opts: opts, verbose: *verbose}
	if *auth == "" {
		*auth = os.Getenv("DESYNC_PROXY_AUTH")
	}
	if p.auth, err = parseCredentials(*auth); err != nil {
		log.Fatalf("bad password setting: %v", err)
	}
	if *doh != "" {
		if p.resolver, err = newDoHResolver(*doh, opts, *bootstrap); err != nil {
			log.Fatalf("bad -doh: %v", err)
		}
	}
	if err := checkListen(*listen, p.auth); err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("desync-socks on %s (record-version=%#x tlsrec=%v split=%v delay=%v wait=%v disorder=%v oob=%v fake=%d ttl=%d fake-sni=%q fake-tls-mod=%q)", ln.Addr(), opts.RecordVersion, opts.TLSRec, opts.Split, *delay, opts.SplitWait, *disorder, *oob, *fake, *ttl, *fakeSNI, *fakeMod)
	log.Fatal(p.serve(ln))
}

func parseList(s string) ([]desync.Pos, error) {
	var out []desync.Pos
	for _, f := range strings.Split(s, ",") {
		if strings.TrimSpace(f) == "" {
			continue
		}
		p, err := desync.ParsePos(f)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// splitList splits a comma-separated list, dropping empty entries.
func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// parseByte parses one character or a 0x-prefixed hex byte.
func parseByte(s string) (byte, error) {
	if strings.HasPrefix(s, "0x") {
		v, err := strconv.ParseUint(s[2:], 16, 8)
		if err != nil {
			return 0, fmt.Errorf("bad byte %q", s)
		}
		return byte(v), nil
	}
	if len(s) != 1 {
		return 0, fmt.Errorf("bad byte %q: want one character or 0xNN", s)
	}
	return s[0], nil
}
