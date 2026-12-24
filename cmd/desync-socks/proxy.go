package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"time"

	"github.com/Nemu-x/desync"
)

const (
	handshakeTimeout = 15 * time.Second // from accept to a complete request
	dialTimeout      = 10 * time.Second // name lookup included
	maxConns         = 1024             // at once; more wait in the accept queue
	maxHeader        = 64 << 10         // of a request before its body
)

// credentials are the name and password a client must give; nil lets every
// client in.
type credentials struct{ user, pass string }

func parseCredentials(s string) (*credentials, error) {
	if s == "" {
		return nil, nil
	}
	user, pass, ok := strings.Cut(s, ":")
	if !ok || user == "" || pass == "" || len(user) > 255 || len(pass) > 255 {
		return nil, errors.New("want user:password, each 1 to 255 bytes")
	}
	return &credentials{user, pass}, nil
}

func (c *credentials) match(user, pass string) bool {
	// Digests have one length, so the comparison tells nothing about the
	// length of the password either.
	u, wantU := sha256.Sum256([]byte(user)), sha256.Sum256([]byte(c.user))
	p, wantP := sha256.Sum256([]byte(pass)), sha256.Sum256([]byte(c.pass))
	return subtle.ConstantTimeCompare(u[:], wantU[:])&subtle.ConstantTimeCompare(p[:], wantP[:]) == 1
}

// proxy serves SOCKS5 and HTTP on one port; the first byte tells them apart.
type proxy struct {
	opts     desync.Options
	auth     *credentials
	resolver *net.Resolver // nil: the system's
	verbose  bool
}

// checkListen refuses to offer a proxy without a password to other machines:
// whoever finds the port could use this host's address and reach its network.
func checkListen(address string, auth *credentials) error {
	addr, err := net.ResolveTCPAddr("tcp", address)
	if err != nil {
		return err
	}
	if auth == nil && !addr.IP.IsLoopback() {
		return fmt.Errorf("%s can be reached from other machines: set a password with -auth or DESYNC_PROXY_AUTH, or listen on 127.0.0.1", address)
	}
	return nil
}

func (p *proxy) serve(ln net.Listener) error {
	slots := make(chan struct{}, maxConns)
	for {
		slots <- struct{}{}
		c, err := ln.Accept()
		if err != nil {
			<-slots
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Such as too many open files: connections that end free some.
			log.Printf("accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go func() {
			defer func() { <-slots }()
			p.handle(c)
		}()
	}
}

// clientConn reads through a buffer, so that what a client sends right behind
// its request (a ClientHello, often) is not lost.
type clientConn struct {
	net.Conn
	limit *headerLimit
	r     *bufio.Reader
}

func newClientConn(c net.Conn) *clientConn {
	limit := &headerLimit{r: c, left: maxHeader}
	return &clientConn{Conn: c, limit: limit, r: bufio.NewReader(limit)}
}

func (c *clientConn) Read(b []byte) (int, error) { return c.r.Read(b) }

var errHeaderTooLarge = errors.New("request header too large")

// headerLimit bounds what is read before the request is complete.
type headerLimit struct {
	r    io.Reader
	left int
	off  bool
}

func (l *headerLimit) Read(b []byte) (int, error) {
	if l.off {
		return l.r.Read(b)
	}
	if l.left <= 0 {
		return 0, errHeaderTooLarge
	}
	if len(b) > l.left {
		b = b[:l.left]
	}
	n, err := l.r.Read(b)
	l.left -= n
	return n, err
}

func (p *proxy) handle(raw net.Conn) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(handshakeTimeout))
	c := newClientConn(raw)
	first, err := c.r.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 5 {
		err = p.serveSocks(c)
	} else {
		err = p.serveHTTP(c)
	}
	if err != nil && p.verbose {
		log.Printf("%s: %v", raw.RemoteAddr(), err)
	}
}

func (p *proxy) dial(target string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	return (&net.Dialer{Resolver: p.resolver}).DialContext(ctx, "tcp", target)
}

// tunnel relays both directions until both have ended. The end of one is
// passed on as a half-close: the other side may still have an answer to send.
func (p *proxy) tunnel(c *clientConn, up net.Conn, target string) {
	c.limit.off = true
	_ = c.SetDeadline(time.Time{})
	if p.verbose {
		log.Printf("connect %s", target)
	}
	w := desync.WrapConn(up, p.opts)
	done := make(chan struct{}, 2)
	copyStream := func(dst io.Writer, src io.Reader, halfClose net.Conn, direction string) {
		started := time.Now()
		n, err := io.Copy(dst, src)
		if p.verbose && err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("relay %s %s: bytes=%d elapsed=%s error=%v", target, direction, n, time.Since(started).Round(time.Millisecond), err)
		}
		if err != nil {
			// Nothing more gets through this way: end the other one too.
			_ = up.Close()
			_ = c.Close()
		} else {
			closeWrite(halfClose)
		}
		done <- struct{}{}
	}
	go copyStream(w, c, up, "client->server")
	go copyStream(c.Conn, up, c.Conn, "server->client")
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}
