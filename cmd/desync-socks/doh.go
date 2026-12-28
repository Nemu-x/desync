package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/Nemu-x/desync"
)

const (
	dnsMessageType = "application/dns-message"
	maxDNSMessage  = 1<<16 - 1
)

// newDoHResolver returns a resolver that asks a DNS-over-HTTPS server (RFC
// 8484), for networks where the filter forges DNS answers. The name of the
// server itself, if the URL has one, is looked up by the system: an address in
// the URL needs no lookup. The connection to it gets the desync options too.
func newDoHResolver(rawURL string, opts desync.Options, bootstrap string) (*net.Resolver, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" || u.Hostname() == "" {
		return nil, errors.New("want an https:// URL")
	}
	client := &http.Client{
		Timeout: dialTimeout,
		// An answer comes from the server that was chosen or not at all.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			// No Proxy: the environment may well name this very proxy.
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				target := address
				if bootstrap != "" {
					_, port, err := net.SplitHostPort(address)
					if err != nil {
						return nil, err
					}
					if h, p, err := net.SplitHostPort(bootstrap); err == nil {
						target = net.JoinHostPort(h, p)
					} else {
						target = net.JoinHostPort(bootstrap, port)
					}
				}
				c, err := (&net.Dialer{}).DialContext(ctx, network, target)
				if err != nil {
					return nil, err
				}
				return desync.WrapConn(c, opts), nil
			},
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: dialTimeout,
			IdleConnTimeout:     time.Minute,
			MaxIdleConnsPerHost: 8,
		},
	}
	return newResolver(client, u.String()), nil
}

func newResolver(client *http.Client, server string) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			ctx, cancel := context.WithCancel(ctx)
			return &dohConn{ctx: ctx, cancel: cancel, client: client, server: server}, nil
		},
	}
}

// dohConn looks to net.Resolver like a DNS connection over TCP: messages with
// their length in two bytes before them. Each one is a POST to the server.
type dohConn struct {
	ctx    context.Context
	cancel context.CancelFunc
	client *http.Client
	server string

	mu       sync.Mutex
	deadline time.Time
	query    []byte
	answer   bytes.Buffer
}

func (c *dohConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.query = append(c.query, b...)
	for len(c.query) >= 2 {
		end := 2 + int(binary.BigEndian.Uint16(c.query))
		if len(c.query) < end {
			break
		}
		answer, err := c.exchange(c.query[2:end])
		if err != nil {
			return 0, err
		}
		c.query = c.query[end:]
		_ = binary.Write(&c.answer, binary.BigEndian, uint16(len(answer)))
		c.answer.Write(answer)
	}
	return len(b), nil
}

func (c *dohConn) exchange(query []byte) ([]byte, error) {
	ctx := c.ctx
	if !c.deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, c.deadline)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.server, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", dnsMessageType)
	req.Header.Set("Accept", dnsMessageType)
	req.Header.Set("User-Agent", "")
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != dnsMessageType {
		return nil, fmt.Errorf("DoH server answered %s, %q", resp.Status, resp.Header.Get("Content-Type"))
	}
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxDNSMessage+1))
	if err == nil && len(answer) > maxDNSMessage {
		err = errors.New("DoH answer too large")
	}
	return answer, err
}

func (c *dohConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.answer.Read(b)
}

func (c *dohConn) Close() error { c.cancel(); return nil }

func (c *dohConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	return nil
}

func (c *dohConn) SetReadDeadline(time.Time) error    { return nil }
func (c *dohConn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }
func (c *dohConn) LocalAddr() net.Addr                { return dohAddr(c.server) }
func (c *dohConn) RemoteAddr() net.Addr               { return dohAddr(c.server) }

type dohAddr string

func (a dohAddr) Network() string { return "https" }
func (a dohAddr) String() string  { return string(a) }
