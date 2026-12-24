package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
)

func (p *proxy) serveSocks(c *clientConn) error {
	target, err := p.socksHandshake(c)
	if err != nil {
		return fmt.Errorf("socks: %w", err)
	}
	up, err := p.dial(target)
	if err != nil {
		_, _ = c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0}) // host unreachable
		return fmt.Errorf("dial %s: %w", target, err)
	}
	defer up.Close()
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return err
	}
	p.tunnel(c, up, target)
	return nil
}

// socksHandshake reads a SOCKS5 greeting, the password (RFC 1929) when one is
// set, and a CONNECT request, and returns host:port.
func (p *proxy) socksHandshake(c net.Conn) (string, error) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return "", err
	}
	if hdr[0] != 5 {
		return "", errors.New("not SOCKS5")
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return "", err
	}
	method := byte(0) // no authentication
	if p.auth != nil {
		method = 2 // user name and password
	}
	offered := false
	for _, m := range methods {
		offered = offered || m == method
	}
	if !offered {
		_, _ = c.Write([]byte{5, 0xff})
		return "", fmt.Errorf("the client does not offer authentication method %d", method)
	}
	if _, err := c.Write([]byte{5, method}); err != nil {
		return "", err
	}
	if p.auth != nil {
		if err := p.socksPassword(c); err != nil {
			return "", err
		}
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return "", err
	}
	if req[0] != 5 {
		return "", errors.New("bad request version")
	}
	if req[1] != 1 { // CONNECT only
		_, _ = c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", fmt.Errorf("unsupported command %d", req[1])
	}
	var host string
	switch req[3] {
	case 1, 4:
		b := make([]byte, net.IPv4len)
		if req[3] == 4 {
			b = make([]byte, net.IPv6len)
		}
		if _, err := io.ReadFull(c, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	case 3:
		b, err := readString(c)
		if err != nil {
			return "", err
		}
		if b == "" { // net.Dial would take it for this host
			return "", errors.New("empty host name")
		}
		host = b
	default:
		return "", fmt.Errorf("unsupported address type %d", req[3])
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(c, port); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port)))), nil
}

func (p *proxy) socksPassword(c net.Conn) error {
	version := make([]byte, 1)
	if _, err := io.ReadFull(c, version); err != nil {
		return err
	}
	if version[0] != 1 {
		return errors.New("bad password message")
	}
	user, err := readString(c)
	if err != nil {
		return err
	}
	pass, err := readString(c)
	if err != nil {
		return err
	}
	if !p.auth.match(user, pass) {
		_, _ = c.Write([]byte{1, 1})
		return errors.New("wrong user name or password")
	}
	_, err = c.Write([]byte{1, 0})
	return err
}

// readString reads a string with its length in one byte before it.
func readString(r io.Reader) (string, error) {
	l := make([]byte, 1)
	if _, err := io.ReadFull(r, l); err != nil {
		return "", err
	}
	b := make([]byte, l[0])
	_, err := io.ReadFull(r, b)
	return string(b), err
}
