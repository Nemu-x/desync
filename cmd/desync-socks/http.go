package main

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// serveHTTP serves one HTTP proxy request: CONNECT, which HTTPS uses, or a
// plain http:// request. A request that is not addressed to a proxy is
// refused, so a web page that reaches the port cannot use it as a site.
func (p *proxy) serveHTTP(c *clientConn) error {
	req, err := http.ReadRequest(c.r)
	if err != nil {
		if errors.Is(err, errHeaderTooLarge) {
			reply(c, http.StatusRequestHeaderFieldsTooLarge, "")
		} else {
			reply(c, http.StatusBadRequest, "")
		}
		return fmt.Errorf("http: %w", err)
	}
	c.limit.off = true
	if !p.httpAuthorized(req) {
		reply(c, http.StatusProxyAuthRequired, "Proxy-Authenticate: Basic realm=\"desync\"\r\n")
		return errors.New("http: no or wrong password")
	}
	if req.Method == http.MethodConnect {
		return p.serveConnect(c, req)
	}
	if req.URL.Scheme != "http" || req.URL.Hostname() == "" {
		reply(c, http.StatusBadRequest, "")
		return errors.New("http: not a proxy request")
	}
	return p.forward(c, req)
}

func (p *proxy) httpAuthorized(req *http.Request) bool {
	if p.auth == nil {
		return true
	}
	scheme, value, _ := strings.Cut(req.Header.Get("Proxy-Authorization"), " ")
	if !strings.EqualFold(scheme, "Basic") {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(decoded), ":")
	return ok && p.auth.match(user, pass)
}

func (p *proxy) serveConnect(c *clientConn, req *http.Request) error {
	host, port, err := net.SplitHostPort(req.URL.Host)
	if n, perr := strconv.ParseUint(port, 10, 16); err != nil || perr != nil || n == 0 || host == "" {
		reply(c, http.StatusBadRequest, "")
		return fmt.Errorf("http: bad CONNECT target %q", req.URL.Host)
	}
	target := net.JoinHostPort(host, port)
	up, err := p.dial(target)
	if err != nil {
		reply(c, dialStatus(err), "")
		return fmt.Errorf("dial %s: %w", target, err)
	}
	defer up.Close()
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return err
	}
	p.tunnel(c, up, target)
	return nil
}

// forward sends one plain request on and closes the connection after the
// answer; the client opens another for its next request.
func (p *proxy) forward(c *clientConn, req *http.Request) error {
	port := req.URL.Port()
	if port == "" {
		port = "80"
	}
	target := net.JoinHostPort(req.URL.Hostname(), port)
	up, err := p.dial(target)
	if err != nil {
		reply(c, dialStatus(err), "")
		return fmt.Errorf("dial %s: %w", target, err)
	}
	defer up.Close()
	_ = c.SetDeadline(time.Time{})

	if strings.EqualFold(req.Header.Get("Expect"), "100-continue") {
		if _, err := io.WriteString(c, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return err
		}
	}
	req.Header.Del("Expect")
	stripHopByHop(req.Header)
	if _, ok := req.Header["User-Agent"]; !ok {
		req.Header.Set("User-Agent", "") // or Go adds its own
	}
	req.Close = true
	go func() {
		// The answer may come before the whole body is sent, or instead of it.
		if err := req.Write(up); err != nil {
			_ = up.SetReadDeadline(time.Now().Add(time.Second))
		}
	}()

	r := bufio.NewReader(up)
	var resp *http.Response
	for {
		if resp, err = http.ReadResponse(r, req); err != nil {
			reply(c, http.StatusBadGateway, "")
			return fmt.Errorf("http: answer of %s: %w", target, err)
		}
		if resp.StatusCode >= 200 {
			break
		}
		if resp.StatusCode == http.StatusSwitchingProtocols { // never asked for
			reply(c, http.StatusBadGateway, "")
			return fmt.Errorf("http: %s switched protocols", target)
		}
	}
	defer resp.Body.Close()
	stripHopByHop(resp.Header)
	resp.Close = true
	if !req.ProtoAtLeast(1, 1) {
		resp.TransferEncoding = nil // HTTP/1.0 knows no chunks: the close ends the body
	}
	return resp.Write(c)
}

// stripHopByHop removes the headers that concern one connection only (RFC
// 9110, 7.6.1), the proxy password among them.
func stripHopByHop(h http.Header) {
	for _, field := range h.Values("Connection") {
		for _, name := range strings.Split(field, ",") {
			h.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authorization", "Proxy-Authenticate", "Te", "Upgrade"} {
		h.Del(name)
	}
}

func dialStatus(err error) int {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return http.StatusGatewayTimeout
	}
	return http.StatusBadGateway
}

// reply sends an answer of the proxy itself. It says nothing about the reason:
// that is in the log with -v.
func reply(w io.Writer, status int, header string) {
	_, _ = fmt.Fprintf(w, "HTTP/1.1 %d %s\r\n%sContent-Length: 0\r\nConnection: close\r\n\r\n", status, http.StatusText(status), header)
}
