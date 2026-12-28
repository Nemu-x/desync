package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Nemu-x/desync"
)

func startProxy(t *testing.T, p *proxy) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() { _ = p.serve(ln) }()
	return ln.Addr().String()
}

func dialProxy(t *testing.T, address string) *net.TCPConn {
	t.Helper()
	c, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	return c.(*net.TCPConn)
}

// ask sends raw bytes and returns the status line of the answer.
func ask(t *testing.T, address, request string) string {
	t.Helper()
	c := dialProxy(t, address)
	if _, err := io.WriteString(c, request); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatalf("no answer to %.60q: %v", request, err)
	}
	return strings.TrimSpace(line)
}

func httpClient(proxyURL string) *http.Client {
	u, _ := url.Parse(proxyURL)
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(u), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true,
	}}
}

var recordSplit = desync.Options{TLSRec: []desync.Pos{{Offset: 1, FromSNI: true}}}

func TestListenOutsideNeedsPassword(t *testing.T) {
	auth := &credentials{"u", "p"}
	for address, open := range map[string]bool{
		"127.0.0.1:0": true, "[::1]:0": true, "127.8.8.8:0": true,
		":8080": false, "0.0.0.0:0": false, "[::]:0": false, "192.0.2.1:80": false,
	} {
		if err := checkListen(address, nil); (err == nil) != open {
			t.Errorf("checkListen(%q) without a password: %v", address, err)
		}
		if err := checkListen(address, auth); err != nil {
			t.Errorf("checkListen(%q) with a password: %v", address, err)
		}
	}
	for _, bad := range []string{"user", ":p", "u:", strings.Repeat("u", 256) + ":p"} {
		if _, err := parseCredentials(bad); err == nil {
			t.Errorf("parseCredentials(%.10q) accepted", bad)
		}
	}
}

func TestHTTPProxy(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, name := range []string{"Proxy-Authorization", "Proxy-Connection", "X-Hop"} {
			if r.Header.Get(name) != "" {
				t.Errorf("%s reached the server", name)
			}
		}
		body, _ := io.ReadAll(r.Body)
		_, _ = w.Write(append([]byte(r.Method+" "+r.RequestURI+" "), body...))
	})
	secure, plain := httptest.NewTLSServer(handler), httptest.NewServer(handler)
	defer secure.Close()
	defer plain.Close()
	for _, auth := range []*credentials{nil, {"user", "p:ss"}} {
		login := ""
		if auth != nil {
			login = "user:p%3Ass@"
		}
		client := httpClient("http://" + login + startProxy(t, &proxy{opts: recordSplit, auth: auth}))
		for _, base := range []string{secure.URL, plain.URL} {
			req, _ := http.NewRequest("POST", base+"/a?b=c", strings.NewReader("body"))
			if base == plain.URL { // inside TLS the proxy sees no headers
				req.Header.Set("Proxy-Connection", "keep-alive")
				req.Header.Set("Connection", "X-Hop")
				req.Header.Set("X-Hop", "1")
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("%s: %v", base, err)
			}
			got, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if string(got) != "POST /a?b=c body" {
				t.Fatalf("%s: %q", base, got)
			}
		}
	}
}

func TestHTTPProxyRefuses(t *testing.T) {
	open := startProxy(t, &proxy{})
	locked := startProxy(t, &proxy{auth: &credentials{"user", "secret"}})
	basic := func(s string) string {
		return "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(s)) + "\r\n"
	}
	for _, tc := range []struct{ name, address, request, status string }{
		{"a site request", open, "GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n", "400"},
		{"an https URL", open, "GET https://a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n", "400"},
		{"no host in the URL", open, "GET http://:80/ HTTP/1.1\r\nHost: a\r\n\r\n", "400"},
		{"CONNECT without a port", open, "CONNECT a.example HTTP/1.1\r\nHost: a.example\r\n\r\n", "400"},
		{"CONNECT without a host", open, "CONNECT :443 HTTP/1.1\r\nHost: a\r\n\r\n", "400"},
		{"garbage", open, "\x16\x03\x01 nonsense\r\n\r\n", "400"},
		{"a huge header", open, "GET http://a.example/ HTTP/1.1\r\nX: " + strings.Repeat("x", maxHeader) + "\r\n\r\n", "431"},
		{"no password", locked, "CONNECT a.example:443 HTTP/1.1\r\nHost: a\r\n\r\n", "407"},
		{"no password, plain", locked, "GET http://a.example/ HTTP/1.1\r\nHost: a\r\n\r\n", "407"},
		{"a wrong password", locked, "CONNECT a.example:443 HTTP/1.1\r\nHost: a\r\n" + basic("user:secre") + "\r\n", "407"},
		{"a wrong user", locked, "CONNECT a.example:443 HTTP/1.1\r\nHost: a\r\n" + basic("use:secret") + "\r\n", "407"},
	} {
		if got := ask(t, tc.address, tc.request); !strings.HasPrefix(got, "HTTP/1.1 "+tc.status+" ") {
			t.Errorf("%s: %q, want %s", tc.name, got, tc.status)
		}
	}
}

func TestSocksPassword(t *testing.T) {
	address := startProxy(t, &proxy{auth: &credentials{"user", "secret"}})
	exchange := func(send []byte, want int) []byte {
		c := dialProxy(t, address)
		if _, err := c.Write(send); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, want)
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatalf("answer to % x: % x %v", send, got, err)
		}
		return got
	}
	if got := exchange([]byte{5, 1, 0}, 2); got[1] != 0xff {
		t.Errorf("a client without a password got method %d", got[1])
	}
	login := func(user, pass string) []byte {
		b := append([]byte{5, 2, 0, 2, 1, byte(len(user))}, user...)
		return append(append(b, byte(len(pass))), pass...)
	}
	if got := exchange(login("user", "wrong"), 4); got[1] != 2 || got[3] == 0 {
		t.Errorf("wrong password: % x", got)
	}
	if got := exchange(login("user", "secret"), 4); got[1] != 2 || got[3] != 0 {
		t.Errorf("right password: % x", got)
	}
}

// tunnelServer accepts one connection, reads it to its end and then answers.
func tunnelServer(t *testing.T, answer []byte) (address string, received chan []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	received = make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b, _ := io.ReadAll(c)
		received <- b
		_, _ = c.Write(answer)
	}()
	return ln.Addr().String(), received
}

// What the client sends in one packet with its request arrives, and an answer
// that follows the client's half-close arrives whole.
func TestTunnelKeepsEarlyBytesAndHalfClose(t *testing.T) {
	answer := bytes.Repeat([]byte("answer"), 200_000)
	early := []byte("sent right behind the request")
	for _, kind := range []string{"http", "socks"} {
		t.Run(kind, func(t *testing.T) {
			target, received := tunnelServer(t, answer)
			c := dialProxy(t, startProxy(t, &proxy{opts: recordSplit}))
			request, reply := []byte("CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"), len("HTTP/1.1 200 Connection established\r\n\r\n")
			if kind == "socks" {
				tcp, _ := net.ResolveTCPAddr("tcp", target)
				request = append([]byte{5, 1, 0, 5, 1, 0, 1}, tcp.IP.To4()...)
				request = binary.BigEndian.AppendUint16(request, uint16(tcp.Port))
				reply = 2 + 10
			}
			if _, err := c.Write(append(request, early...)); err != nil {
				t.Fatal(err)
			}
			if err := c.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(c)
			if err != nil {
				t.Fatal(err)
			}
			if b := <-received; !bytes.Equal(b, early) {
				t.Errorf("the server received %q", b)
			}
			if len(got) < reply || !bytes.Equal(got[reply:], answer) {
				t.Errorf("the client received %d bytes, want %d", len(got), reply+len(answer))
			}
		})
	}
}

// dohServer answers every A question with 127.0.0.1 and any other with no
// records.
func dohServer(t *testing.T, status int, contentType string) (*httptest.Server, chan string) {
	questions := make(chan string, 64)
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != dnsMessageType || len(q) < 12 {
			t.Errorf("bad DoH request: %s %v", r.Method, r.Header)
			return
		}
		end, name := 12, ""
		for q[end] != 0 {
			name += string(q[end+1:end+1+int(q[end])]) + "."
			end += 1 + int(q[end])
		}
		end += 5 // the root label, type, class
		select {
		case questions <- name:
		default:
		}
		a := append([]byte(nil), q[:end]...)
		a[2], a[3] = 0x81, 0x80
		copy(a[4:12], []byte{0, 1, 0, 0, 0, 0, 0, 0})
		if q[end-3] == 1 { // A
			a[7] = 1
			a = append(a, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1)
		}
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		_, _ = w.Write(a)
	}))
	t.Cleanup(s.Close)
	return s, questions
}

func TestDoH(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("found")) }))
	defer site.Close()
	_, port, _ := net.SplitHostPort(site.Listener.Addr().String())
	doh, questions := dohServer(t, http.StatusOK, dnsMessageType)
	client := httpClient("http://" + startProxy(t, &proxy{resolver: newResolver(doh.Client(), doh.URL)}))
	resp, err := client.Get("http://only-in-doh.example:" + port + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if body, _ := io.ReadAll(resp.Body); string(body) != "found" {
		t.Fatalf("%s %q", resp.Status, body)
	}
	if name := <-questions; name != "only-in-doh.example." {
		t.Errorf("asked for %q", name)
	}
}

// A DoH server that fails or whose certificate is wrong gives no address, and
// the system resolver is not asked instead.
func TestDoHFailureIsNoAnswer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for name, tc := range map[string]struct {
		status int
		typ    string
	}{"an error": {http.StatusInternalServerError, dnsMessageType}, "a web page": {http.StatusOK, "text/html"}} {
		s, _ := dohServer(t, tc.status, tc.typ)
		if addrs, err := newResolver(s.Client(), s.URL).LookupHost(ctx, "a.example"); err == nil {
			t.Errorf("%s gave %v", name, addrs)
		}
	}
	s, questions := dohServer(t, http.StatusOK, dnsMessageType)
	r, err := newDoHResolver(s.URL, recordSplit, "")
	if err != nil {
		t.Fatal(err)
	}
	if addrs, err := r.LookupHost(ctx, "a.example"); err == nil || len(questions) != 0 {
		t.Errorf("an untrusted certificate gave %v, %v", addrs, err)
	}
	for _, bad := range []string{"http://1.1.1.1/dns-query", "1.1.1.1", "https:///x"} {
		if _, err := newDoHResolver(bad, desync.Options{}, ""); err == nil {
			t.Errorf("newDoHResolver(%q) accepted", bad)
		}
	}
}
