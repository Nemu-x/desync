package main

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/Nemu-x/desync"
	"github.com/ncruces/go-dns"
)

var (
	connSeq atomic.Uint64
	active  atomic.Int64

	dohDialer *net.Dialer
)

func initDNS() {
	r, err := dns.NewDoHResolver(
		"https://dns.alidns.com/dns-query",
		dns.DoHAddresses("223.5.5.5", "223.6.6.6"),
		dns.DoHCache(),
	)
	if err != nil {
		log.Fatalf("[fatal] init DoH resolver failed: %v", err)
	}
	dohDialer = &net.Dialer{
		Timeout:  10 * time.Second,
		Resolver: r,
	}
	log.Println("[init] DoH resolver ready")
}

func handleTunnel(id uint64, w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	rawConn, err := dohDialer.DialContext(ctx, "tcp", r.Host)
	if err != nil {
		log.Printf("[conn#%d] tunnel dial %s failed: %v", id, r.Host, err)
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer rawConn.Close()

	opts := desync.Options{
		TLSRec: []desync.Pos{{Offset: 1, FromSNI: true}},
	}
	if err := opts.Validate(); err != nil {
		log.Printf("[conn#%d] tunnel desync options invalid: %v", id, err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	destConn := desync.WrapConn(rawConn, opts)

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		log.Printf("[conn#%d] tunnel hijack not supported", id)
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		log.Printf("[conn#%d] tunnel hijack failed: %v", id, err)
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer clientConn.Close()

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		log.Printf("[conn#%d] tunnel write 200 failed: %v", id, err)
		return
	}
	log.Printf("[conn#%d] tunnel established %s <-> %s", id, clientConn.RemoteAddr(), destConn.RemoteAddr())

	done := make(chan struct{}, 2)
	go func() {
		n, err := transfer(destConn, clientConn)
		if err != nil && err != io.EOF {
			log.Printf("[conn#%d] tunnel up err: %v", id, err)
		}
		log.Printf("[conn#%d] tunnel up closed (%d bytes)", id, n)
		done <- struct{}{}
	}()
	go func() {
		n, err := transfer(clientConn, destConn)
		if err != nil && err != io.EOF {
			log.Printf("[conn#%d] tunnel down err: %v", id, err)
		}
		log.Printf("[conn#%d] tunnel down closed (%d bytes)", id, n)
		done <- struct{}{}
	}()
	<-done
}

func transfer(dst io.WriteCloser, src io.ReadCloser) (int64, error) {
	defer dst.Close()
	defer src.Close()
	return io.Copy(dst, src)
}

func handleHTTP(id uint64, w http.ResponseWriter, r *http.Request) {
	transport := &http.Transport{
		DialContext: dohDialer.DialContext,
	}
	defer transport.CloseIdleConnections()

	resp, err := transport.RoundTrip(r)
	if err != nil {
		log.Printf("[conn#%d] http roundtrip %s failed: %v", id, r.URL.Host, err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	n, err := io.Copy(w, resp.Body)
	if err != nil && err != io.EOF {
		log.Printf("[conn#%d] http copy failed after %d bytes: %v", id, n, err)
	}
}
func proxy(addr string) {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	initDNS()

	server := &http.Server{
		Addr: addr,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := connSeq.Add(1)
			cur := active.Add(1)
			defer active.Add(-1)

			log.Printf("[conn#%d] start %s %s host=%q remote=%s active=%d",
				id, r.Method, r.URL.String(), r.Host, r.RemoteAddr, cur)

			start := time.Now()
			defer func() {
				log.Printf("[conn#%d] end in %s", id, time.Since(start))
			}()

			if r.Method == http.MethodConnect {
				handleTunnel(id, w, r)
			} else {
				handleHTTP(id, w, r)
			}
		}),
	}
	log.Println("[start] forward proxy listening on " + addr)
	log.Fatal(server.ListenAndServe())
}

func main() {
	proxy(":8080")
}
