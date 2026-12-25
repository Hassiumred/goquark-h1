package client

import (
	"fmt"
	"hash/maphash"
	"io"
	"net/http"
	"os"
	"sync"
	"sync/atomic"

	"github.com/bogdanfinn/fhttp/httptrace"
)

func traceDownloads() bool { return os.Getenv("GOQUARK_H1_TRACE") == "1" }

// Short-lived labels for comparing sockets inside one process. Never emit
// addresses, headers, paths, request URLs, server strings, or error text.
var socketSeed = maphash.MakeSeed()

type downloadTrace struct {
	io.ReadCloser
	socket uint64
	reused bool
	read   atomic.Int64
	once   sync.Once
}

func (d *downloadTrace) attach(req *http.Request) *http.Request {
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		c := info.Conn
		d.socket = maphash.String(socketSeed, c.LocalAddr().String()+"/"+c.RemoteAddr().String())
		d.reused = info.Reused
	}}
	return req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
}

func (d *downloadTrace) observe(resp *http.Response) {
	d.ReadCloser, resp.Body = resp.Body, d
	fmt.Fprintf(os.Stderr, "gq-h1 open socket=%016x http=%d.%d reused=%t status=%d\n", d.socket, resp.ProtoMajor, resp.ProtoMinor, d.reused, resp.StatusCode)
}

func (d *downloadTrace) Read(p []byte) (int, error) {
	n, err := d.ReadCloser.Read(p)
	d.read.Add(int64(n))
	return n, err
}

func (d *downloadTrace) Close() error {
	err := d.ReadCloser.Close()
	d.once.Do(func() {
		fmt.Fprintf(os.Stderr, "gq-h1 close socket=%016x body_bytes=%d\n", d.socket, d.read.Load())
	})
	return err
}
