package client

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestH1DownloadAndAPI(t *testing.T) {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Protocol", r.TLS.NegotiatedProtocol)
		io.WriteString(w, "data")
	}))
	s.EnableHTTP2 = true
	s.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	s.StartTLS()
	defer s.Close()
	c := New(nil)
	defer c.api.CloseIdleConnections()
	defer c.dl.CloseIdleConnections()
	c.dl.Timeout = 5 * time.Second
	if resp, err := c.dl.Get(s.URL); err == nil {
		resp.Body.Close()
		t.Fatal("untrusted test certificate accepted")
	} else if !errors.As(err, new(x509.UnknownAuthorityError)) {
		t.Fatalf("expected unknown authority: %v", err)
	}
	// Use a fresh pair so neither transport's config is changed after use.
	pair := New(nil)
	defer pair.api.CloseIdleConnections()
	defer pair.dl.CloseIdleConnections()
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	pair.api.Transport.(*browserTransport).tlsConfig.RootCAs = roots
	pair.dl.Transport.(*limitedTransport).base.(*browserTransport).tlsConfig.RootCAs = roots
	check := func(hc *http.Client, alpn string, major int) {
		t.Helper()
		hc.Timeout = 5 * time.Second
		resp, err := hc.Get(s.URL)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || string(body) != "data" || resp.Header.Get("Protocol") != alpn || resp.ProtoMajor != major {
			t.Fatalf("protocol=%s ALPN=%q err=%v", resp.Proto, resp.Header.Get("Protocol"), err)
		}
		t.Logf("ALPN=%s response=%s", alpn, resp.Proto)
	}
	check(pair.api, "h2", 2)
	check(pair.dl, "http/1.1", 1)
	pair.RetireDownloadConns()
	check(pair.dl, "http/1.1", 1)
	check(pair.api, "h2", 2)
}
