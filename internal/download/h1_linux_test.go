package download

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ButterFuture/GoQuark/internal/client"
	"github.com/ButterFuture/GoQuark/internal/config"
)

// Only the child trusts the temporary server cert. It has a fresh root pool
// and runs the production File path, including probes and worker scheduling.
func TestH1MultipartTLS(t *testing.T) {
	const part = 4 << 20
	const count = 12
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	if len(os.Args) > 2 && os.Args[len(os.Args)-2] == "--h1-loopback" {
		u := os.Args[len(os.Args)-1]
		if !regexp.MustCompile(`^https://127\.0\.0\.1:[0-9]+$`).MatchString(u) {
			t.Fatal("loopback only")
		}
		c := client.New(&config.Config{Concurrency: count, ConfigVersion: config.CurrentConfigVersion})
		defer c.DownloadHTTP().CloseIdleConnections()
		if err := File(ctx, c, u+"/private-path?test=private-query", filepath.Join(os.TempDir(), "result"), Options{}); err != nil {
			t.Fatal(err)
		}
		return
	}
	data := make([]byte, part*count)
	for i := range data {
		data[i] = byte(i*31 + i/997 + i/part)
	}
	var mu sync.Mutex
	ports := make(map[string]bool)
	ranges := make(map[string]bool)
	ready := make(chan struct{})
	var requests int
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Proto != "HTTP/1.1" || r.TLS.NegotiatedProtocol != "http/1.1" {
			t.Errorf("unexpected protocol %s", r.Proto)
		}
		span := r.Header.Get("Range")
		if span != "bytes=0-0" {
			mu.Lock()
			ports[r.RemoteAddr] = true
			ranges[span] = true
			requests++
			if requests == count {
				close(ready)
			}
			mu.Unlock()
			// No response starts until all twelve data requests are in flight.
			select {
			case <-ready:
			case <-ctx.Done():
				return
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeContent(w, r, "file", time.Time{}, bytes.NewReader(data))
	}))
	s.EnableHTTP2 = true
	s.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	s.StartTLS()
	defer s.Close()
	dir := t.TempDir()
	cert := filepath.Join(dir, "root.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestH1MultipartTLS$", "--", "--h1-loopback", s.URL)
	cmd.Env = []string{"HOME=" + dir, "TMPDIR=" + dir, "SSL_CERT_FILE=" + cert, "GOQUARK_H1_TRACE=1"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("worker %v: %s", err, out)
	}
	if bytes.Contains(out, []byte("private-")) || bytes.Contains(out, []byte("127.0.0.1")) {
		t.Fatal("sensitive diagnostic output")
	}
	used := make(map[string]bool)
	var reused bool
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "reused=true") {
			reused = true
		}
		var id string
		var n int
		if _, err := fmt.Sscanf(line, "gq-h1 close socket=%s body_bytes=%d", &id, &n); err == nil && n == part {
			used[id] = true
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ports) != count || len(ranges) != count || requests != count || len(used) != count || !reused {
		t.Fatalf("sockets=%d ranges=%d requests=%d trace sockets=%d reuse=%t", len(ports), len(ranges), requests, len(used), reused)
	}
	got, err := os.ReadFile(filepath.Join(dir, "result"))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("file mismatch: %v", err)
	}
	t.Logf("HTTP/1.1 over TLS: %d simultaneous ranges, %d TCP sockets, %d traced sockets, reuse=%t, %d bytes identical", len(ranges), len(ports), len(used), reused, len(got))
}
