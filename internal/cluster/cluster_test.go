package cluster

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeRing struct {
	mu    sync.RWMutex
	nodes []string
}

func newFakeRing(nodes ...string) *fakeRing {
	cp := make([]string, len(nodes))
	copy(cp, nodes)
	return &fakeRing{nodes: cp}
}

func (f *fakeRing) AddNode(addr string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, n := range f.nodes {
		if n == addr {
			return
		}
	}
	f.nodes = append(f.nodes, addr)
}

func (f *fakeRing) RemoveNode(addr string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.nodes[:0]
	for _, n := range f.nodes {
		if n != addr {
			out = append(out, n)
		}
	}
	f.nodes = out
}

func (f *fakeRing) GetNodes(_ string, replicaCount int) []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if replicaCount > len(f.nodes) {
		replicaCount = len(f.nodes)
	}
	out := make([]string, replicaCount)
	copy(out, f.nodes[:replicaCount])
	return out
}

func (f *fakeRing) Nodes() []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]string, len(f.nodes))
	copy(out, f.nodes)
	return out
}

type mockNode struct {
	server  *httptest.Server
	mu      sync.RWMutex
	chunks  map[string][]byte
	putHook func(w http.ResponseWriter, r *http.Request, hash string, body []byte) bool
	getHook func(w http.ResponseWriter, r *http.Request, hash string) bool
	healthy atomic.Bool
}

func newMockNode(tlsCfg *tls.Config) *mockNode {
	m := &mockNode{
		chunks: make(map[string][]byte),
	}
	m.healthy.Store(true)

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if !m.healthy.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/chunks/", func(w http.ResponseWriter, r *http.Request) {
		hash := strings.TrimPrefix(r.URL.Path, "/chunks/")
		switch r.Method {
		case http.MethodPut:
			body, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if m.putHook != nil && m.putHook(w, r, hash, body) {
				return
			}
			m.mu.Lock()
			_, exists := m.chunks[hash]
			m.chunks[hash] = body
			m.mu.Unlock()
			if exists {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusCreated)
		case http.MethodGet:
			if m.getHook != nil && m.getHook(w, r, hash) {
				return
			}
			m.mu.RLock()
			data, ok := m.chunks[hash]
			m.mu.RUnlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(data)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})

	if tlsCfg != nil {
		srv := httptest.NewUnstartedServer(mux)
		srv.TLS = tlsCfg
		srv.StartTLS()
		m.server = srv
	} else {
		m.server = httptest.NewServer(mux)
	}
	return m
}

func (m *mockNode) addr() string { return m.server.URL }

func (m *mockNode) close() { m.server.Close() }

func (m *mockNode) setChunk(hash string, data []byte) {
	cp := make([]byte, len(data))
	copy(cp, data)
	m.mu.Lock()
	m.chunks[hash] = cp
	m.mu.Unlock()
}

func (m *mockNode) getChunk(hash string) ([]byte, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	d, ok := m.chunks[hash]
	if !ok {
		return nil, false
	}
	cp := make([]byte, len(d))
	copy(cp, d)
	return cp, true
}

func hashBytes(data []byte) string {
	sum := sha512.Sum512(data)
	return hex.EncodeToString(sum[:])
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}

func TestPutChunkQuorumWithSlowNodeNoGoroutineLeak(t *testing.T) {
	n1 := newMockNode(nil)
	n2 := newMockNode(nil)
	n3 := newMockNode(nil)
	defer n1.close()
	defer n2.close()
	defer n3.close()

	slowDone := make(chan struct{})
	n3.putHook = func(w http.ResponseWriter, r *http.Request, _ string, _ []byte) bool {
		<-r.Context().Done()
		close(slowDone)
		return true
	}

	r := newFakeRing(n1.addr(), n2.addr(), n3.addr())
	rep := NewReplicator(r, ReplicatorConfig{
		UsePlainHTTP: true,
		Timeout:      2 * time.Second,
		Logger:       quietLogger(),
	})
	defer rep.CloseIdleConnections()

	before := runtime.NumGoroutine()
	data := []byte("shardvault-quorum-payload")
	hash := hashBytes(data)

	start := time.Now()
	if err := rep.PutChunk(context.Background(), hash, data); err != nil {
		t.Fatalf("PutChunk failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("PutChunk waited for slow 3rd node: %v", elapsed)
	}

	select {
	case <-slowDone:
	case <-time.After(1 * time.Second):
		t.Fatal("slow replica request context was not canceled after quorum success")
	}

	// Close pooled keep-alive connections so we measure leaked worker goroutines,
	// not idle HTTP/1.1 transport readLoop/writeLoop pairs.
	rep.CloseIdleConnections()
	time.Sleep(50 * time.Millisecond)
	after := runtime.NumGoroutine()
	if after > before+4 {
		t.Fatalf("possible goroutine leak: before=%d after=%d", before, after)
	}
}

func TestPutChunkQuorumFailureOnENOSPC(t *testing.T) {
	n1 := newMockNode(nil)
	n2 := newMockNode(nil)
	n3 := newMockNode(nil)
	defer n1.close()
	defer n2.close()
	defer n3.close()

	fail507 := func(w http.ResponseWriter, _ *http.Request, _ string, _ []byte) bool {
		w.WriteHeader(http.StatusInsufficientStorage)
		return true
	}
	n1.putHook = fail507
	n2.putHook = fail507

	r := newFakeRing(n1.addr(), n2.addr(), n3.addr())
	rep := NewReplicator(r, ReplicatorConfig{
		UsePlainHTTP: true,
		Timeout:      2 * time.Second,
		Logger:       quietLogger(),
	})
	defer rep.CloseIdleConnections()

	data := []byte("enospc-test")
	err := rep.PutChunk(context.Background(), hashBytes(data), data)
	if !errors.Is(err, ErrQuorumNotMet) {
		t.Fatalf("expected ErrQuorumNotMet, got %v", err)
	}
}

func TestGetChunkFallbackAndBitRotReadRepair(t *testing.T) {
	n1 := newMockNode(nil)
	n2 := newMockNode(nil)
	n3 := newMockNode(nil)
	defer n1.close()
	defer n2.close()
	defer n3.close()

	data := []byte("healthy-chunk-content-for-bitrot-healing")
	hash := hashBytes(data)

	corrupt := make([]byte, len(data))
	copy(corrupt, data)
	corrupt[0] ^= 0xFF // flip 1 byte on primary

	var repairFlagSeen atomic.Bool
	n1.putHook = func(_ http.ResponseWriter, r *http.Request, _ string, _ []byte) bool {
		if r.URL.Query().Get("repair") == "1" {
			repairFlagSeen.Store(true)
		}
		return false
	}

	n1.setChunk(hash, corrupt)
	n2.setChunk(hash, data)
	n3.setChunk(hash, data)

	r := newFakeRing(n1.addr(), n2.addr(), n3.addr())
	rep := NewReplicator(r, ReplicatorConfig{
		UsePlainHTTP: true,
		Timeout:      2 * time.Second,
		Logger:       quietLogger(),
	})
	defer rep.CloseIdleConnections()

	got, err := rep.GetChunk(context.Background(), hash)
	if err != nil {
		t.Fatalf("GetChunk failed: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("GetChunk returned wrong bytes")
	}

	rep.WaitRepairs()

	if !repairFlagSeen.Load() {
		t.Fatal("expected read-repair PUT to include repair=1 query parameter")
	}

	repaired, ok := n1.getChunk(hash)
	if !ok {
		t.Fatal("primary chunk missing after read-repair")
	}
	if !bytes.Equal(repaired, data) {
		t.Fatal("primary chunk was not healed by read-repair")
	}
}

func TestGetChunk404FallbackAndReadRepair(t *testing.T) {
	n1 := newMockNode(nil)
	n2 := newMockNode(nil)
	defer n1.close()
	defer n2.close()

	data := []byte("missing-on-primary-healed-from-secondary")
	hash := hashBytes(data)
	n2.setChunk(hash, data)

	r := newFakeRing(n1.addr(), n2.addr())
	rep := NewReplicator(r, ReplicatorConfig{
		UsePlainHTTP: true,
		Timeout:      2 * time.Second,
		Logger:       quietLogger(),
	})
	defer rep.CloseIdleConnections()

	got, err := rep.GetChunk(context.Background(), hash)
	if err != nil {
		t.Fatalf("GetChunk failed: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("unexpected chunk bytes")
	}

	rep.WaitRepairs()

	repaired, ok := n1.getChunk(hash)
	if !ok || !bytes.Equal(repaired, data) {
		t.Fatal("primary was not repaired after 404 fallback")
	}
}

func TestReadRepairSemaphoreBounded(t *testing.T) {
	n1 := newMockNode(nil)
	n2 := newMockNode(nil)
	defer n1.close()
	defer n2.close()

	var (
		active atomic.Int64
		peak   atomic.Int64
		total  atomic.Int64
	)
	gate := make(chan struct{})
	n1.putHook = func(w http.ResponseWriter, r *http.Request, _ string, _ []byte) bool {
		cur := active.Add(1)
		total.Add(1)
		for {
			prev := peak.Load()
			if cur <= prev || peak.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer active.Add(-1)
		select {
		case <-gate:
			w.WriteHeader(http.StatusCreated)
		case <-r.Context().Done():
		}
		return true
	}

	data := []byte("semaphore-test")
	hash := hashBytes(data)
	n2.setChunk(hash, data)

	r := newFakeRing(n1.addr(), n2.addr())
	rep := NewReplicator(r, ReplicatorConfig{
		UsePlainHTTP: true,
		Timeout:      2 * time.Second,
		MaxRepairs:   8,
		Logger:       quietLogger(),
	})
	defer rep.CloseIdleConnections()

	for i := 0; i < 32; i++ {
		if _, err := rep.GetChunk(context.Background(), hash); err != nil {
			t.Fatalf("GetChunk #%d failed: %v", i, err)
		}
	}

	time.Sleep(100 * time.Millisecond)
	close(gate)
	rep.WaitRepairs()

	if p := peak.Load(); p > 8 {
		t.Fatalf("repair semaphore exceeded cap 8: peak=%d", p)
	}
	if tot := total.Load(); tot == 0 || tot > 32 {
		t.Fatalf("unexpected total repair attempts: %d", tot)
	}
}

func TestHealthMonitorEvictsAndRecovers(t *testing.T) {
	n1 := newMockNode(nil)
	n2 := newMockNode(nil)
	defer n1.close()
	defer n2.close()

	r := newFakeRing(n1.addr(), n2.addr())
	hm := NewHealthMonitor(r, n1.server.Client(), "http", []string{n1.addr(), n2.addr()}, HealthConfig{
		Interval:         50 * time.Millisecond,
		FailureThreshold: 3,
		ProbeTimeout:     500 * time.Millisecond,
		Logger:           quietLogger(),
	})

	// Two failures must NOT evict.
	n2.healthy.Store(false)
	hm.ProbeAll(context.Background())
	hm.ProbeAll(context.Background())
	if len(r.Nodes()) != 2 {
		t.Fatalf("expected 2 live nodes after 2 failures, got %v", r.Nodes())
	}

	// Third consecutive failure MUST evict.
	hm.ProbeAll(context.Background())
	status := hm.Status()
	if len(status.LiveNodes) != 1 || len(status.EvictedNodes) != 1 || status.EvictedNodes[0] != n2.addr() {
		t.Fatalf("unexpected status after eviction: %+v", status)
	}

	// Recovery re-adds the node.
	n2.healthy.Store(true)
	hm.ProbeAll(context.Background())
	status = hm.Status()
	if len(status.LiveNodes) != 2 || len(status.EvictedNodes) != 0 {
		t.Fatalf("unexpected status after recovery: %+v", status)
	}
}

func TestReplicatorPQTLS13MutualAuth(t *testing.T) {
	serverTLS, clientTLS := generateTestPQMTLS(t)

	n1 := newMockNode(serverTLS)
	n2 := newMockNode(serverTLS)
	defer n1.close()
	defer n2.close()

	var seenPQ atomic.Bool
	n1.putHook = func(w http.ResponseWriter, r *http.Request, _ string, _ []byte) bool {
		if r.TLS != nil && r.TLS.Version == tls.VersionTLS13 && r.TLS.CurveID == tls.X25519MLKEM768 {
			seenPQ.Store(true)
		}
		return false
	}

	r := newFakeRing(n1.addr(), n2.addr())
	rep := NewReplicator(r, ReplicatorConfig{
		TLSConfig:    clientTLS,
		ReplicaCount: 2,
		WriteQuorum:  2,
		Timeout:      2 * time.Second,
		Logger:       quietLogger(),
	})
	defer rep.CloseIdleConnections()

	data := []byte("post-quantum-mTLS-roundtrip")
	hash := hashBytes(data)

	if err := rep.PutChunk(context.Background(), hash, data); err != nil {
		t.Fatalf("PQ-mTLS PutChunk failed: %v", err)
	}
	got, err := rep.GetChunk(context.Background(), hash)
	if err != nil {
		t.Fatalf("PQ-mTLS GetChunk failed: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("PQ-mTLS round-trip mismatch")
	}

	hm := NewHealthMonitor(r, rep.Client(), rep.Scheme(), []string{n1.addr(), n2.addr()}, HealthConfig{
		Logger: quietLogger(),
	})
	hm.ProbeAll(context.Background())
	if st := hm.Status(); len(st.LiveNodes) != 2 {
		t.Fatalf("expected 2 healthy PQ-mTLS nodes, got %+v", st)
	}
	if !seenPQ.Load() {
		t.Fatal("expected server to observe TLS 1.3 with X25519MLKEM768")
	}
}

func generateTestPQMTLS(t *testing.T) (serverTLS, clientTLS *tls.Config) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	makeCert := func(serial int64, cn string, eku x509.ExtKeyUsage) tls.Certificate {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
			DNSNames:     []string{"localhost"},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  k,
		}
	}

	serverCert := makeCert(2, "node", x509.ExtKeyUsageServerAuth)
	clientCert := makeCert(3, "coordinator", x509.ExtKeyUsageClientAuth)

	serverTLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		Certificates:     []tls.Certificate{serverCert},
		ClientCAs:        pool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
	}
	clientTLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		Certificates:     []tls.Certificate{clientCert},
		RootCAs:          pool,
	}
	return serverTLS, clientTLS
}
