package cluster

import (
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultReplicaCount is N=3 replicas per chunk.
	DefaultReplicaCount = 3
	// DefaultWriteQuorum is W=2 acknowledgments required for a write to succeed.
	DefaultWriteQuorum = 2
	// DefaultRequestTimeout bounds every inter-node HTTP request and repair.
	DefaultRequestTimeout = 2 * time.Second
	// DefaultMaxConcurrentRepairs caps background read-repair goroutines.
	DefaultMaxConcurrentRepairs = 8

	maxChunkReadBytes = 64 << 20 // defensive cap (64 MiB) for a single chunk body
)

var (
	ErrInvalidHash   = errors.New("cluster: invalid sha-512 hash")
	ErrNoNodes       = errors.New("cluster: no healthy storage nodes available")
	ErrQuorumNotMet  = errors.New("cluster: write quorum not met")
	ErrChunkNotFound = errors.New("cluster: chunk not found on any replica")
	ErrHashMismatch  = errors.New("cluster: chunk sha-512 mismatch")
)

var validSHA512Re = regexp.MustCompile(`^[0-9a-f]{128}$`)

// Ring is the minimal interface satisfied by *ring.HashRing.
type Ring interface {
	AddNode(nodeAddr string)
	RemoveNode(nodeAddr string)
	GetNodes(key string, replicaCount int) []string
	Nodes() []string
}

// ReplicatorConfig tunes replication, timeouts, and observability.
type ReplicatorConfig struct {
	ReplicaCount int
	WriteQuorum  int
	Timeout      time.Duration
	MaxRepairs   int
	Logger       *slog.Logger
	// UsePlainHTTP disables HTTPS when testing without TLS (never set in prod).
	UsePlainHTTP bool
	// TLSConfig is used by the shared pooled http.Transport for PQ-mTLS.
	TLSConfig *tls.Config
}

// Replicator fans out content-addressed chunk PUTs and fallback GETs across
// storage nodes over a single pooled PQ-mTLS http.Client.
type Replicator struct {
	ring         Ring
	client       *http.Client
	transport    *http.Transport
	replicaCount int
	writeQuorum  int
	timeout      time.Duration
	scheme       string
	repairSem    chan struct{}
	logger       *slog.Logger

	tlsLogged atomic.Bool
	wg        sync.WaitGroup
}

// NewReplicator builds a Replicator with a single shared http.Client and tuned
// http.Transport matching BLUEPRINT.md Section 4 Rule 1.
func NewReplicator(r Ring, cfg ReplicatorConfig) *Replicator {
	if cfg.ReplicaCount <= 0 {
		cfg.ReplicaCount = DefaultReplicaCount
	}
	if cfg.WriteQuorum <= 0 {
		cfg.WriteQuorum = DefaultWriteQuorum
	}
	if cfg.WriteQuorum > cfg.ReplicaCount {
		cfg.WriteQuorum = cfg.ReplicaCount
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultRequestTimeout
	}
	if cfg.MaxRepairs <= 0 {
		cfg.MaxRepairs = DefaultMaxConcurrentRepairs
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	scheme := "https"
	if cfg.UsePlainHTTP {
		scheme = "http"
	}

	transport := &http.Transport{
		TLSClientConfig:     cfg.TLSConfig,
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
		ForceAttemptHTTP2:   true,
	}

	client := &http.Client{
		Transport: transport,
	}

	return &Replicator{
		ring:         r,
		client:       client,
		transport:    transport,
		replicaCount: cfg.ReplicaCount,
		writeQuorum:  cfg.WriteQuorum,
		timeout:      cfg.Timeout,
		scheme:       scheme,
		repairSem:    make(chan struct{}, cfg.MaxRepairs),
		logger:       cfg.Logger,
	}
}

// Client returns the shared pooled *http.Client so health checks reuse the
// exact same PQ-TLS connection pool.
func (rep *Replicator) Client() *http.Client {
	return rep.client
}

// Scheme returns "https" (or "http" if UsePlainHTTP was set in tests).
func (rep *Replicator) Scheme() string {
	return rep.scheme
}

// CloseIdleConnections releases idle pooled connections on shutdown.
func (rep *Replicator) CloseIdleConnections() {
	rep.transport.CloseIdleConnections()
}

// WaitRepairs blocks until all in-flight opportunistic read-repair goroutines finish.
func (rep *Replicator) WaitRepairs() {
	rep.wg.Wait()
}

// NodeURL normalizes a node address (host:port or full URL) with scheme and path.
func (rep *Replicator) NodeURL(nodeAddr, path string) string {
	addr := strings.TrimRight(nodeAddr, "/")
	if !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
		addr = rep.scheme + "://" + addr
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return addr + path
}

// PutChunk replicates a SHA-512-addressed chunk to N replicas in parallel and
// returns nil once W replicas acknowledge (200 OK or 201 Created).
// Every spawned goroutine writes to a buffered channel and exits on completion
// or timeout so zero goroutines leak after early quorum return.
func (rep *Replicator) PutChunk(ctx context.Context, hash string, data []byte) error {
	if !validSHA512Re.MatchString(hash) {
		return ErrInvalidHash
	}

	nodes := rep.ring.GetNodes(hash, rep.replicaCount)
	if len(nodes) == 0 {
		return ErrNoNodes
	}
	if len(nodes) < rep.writeQuorum {
		return fmt.Errorf("%w: have %d healthy nodes, need quorum %d", ErrQuorumNotMet, len(nodes), rep.writeQuorum)
	}

	reqCtx, cancel := context.WithTimeout(ctx, rep.timeout)
	defer cancel()

	// Buffered channel sized to len(nodes) guarantees worker goroutines never
	// block even after PutChunk returns early on quorum success or failure.
	errCh := make(chan error, len(nodes))

	for _, node := range nodes {
		go func(nodeAddr string) {
			errCh <- rep.putToNode(reqCtx, nodeAddr, hash, data, false)
		}(node)
	}

	var (
		successes int
		failures  int
		lastErr   error
	)

	for i := 0; i < len(nodes); i++ {
		err := <-errCh
		if err == nil {
			successes++
			if successes >= rep.writeQuorum {
				return nil
			}
			continue
		}
		failures++
		lastErr = err
		remaining := len(nodes) - (successes + failures)
		if successes+remaining < rep.writeQuorum {
			return fmt.Errorf("%w: %d/%d succeeded (need %d): %v", ErrQuorumNotMet, successes, len(nodes), rep.writeQuorum, lastErr)
		}
	}

	return fmt.Errorf("%w: %d/%d succeeded (need %d): %v", ErrQuorumNotMet, successes, len(nodes), rep.writeQuorum, lastErr)
}

func (rep *Replicator) putToNode(ctx context.Context, nodeAddr, hash string, data []byte, repair bool) error {
	path := "/chunks/" + hash
	if repair {
		path += "?repair=1"
	}
	url := rep.NodeURL(nodeAddr, path)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(data))
	req.Header.Set("Content-Type", "application/octet-stream")

	resp, err := rep.client.Do(req)
	if err != nil {
		return fmt.Errorf("put %s: %w", nodeAddr, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	rep.logTLSStateOnce(nodeAddr, resp.TLS)

	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated:
		return nil
	case http.StatusInsufficientStorage:
		return fmt.Errorf("put %s: 507 insufficient storage", nodeAddr)
	default:
		return fmt.Errorf("put %s: unexpected status %d", nodeAddr, resp.StatusCode)
	}
}

// GetChunk fetches a chunk from the primary replica and transparently falls back
// to secondary replicas on transport error, 404, or SHA-512 mismatch.
// When the primary fails with 404 or SHA-512 mismatch and a fallback succeeds,
// a bounded opportunistic read-repair PUT is triggered against the primary.
func (rep *Replicator) GetChunk(ctx context.Context, hash string) ([]byte, error) {
	if !validSHA512Re.MatchString(hash) {
		return nil, ErrInvalidHash
	}

	nodes := rep.ring.GetNodes(hash, rep.replicaCount)
	if len(nodes) == 0 {
		return nil, ErrNoNodes
	}

	var (
		primaryNeedsRepair bool
		primaryReason      string
		primaryAddr        = nodes[0]
		lastErr            error
		foundMismatch      bool
	)

	for idx, nodeAddr := range nodes {
		data, statusCode, err := rep.getFromNode(ctx, nodeAddr, hash)
		if err == nil {
			if idx > 0 && primaryNeedsRepair {
				rep.triggerReadRepair(primaryAddr, hash, data, primaryReason)
			}
			return data, nil
		}

		lastErr = err
		if errors.Is(err, ErrHashMismatch) {
			foundMismatch = true
			if idx == 0 {
				primaryNeedsRepair = true
				primaryReason = "sha512_mismatch"
			}
			rep.logger.Warn("chunk hash mismatch detected",
				"node", nodeAddr,
				"chunk", hash[:16],
				"attempt", idx,
			)
		} else if statusCode == http.StatusNotFound {
			if idx == 0 {
				primaryNeedsRepair = true
				primaryReason = "not_found"
			}
		}
	}

	if foundMismatch {
		return nil, fmt.Errorf("%w: %v", ErrHashMismatch, lastErr)
	}
	return nil, fmt.Errorf("%w: %v", ErrChunkNotFound, lastErr)
}

func (rep *Replicator) getFromNode(ctx context.Context, nodeAddr, hash string) ([]byte, int, error) {
	reqCtx, cancel := context.WithTimeout(ctx, rep.timeout)
	defer cancel()

	url := rep.NodeURL(nodeAddr, "/chunks/"+hash)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}

	resp, err := rep.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("get %s: %w", nodeAddr, err)
	}
	defer resp.Body.Close()

	rep.logTLSStateOnce(nodeAddr, resp.TLS)

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, resp.StatusCode, fmt.Errorf("get %s: status %d", nodeAddr, resp.StatusCode)
	}

	limited := io.LimitReader(resp.Body, maxChunkReadBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("read %s: %w", nodeAddr, err)
	}
	if len(data) > maxChunkReadBytes {
		return nil, resp.StatusCode, fmt.Errorf("read %s: chunk exceeds max size %d", nodeAddr, maxChunkReadBytes)
	}

	sum := sha512.Sum512(data)
	actual := hex.EncodeToString(sum[:])
	if actual != hash {
		return nil, resp.StatusCode, fmt.Errorf("%w: node=%s expected=%s actual=%s", ErrHashMismatch, nodeAddr, hash[:16], actual[:16])
	}

	return data, resp.StatusCode, nil
}

// triggerReadRepair dispatches a non-blocking, semaphore-bounded repair PUT
// with a 2-second timeout. Drops the repair if all 8 slots are occupied so
// degraded nodes can never exhaust coordinator memory or goroutines.
func (rep *Replicator) triggerReadRepair(targetAddr, hash string, data []byte, reason string) {
	select {
	case rep.repairSem <- struct{}{}:
	default:
		rep.logger.Warn("read repair dropped: semaphore saturated",
			"target", targetAddr,
			"chunk", hash[:16],
			"reason", reason,
		)
		return
	}

	// Copy data so callers reusing buffers cannot race with async repair.
	payload := make([]byte, len(data))
	copy(payload, data)

	rep.wg.Add(1)
	go func() {
		defer rep.wg.Done()
		defer func() { <-rep.repairSem }()

		ctx, cancel := context.WithTimeout(context.Background(), rep.timeout)
		defer cancel()

		err := rep.putToNode(ctx, targetAddr, hash, payload, true)
		if err != nil {
			rep.logger.Warn("read repair failed",
				"target", targetAddr,
				"chunk", hash[:16],
				"reason", reason,
				"error", err,
			)
			return
		}
		rep.logger.Info("read repair succeeded",
			"target", targetAddr,
			"chunk", hash[:16],
			"reason", reason,
		)
	}()
}

func (rep *Replicator) logTLSStateOnce(nodeAddr string, cs *tls.ConnectionState) {
	if cs == nil || !rep.tlsLogged.CompareAndSwap(false, true) {
		return
	}
	rep.logger.Info("established inter-node PQ-TLS session",
		"node", nodeAddr,
		"tls_version", tls.VersionName(cs.Version),
		"cipher_suite", tls.CipherSuiteName(cs.CipherSuite),
		"curve_id", cs.CurveID.String(),
		"negotiated_protocol", cs.NegotiatedProtocol,
	)
}
