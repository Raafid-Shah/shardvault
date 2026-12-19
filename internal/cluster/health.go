package cluster

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultHealthInterval     = 2 * time.Second
	DefaultFailureThreshold   = 3
	DefaultHealthProbeTimeout = 1500 * time.Millisecond
)

// HealthConfig configures the background node health monitor.
type HealthConfig struct {
	Interval         time.Duration
	FailureThreshold int
	ProbeTimeout     time.Duration
	Logger           *slog.Logger
}

// NodeStatus reports the health state of a single storage node for /cluster/status.
type NodeStatus struct {
	Address             string `json:"address"`
	Live                bool   `json:"live"`
	Probed              bool   `json:"probed"`
	ConsecutiveFailures int    `json:"consecutive_failures"`
	LastChecked         int64  `json:"last_checked,omitempty"`
	LastError           string `json:"last_error,omitempty"`
}

// ClusterStatus is returned by GET /cluster/status on the coordinator admin port.
type ClusterStatus struct {
	LiveNodes    []string     `json:"live_nodes"`
	EvictedNodes []string     `json:"evicted_nodes"`
	Nodes        []NodeStatus `json:"nodes"`
}

type nodeState struct {
	live                bool
	probed              bool
	consecutiveFailures int
	lastChecked         int64
	lastError           string
}

// HealthMonitor polls /health on every configured storage node over the shared
// pooled PQ-TLS client, evicting nodes from the ring after consecutive failures
// and re-admitting them automatically if they recover.
type HealthMonitor struct {
	ring      Ring
	client    *http.Client
	scheme    string
	interval  time.Duration
	threshold int
	timeout   time.Duration
	logger    *slog.Logger

	mu        sync.RWMutex
	allNodes  []string
	states    map[string]*nodeState
	tlsLogged atomic.Bool
}

// NewHealthMonitor creates a HealthMonitor tracking allNodes. It assumes every
// listed node starts live in the ring.
func NewHealthMonitor(r Ring, client *http.Client, scheme string, allNodes []string, cfg HealthConfig) *HealthMonitor {
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultHealthInterval
	}
	if cfg.FailureThreshold <= 0 {
		cfg.FailureThreshold = DefaultFailureThreshold
	}
	if cfg.ProbeTimeout <= 0 {
		cfg.ProbeTimeout = DefaultHealthProbeTimeout
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if scheme == "" {
		scheme = "https"
	}

	nodesCopy := make([]string, len(allNodes))
	copy(nodesCopy, allNodes)
	sort.Strings(nodesCopy)

	states := make(map[string]*nodeState, len(nodesCopy))
	for _, addr := range nodesCopy {
		states[addr] = &nodeState{live: true}
	}

	return &HealthMonitor{
		ring:      r,
		client:    client,
		scheme:    scheme,
		interval:  cfg.Interval,
		threshold: cfg.FailureThreshold,
		timeout:   cfg.ProbeTimeout,
		logger:    cfg.Logger,
		allNodes:  nodesCopy,
		states:    states,
	}
}

// Start runs an immediate health probe and then polls on hm.interval until ctx is canceled.
func (hm *HealthMonitor) Start(ctx context.Context) {
	hm.ProbeAll(ctx)

	ticker := time.NewTicker(hm.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			hm.ProbeAll(ctx)
		}
	}
}

// ProbeAll checks every known node concurrently and updates ring membership.
func (hm *HealthMonitor) ProbeAll(ctx context.Context) {
	var wg sync.WaitGroup
	for _, addr := range hm.allNodes {
		wg.Add(1)
		go func(nodeAddr string) {
			defer wg.Done()
			err := hm.probeNode(ctx, nodeAddr)
			hm.recordResult(nodeAddr, err)
		}(addr)
	}
	wg.Wait()
}

func (hm *HealthMonitor) probeNode(ctx context.Context, nodeAddr string) error {
	probeCtx, cancel := context.WithTimeout(ctx, hm.timeout)
	defer cancel()

	url := nodeAddr
	if len(url) < 7 || (url[:7] != "http://" && (len(url) < 8 || url[:8] != "https://")) {
		url = hm.scheme + "://" + url
	}
	url += "/health"

	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}

	resp, err := hm.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	if resp.TLS != nil && hm.tlsLogged.CompareAndSwap(false, true) {
		hm.logger.Info("health probe PQ-TLS handshake",
			"node", nodeAddr,
			"tls_version", tls.VersionName(resp.TLS.Version),
			"curve_id", resp.TLS.CurveID.String(),
		)
	}

	if resp.StatusCode != http.StatusOK {
		return httpError{status: resp.StatusCode}
	}
	return nil
}

type httpError struct{ status int }

func (e httpError) Error() string {
	return "health check returned status " + http.StatusText(e.status)
}

func (hm *HealthMonitor) recordResult(nodeAddr string, err error) {
	now := time.Now().Unix()

	hm.mu.Lock()
	st := hm.states[nodeAddr]
	st.lastChecked = now
	st.probed = true

	if err == nil {
		wasDead := !st.live
		st.consecutiveFailures = 0
		st.lastError = ""
		st.live = true
		hm.mu.Unlock()

		if wasDead {
			hm.ring.AddNode(nodeAddr)
			hm.logger.Info("node recovered and re-added to ring",
				"node", nodeAddr,
			)
		}
		return
	}

	st.consecutiveFailures++
	st.lastError = err.Error()
	shouldEvict := st.live && st.consecutiveFailures >= hm.threshold
	failures := st.consecutiveFailures
	if shouldEvict {
		st.live = false
	}
	hm.mu.Unlock()

	if shouldEvict {
		hm.ring.RemoveNode(nodeAddr)
		hm.logger.Warn("node evicted from ring",
			"node", nodeAddr,
			"consecutive_failures", failures,
			"error", err.Error(),
		)
	}
}

// Status returns a snapshot of live and evicted nodes for GET /cluster/status.
func (hm *HealthMonitor) Status() ClusterStatus {
	hm.mu.RLock()
	defer hm.mu.RUnlock()

	out := ClusterStatus{
		LiveNodes:    make([]string, 0, len(hm.allNodes)),
		EvictedNodes: make([]string, 0),
		Nodes:        make([]NodeStatus, 0, len(hm.allNodes)),
	}
	for _, addr := range hm.allNodes {
		st := hm.states[addr]
		if st.live {
			out.LiveNodes = append(out.LiveNodes, addr)
		} else {
			out.EvictedNodes = append(out.EvictedNodes, addr)
		}
		out.Nodes = append(out.Nodes, NodeStatus{
			Address:             addr,
			Live:                st.live,
			Probed:              st.probed,
			ConsecutiveFailures: st.consecutiveFailures,
			LastChecked:         st.lastChecked,
			LastError:           st.lastError,
		})
	}
	return out
}
