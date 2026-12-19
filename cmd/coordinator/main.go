package main

import (
	"context"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/pprof"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Raafid-Shah/shardvault/internal/cluster"
	"github.com/Raafid-Shah/shardvault/internal/crypto"
	"github.com/Raafid-Shah/shardvault/internal/ring"
)

const (
	chunkSize = 1 << 20 // 1 MiB
)

var validObjectIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

type coordinator struct {
	replicator   *cluster.Replicator
	health       *cluster.HealthMonitor
	signer       crypto.Signer
	manifestDir  string
	chunkBufPool sync.Pool
	logger       *slog.Logger
}

func newCoordinator(rep *cluster.Replicator, hm *cluster.HealthMonitor, signer crypto.Signer, manifestDir string, logger *slog.Logger) *coordinator {
	return &coordinator{
		replicator:  rep,
		health:      hm,
		signer:      signer,
		manifestDir: manifestDir,
		chunkBufPool: sync.Pool{
			New: func() any {
				buf := make([]byte, chunkSize)
				return &buf
			},
		},
		logger: logger,
	}
}

func (c *coordinator) clientHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", c.handleHealth)
	mux.HandleFunc("POST /objects", c.handlePutObject)
	mux.HandleFunc("GET /objects/{id}", c.handleGetObject)
	return mux
}

func (c *coordinator) adminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /cluster/status", c.handleClusterStatus)
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	return mux
}

func (c *coordinator) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (c *coordinator) handleClusterStatus(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(c.health.Status()); err != nil {
		c.logger.Error("failed encoding cluster status", "error", err)
	}
}

func (c *coordinator) handlePutObject(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	bufPtr := c.chunkBufPool.Get().(*[]byte)
	defer c.chunkBufPool.Put(bufPtr)
	buf := *bufPtr

	var (
		chunks    []string
		totalSize int64
	)

	for {
		n, err := io.ReadFull(r.Body, buf)
		if n > 0 {
			sum := sha512.Sum512(buf[:n])
			chunkHash := hex.EncodeToString(sum[:])

			if repErr := c.replicator.PutChunk(r.Context(), chunkHash, buf[:n]); repErr != nil {
				c.logger.Error("failed replicating chunk",
					"chunk", chunkHash[:16],
					"error", repErr,
				)
				http.Error(w, "failed to store object chunk", http.StatusBadGateway)
				return
			}

			chunks = append(chunks, chunkHash)
			totalSize += int64(n)
		}

		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			c.logger.Error("failed reading upload stream", "error", err)
			http.Error(w, "failed reading upload body", http.StatusBadRequest)
			return
		}
	}

	objectID, err := randomObjectID()
	if err != nil {
		c.logger.Error("failed generating object id", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	manifest := crypto.Manifest{
		ObjectID:  objectID,
		ChunkSize: chunkSize,
		TotalSize: totalSize,
		Chunks:    chunks,
		CreatedAt: time.Now().Unix(),
	}

	if err := manifest.Sign(c.signer); err != nil {
		c.logger.Error("failed signing manifest", "object_id", objectID, "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	if err := c.writeManifestAtomic(manifest); err != nil {
		c.logger.Error("failed persisting manifest", "object_id", objectID, "error", err)
		http.Error(w, "failed to persist manifest", http.StatusInternalServerError)
		return
	}

	c.logger.Info("stored object",
		"object_id", objectID,
		"chunks", len(chunks),
		"total_size", totalSize,
		"algorithm", manifest.Algorithm,
		"key_id", manifest.KeyID,
	)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]string{"object_id": objectID})
}

func (c *coordinator) handleGetObject(w http.ResponseWriter, r *http.Request) {
	objectID := r.PathValue("id")
	if !validObjectIDRe.MatchString(objectID) {
		http.Error(w, "invalid object id", http.StatusBadRequest)
		return
	}

	manifestPath := filepath.Join(c.manifestDir, objectID+".json")
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			http.Error(w, "object not found", http.StatusNotFound)
			return
		}
		c.logger.Error("failed reading manifest", "object_id", objectID, "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	var manifest crypto.Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		c.logger.Warn("manifest integrity failure: invalid manifest encoding",
			"object_id", objectID,
			"error", err,
		)
		http.Error(w, "manifest signature verification failed", http.StatusConflict)
		return
	}

	if !manifest.Verify(c.signer) {
		c.logger.Warn("manifest signature verification failed",
			"object_id", objectID,
			"key_id", manifest.KeyID,
			"algorithm", manifest.Algorithm,
		)
		http.Error(w, "manifest signature verification failed", http.StatusConflict)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(manifest.TotalSize, 10))
	w.WriteHeader(http.StatusOK)

	for _, chunkHash := range manifest.Chunks {
		data, err := c.replicator.GetChunk(r.Context(), chunkHash)
		if err != nil {
			c.logger.Error("failed fetching chunk during object download",
				"object_id", objectID,
				"chunk", chunkHash,
				"error", err,
			)
			return
		}
		if _, err := w.Write(data); err != nil {
			return
		}
	}
}

func (c *coordinator) writeManifestAtomic(m crypto.Manifest) error {
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(c.manifestDir, m.ObjectID+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}

	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	finalPath := filepath.Join(c.manifestDir, m.ObjectID+".json")
	if err := os.Rename(tmpName, finalPath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func randomObjectID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func intEnvOrDefault(key string, def int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func durationEnvOrDefault(key string, def time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return def
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	listenAddr := envOrDefault("LISTEN_ADDR", ":8080")
	adminAddr := envOrDefault("ADMIN_ADDR", ":6060")
	dataDir := envOrDefault("DATA_DIR", "/data")
	keyDir := envOrDefault("KEY_DIR", filepath.Join(dataDir, "keys"))
	manifestDir := filepath.Join(dataDir, "manifests")
	caCert := envOrDefault("CA_CERT", "/certs/ca.crt")
	clientCert := envOrDefault("CLIENT_CERT", "/certs/coordinator.crt")
	clientKey := envOrDefault("CLIENT_KEY", "/certs/coordinator.key")
	vnodes := intEnvOrDefault("VNODES", 64)
	replicaCount := intEnvOrDefault("REPLICA_COUNT", cluster.DefaultReplicaCount)
	writeQuorum := intEnvOrDefault("WRITE_QUORUM", cluster.DefaultWriteQuorum)
	healthInterval := durationEnvOrDefault("HEALTH_INTERVAL", cluster.DefaultHealthInterval)
	healthFailures := intEnvOrDefault("HEALTH_FAILURES", cluster.DefaultFailureThreshold)

	rawNodes := envOrDefault("NODES", "node-1:8443,node-2:8443,node-3:8443")
	var nodeAddrs []string
	for _, n := range strings.Split(rawNodes, ",") {
		n = strings.TrimSpace(n)
		if n != "" {
			nodeAddrs = append(nodeAddrs, n)
		}
	}
	if len(nodeAddrs) == 0 {
		logger.Error("no storage nodes configured in NODES")
		os.Exit(1)
	}

	if err := os.MkdirAll(manifestDir, 0o755); err != nil {
		logger.Error("failed creating manifest directory", "dir", manifestDir, "error", err)
		os.Exit(1)
	}
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		logger.Error("failed creating key directory", "dir", keyDir, "error", err)
		os.Exit(1)
	}

	signer, err := crypto.LoadOrGenerateMLDSA65(keyDir)
	if err != nil {
		logger.Error("failed loading ML-DSA-65 signer", "key_dir", keyDir, "error", err)
		os.Exit(1)
	}

	tlsCfg, err := crypto.NewClientTLSConfig(caCert, clientCert, clientKey)
	if err != nil {
		logger.Error("failed loading PQ-mTLS client config", "error", err)
		os.Exit(1)
	}

	hashRing := ring.New(vnodes)
	for _, addr := range nodeAddrs {
		hashRing.AddNode(addr)
	}

	rep := cluster.NewReplicator(hashRing, cluster.ReplicatorConfig{
		TLSConfig:    tlsCfg,
		ReplicaCount: replicaCount,
		WriteQuorum:  writeQuorum,
		Timeout:      cluster.DefaultRequestTimeout,
		MaxRepairs:   cluster.DefaultMaxConcurrentRepairs,
		Logger:       logger,
	})

	hm := cluster.NewHealthMonitor(hashRing, rep.Client(), rep.Scheme(), nodeAddrs, cluster.HealthConfig{
		Interval:         healthInterval,
		FailureThreshold: healthFailures,
		Logger:           logger,
	})

	coord := newCoordinator(rep, hm, signer, manifestDir, logger)

	apiSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           coord.clientHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	adminSrv := &http.Server{
		Addr:              adminAddr,
		Handler:           coord.adminHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go hm.Start(ctx)

	errCh := make(chan error, 2)
	go func() {
		logger.Info("coordinator client API starting",
			"addr", listenAddr,
			"nodes", nodeAddrs,
			"replica_count", replicaCount,
			"write_quorum", writeQuorum,
			"algorithm", signer.Algorithm(),
			"key_id", signer.KeyID(),
			"tls_curve_policy", "X25519MLKEM768",
		)
		if err := apiSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("client api: %w", err)
		}
	}()
	go func() {
		logger.Info("coordinator admin/pprof API starting", "addr", adminAddr)
		if err := adminSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("admin api: %w", err)
		}
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received, draining requests")
	case err := <-errCh:
		logger.Error("server error", "error", err)
		stop()
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := apiSrv.Shutdown(shutdownCtx); err != nil {
		logger.Error("client api shutdown error", "error", err)
	}
	if err := adminSrv.Shutdown(shutdownCtx); err != nil {
		logger.Error("admin api shutdown error", "error", err)
	}

	rep.WaitRepairs()
	rep.CloseIdleConnections()
	logger.Info("coordinator stopped cleanly")
}
