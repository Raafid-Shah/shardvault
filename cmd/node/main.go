package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Raafid-Shah/shardvault/internal/storage"
)

const (
	defaultAddr        = ":8443"
	defaultDataDir     = "./data"
	readHeaderTimeout  = 10 * time.Second
	idleTimeout        = 90 * time.Second
	shutdownTimeout    = 10 * time.Second
	maxDedupDrainBytes = 2 << 20 // 2 MiB keeps HTTP/1.1 keep-alive intact on duplicate 1 MB chunks
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	addr := flag.String("addr", envOrDefault("SHARDVAULT_ADDR", defaultAddr), "HTTP listen address")
	dataDir := flag.String("data-dir", envOrDefault("SHARDVAULT_DATA_DIR", defaultDataDir), "base directory for chunk storage")
	tlsCA := flag.String("tls-ca", envOrDefault("SHARDVAULT_TLS_CA", ""), "path to CA certificate for mTLS (wired by Integrator)")
	tlsCert := flag.String("tls-cert", envOrDefault("SHARDVAULT_TLS_CERT", ""), "path to node TLS certificate for mTLS (wired by Integrator)")
	tlsKey := flag.String("tls-key", envOrDefault("SHARDVAULT_TLS_KEY", ""), "path to node TLS private key for mTLS (wired by Integrator)")
	flag.Parse()

	store, err := storage.NewDiskStore(*dataDir)
	if err != nil {
		logger.Error("failed to initialize disk store", "data_dir", *dataDir, "err", err)
		os.Exit(1)
	}

	mux := newMux(store, logger)

	// TODO(integrator): After merging internal/crypto, wire hybrid PQ-mTLS here:
	//   tlsConfig, err := crypto.NewServerTLSConfig(*tlsCA, *tlsCert, *tlsKey)
	//   if err != nil { ... }
	//   Assign server.TLSConfig = tlsConfig, log negotiated TLS version/curve
	//   (e.g., via tls.CurveID / ConnState after handshake), and call
	//   server.ListenAndServeTLS("", "") instead of server.ListenAndServe().
	var tlsConfig *tls.Config
	if *tlsCA != "" || *tlsCert != "" || *tlsKey != "" {
		logger.Warn("mTLS flags provided before internal/crypto integration; starting without TLS",
			"tls_ca", *tlsCA, "tls_cert", *tlsCert, "tls_key", *tlsKey)
	}

	server := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelError),
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("storage node starting", "addr", *addr, "data_dir", *dataDir, "tls_enabled", server.TLSConfig != nil)
		var serveErr error
		if server.TLSConfig != nil {
			serveErr = server.ListenAndServeTLS("", "")
		} else {
			serveErr = server.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			logger.Error("storage node server error", "err", err)
			os.Exit(1)
		}
	case <-ctx.Done():
		logger.Info("shutdown signal received", "signal", ctx.Err())
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "err", err)
			os.Exit(1)
		}
		if err := <-errCh; err != nil {
			logger.Error("storage node server exited with error", "err", err)
			os.Exit(1)
		}
		logger.Info("storage node stopped cleanly")
	}
}

func newMux(store *storage.DiskStore, logger *slog.Logger) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /chunks/{sha512}", handlePutChunk(store, logger))
	mux.HandleFunc("GET /chunks/{sha512}", handleGetChunk(store, logger))
	mux.HandleFunc("GET /health", handleHealth())
	return mux
}

func handlePutChunk(store *storage.DiskStore, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hash := r.PathValue("sha512")

		existed, err := store.Exists(hash)
		if err != nil {
			writeStorageError(w, logger, "put_chunk_exists", hash, err)
			return
		}
		if existed {
			// Short-circuit disk write on dedup; drain bounded bytes to preserve keep-alive connections.
			_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, maxDedupDrainBytes))
			writeJSON(w, http.StatusOK, map[string]string{"status": "exists", "hash": hash})
			return
		}

		if err := store.Put(r.Context(), hash, r.Body); err != nil {
			writeStorageError(w, logger, "put_chunk", hash, err)
			return
		}

		writeJSON(w, http.StatusCreated, map[string]string{"status": "created", "hash": hash})
	}
}

func handleGetChunk(store *storage.DiskStore, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hash := r.PathValue("sha512")

		rc, err := store.Get(r.Context(), hash)
		if err != nil {
			writeStorageError(w, logger, "get_chunk", hash, err)
			return
		}
		defer rc.Close()

		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		if _, err := io.Copy(w, rc); err != nil {
			logger.Warn("failed streaming chunk to client", "hash", hash, "err", err)
		}
	}
}

func handleHealth() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}
}

func writeStorageError(w http.ResponseWriter, logger *slog.Logger, op, hash string, err error) {
	switch {
	case errors.Is(err, storage.ErrInvalidHash):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid sha-512 hash"})
	case errors.Is(err, storage.ErrHashMismatch):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "sha-512 digest mismatch"})
	case errors.Is(err, storage.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "chunk not found"})
	case errors.Is(err, storage.ErrNoSpace):
		logger.Error("disk full while storing chunk", "op", op, "hash", hash, "err", err)
		writeJSON(w, http.StatusInsufficientStorage, map[string]string{"error": "insufficient storage"})
	default:
		logger.Error("unexpected storage error", "op", op, "hash", hash, "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal storage error"})
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
