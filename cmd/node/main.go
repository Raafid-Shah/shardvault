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
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Raafid-Shah/shardvault/internal/crypto"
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

	addr := flag.String("addr", envOrDefault("LISTEN_ADDR", defaultAddr), "HTTP listen address")
	dataDir := flag.String("data-dir", envOrDefault("DATA_DIR", defaultDataDir), "base directory for chunk storage")
	tlsCA := flag.String("tls-ca", envOrDefault("CA_CERT", ""), "path to CA certificate for mTLS")
	tlsCert := flag.String("tls-cert", envOrDefault("SERVER_CERT", ""), "path to node TLS certificate for mTLS")
	tlsKey := flag.String("tls-key", envOrDefault("SERVER_KEY", ""), "path to node TLS private key for mTLS")
	flag.Parse()

	store, err := storage.NewDiskStore(*dataDir)
	if err != nil {
		logger.Error("failed to initialize disk store", "data_dir", *dataDir, "err", err)
		os.Exit(1)
	}

	mux := newMux(store, logger)

	var tlsConfig *tls.Config
	hasAnyTLS := *tlsCA != "" || *tlsCert != "" || *tlsKey != ""
	hasAllTLS := *tlsCA != "" && *tlsCert != "" && *tlsKey != ""
	if hasAnyTLS && !hasAllTLS {
		logger.Error("incomplete mTLS configuration: tls-ca, tls-cert, and tls-key must all be set",
			"tls_ca", *tlsCA,
			"tls_cert", *tlsCert,
			"tls_key", *tlsKey,
		)
		os.Exit(1)
	}
	if hasAllTLS {
		var err error
		tlsConfig, err = crypto.NewServerTLSConfig(*tlsCA, *tlsCert, *tlsKey)
		if err != nil {
			logger.Error("failed to initialize PQ-mTLS config", "error", err)
			os.Exit(1)
		}
	}

	server := &http.Server{
		Addr:              *addr,
		Handler:           logTLSHandshakeOnce(mux, logger),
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

func logTLSHandshakeOnce(next http.Handler, logger *slog.Logger) http.Handler {
	var logged atomic.Bool
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && logged.CompareAndSwap(false, true) {
			logger.Info("accepted inter-node PQ-TLS session",
				"tls_version", tls.VersionName(r.TLS.Version),
				"cipher_suite", tls.CipherSuiteName(r.TLS.CipherSuite),
				"curve_id", r.TLS.CurveID.String(),
				"negotiated_protocol", r.TLS.NegotiatedProtocol,
			)
		}
		next.ServeHTTP(w, r)
	})
}

func handlePutChunk(store *storage.DiskStore, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hash := r.PathValue("sha512")
		repair := r.URL.Query().Get("repair") == "1"

		if !repair {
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
		}

		var err error
		if repair {
			err = store.PutRepair(r.Context(), hash, r.Body)
		} else {
			err = store.Put(r.Context(), hash, r.Body)
		}
		if err != nil {
			writeStorageError(w, logger, "put_chunk", hash, err)
			return
		}

		status := "created"
		if repair {
			status = "repaired"
		}
		writeJSON(w, http.StatusCreated, map[string]string{"status": status, "hash": hash})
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
