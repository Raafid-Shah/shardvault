# shardvault

A fault-tolerant, quantum-safe distributed content-addressed object store written in Go.

## Overview

`shardvault` splits incoming files into 1 MB chunks addressed by their **SHA-512** digest, distributes and replicates them across worker storage nodes using consistent hashing, and survives node failures and silent bit-rot without data loss.

### Key Capabilities
- **Content-Addressed Storage:** SHA-512 chunking with atomic writes (`fsync` + `rename`), 2-level fan-out directories, and idempotent deduplication.
- **Fault Tolerance & Self-Healing:** Quorum replication ($W=2$ of $N=3$), heartbeat-based node eviction, transparent read fallback, and bounded opportunistic read-repair.
- **Post-Quantum Security:**
  - **Transport:** Mutual TLS 1.3 with hybrid post-quantum key exchange (`X25519MLKEM768`).
  - **Authenticity:** Persisted **ML-DSA-65 (FIPS 204)** manifest signatures to prevent tampering.
- **Observability & Benchmarks:** Structured `log/slog` JSON logging, dedicated `:6060` `pprof`/admin port, and Ed25519 vs. ML-DSA-65 crypto benchmarks.

## Architecture

```text
cmd/
  coordinator/   # Client API, chunking, manifest signing, heartbeats
  node/          # Storage worker daemon (mTLS + atomic disk store)
internal/
  storage/       # SHA-512 atomic disk store
  ring/          # Thread-safe consistent hashing ring (64 vnodes)
  crypto/        # Hybrid PQ-TLS config & ML-DSA-65 / Ed25519 signers
  cluster/       # Quorum replicator, read-repair, & health monitor
deploy/          # Multi-stage Dockerfiles & docker-compose.yml
tests/           # E2E failover/bit-rot chaos tests & load benchmarks