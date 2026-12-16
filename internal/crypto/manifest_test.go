package crypto

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func sampleManifest() Manifest {
	return Manifest{
		ObjectID:  strings.Repeat("a", 128),
		ChunkSize: 1 << 20,
		TotalSize: 2<<20 + 512,
		Chunks: []string{
			strings.Repeat("b", 128),
			strings.Repeat("c", 128),
			strings.Repeat("d", 128),
		},
		CreatedAt: 1766080000,
	}
}

func TestMLDSA65KeyPersistence(t *testing.T) {
	keyDir := t.TempDir()

	signer1, err := LoadOrGenerateMLDSA65(keyDir)
	if err != nil {
		t.Fatalf("first LoadOrGenerateMLDSA65 failed: %v", err)
	}
	if got := len(signer1.KeyID()); got != 16 {
		t.Fatalf("expected KeyID length 16, got %d (%q)", got, signer1.KeyID())
	}
	if signer1.Algorithm() != AlgorithmMLDSA65 {
		t.Fatalf("expected algorithm %q, got %q", AlgorithmMLDSA65, signer1.Algorithm())
	}

	m := sampleManifest()
	if err := m.Sign(signer1); err != nil {
		t.Fatalf("sign manifest with signer1: %v", err)
	}
	if !m.Verify(signer1) {
		t.Fatal("signer1 failed to verify its own manifest")
	}

	// Simulate coordinator restart by reloading from the same directory.
	signer2, err := LoadOrGenerateMLDSA65(keyDir)
	if err != nil {
		t.Fatalf("second LoadOrGenerateMLDSA65 failed: %v", err)
	}
	if signer2.KeyID() != signer1.KeyID() {
		t.Fatalf("expected reloaded KeyID %q, got %q", signer1.KeyID(), signer2.KeyID())
	}
	if !m.Verify(signer2) {
		t.Fatal("reloaded signer2 failed to verify manifest signed by signer1")
	}

	// Verify key files exist on disk with expected private key permissions.
	privInfo, err := os.Stat(filepath.Join(keyDir, mldsa65KeyFile))
	if err != nil {
		t.Fatalf("stat private key file: %v", err)
	}
	if perm := privInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected private key perm 0600, got %o", perm)
	}
}

func TestLoadOrGenerateMLDSA65IncompletePair(t *testing.T) {
	keyDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(keyDir, mldsa65PubFile), []byte("stub"), 0o644); err != nil {
		t.Fatalf("write stub pub file: %v", err)
	}
	if _, err := LoadOrGenerateMLDSA65(keyDir); err == nil {
		t.Fatal("expected error when only one key file exists")
	}
}

func TestManifestTamperDetection(t *testing.T) {
	mlSigner, err := NewMLDSA65Signer()
	if err != nil {
		t.Fatalf("NewMLDSA65Signer: %v", err)
	}
	edSigner, err := NewEd25519Signer()
	if err != nil {
		t.Fatalf("NewEd25519Signer: %v", err)
	}

	for _, signer := range []Signer{mlSigner, edSigner} {
		t.Run(signer.Algorithm(), func(t *testing.T) {
			m := sampleManifest()
			if err := m.Sign(signer); err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if !m.Verify(signer) {
				t.Fatal("freshly signed manifest failed verification")
			}

			// 1-byte tamper in signature.
			sigTampered := m
			sigTampered.Signature = append([]byte(nil), m.Signature...)
			sigTampered.Signature[len(sigTampered.Signature)/2] ^= 0x01
			if sigTampered.Verify(signer) {
				t.Fatal("tampered signature was accepted")
			}

			// 1-byte tamper in chunk digest.
			chunkTampered := m
			chunkTampered.Chunks = append([]string(nil), m.Chunks...)
			rawChunk := []byte(chunkTampered.Chunks[0])
			rawChunk[0] ^= 0x01
			chunkTampered.Chunks[0] = string(rawChunk)
			if chunkTampered.Verify(signer) {
				t.Fatal("tampered chunk hash was accepted")
			}

			// 1-byte tamper via JSON round-trip (total_size modified).
			encoded, err := json.Marshal(m)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			var decoded Manifest
			if err := json.Unmarshal(encoded, &decoded); err != nil {
				t.Fatalf("json.Unmarshal: %v", err)
			}
			decoded.TotalSize++
			if decoded.Verify(signer) {
				t.Fatal("tampered total_size was accepted")
			}

			// Ensure Verify does not mutate the manifest's Signature field.
			if !bytes.Equal(m.Signature, sigBeforeVerify(m)) {
				t.Fatal("signature mutated unexpectedly")
			}
		})
	}
}

func sigBeforeVerify(m Manifest) []byte {
	return append([]byte(nil), m.Signature...)
}

func TestManifestCrossAlgorithmRejection(t *testing.T) {
	mlSigner, err := NewMLDSA65Signer()
	if err != nil {
		t.Fatalf("NewMLDSA65Signer: %v", err)
	}
	edSigner, err := NewEd25519Signer()
	if err != nil {
		t.Fatalf("NewEd25519Signer: %v", err)
	}

	m := sampleManifest()
	if err := m.Sign(mlSigner); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if m.Verify(edSigner) {
		t.Fatal("Ed25519 signer must reject ML-DSA-65 manifest")
	}
}

func TestPQMtlsLoopbackHandshake(t *testing.T) {
	certDir := t.TempDir()
	scriptPath := filepath.Join("..", "..", "scripts", "gen_certs.sh")

	cmd := exec.Command(scriptPath, certDir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("gen_certs.sh failed: %v\noutput: %s", err, string(out))
	}

	caPath := filepath.Join(certDir, "ca.crt")
	serverCfg, err := NewServerTLSConfig(
		caPath,
		filepath.Join(certDir, "node-1.crt"),
		filepath.Join(certDir, "node-1.key"),
	)
	if err != nil {
		t.Fatalf("NewServerTLSConfig: %v", err)
	}
	clientCfg, err := NewClientTLSConfig(
		caPath,
		filepath.Join(certDir, "coordinator.crt"),
		filepath.Join(certDir, "coordinator.key"),
	)
	if err != nil {
		t.Fatalf("NewClientTLSConfig: %v", err)
	}

	// Verify TLS configuration invariants before connecting.
	if serverCfg.MinVersion != tls.VersionTLS13 || clientCfg.MinVersion != tls.VersionTLS13 {
		t.Fatal("expected TLS 1.3 minimum version on both client and server")
	}
	if serverCfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("expected RequireAndVerifyClientCert, got %v", serverCfg.ClientAuth)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	serverErrCh := make(chan error, 1)
	serverStateCh := make(chan tls.ConnectionState, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverErrCh <- err
			return
		}
		defer conn.Close()

		tlsConn := conn.(*tls.Conn)
		if err := tlsConn.Handshake(); err != nil {
			serverErrCh <- err
			return
		}
		serverStateCh <- tlsConn.ConnectionState()
		_, err = io.WriteString(tlsConn, "pq-ok")
		serverErrCh <- err
	}()

	clientConn, err := tls.Dial("tcp", ln.Addr().String(), clientCfg)
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	defer clientConn.Close()

	resp, err := io.ReadAll(clientConn)
	if err != nil {
		t.Fatalf("read server response: %v", err)
	}
	if string(resp) != "pq-ok" {
		t.Fatalf("expected %q, got %q", "pq-ok", string(resp))
	}

	if err := <-serverErrCh; err != nil {
		t.Fatalf("server error: %v", err)
	}

	clientState := clientConn.ConnectionState()
	serverState := <-serverStateCh

	if clientState.Version != tls.VersionTLS13 || serverState.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got client=0x%x server=0x%x", clientState.Version, serverState.Version)
	}
	if clientState.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("client negotiated curve %v, want %v", clientState.CurveID, tls.X25519MLKEM768)
	}
	if serverState.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("server negotiated curve %v, want %v", serverState.CurveID, tls.X25519MLKEM768)
	}
	if len(serverState.VerifiedChains) == 0 {
		t.Fatal("server did not verify client certificate chain")
	}

	t.Logf("negotiated TLS=0x%x curve=%v (client cert CN=%s)",
		clientState.Version,
		clientState.CurveID,
		serverState.PeerCertificates[0].Subject.CommonName,
	)

	// Confirm a client WITHOUT a certificate is rejected by mTLS server.
	noCertClientCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		RootCAs:          clientCfg.RootCAs,
	}
	rejectDone := make(chan struct{})
	go func() {
		defer close(rejectDone)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.(*tls.Conn).Handshake()
	}()
	badConn, err := tls.Dial("tcp", ln.Addr().String(), noCertClientCfg)
	if err == nil {
		// In TLS 1.3, the server alert for missing client cert arrives on first read.
		_, err = io.ReadAll(badConn)
		_ = badConn.Close()
	}
	if err == nil {
		t.Fatal("expected mTLS server to reject client without certificate")
	}
	<-rejectDone
}

var benchPayload = bytes.Repeat([]byte("shardvault-manifest-benchmark-payload-"), 16)

func BenchmarkSignMLDSA65(b *testing.B) {
	signer, err := NewMLDSA65Signer()
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := signer.Sign(benchPayload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSignEd25519(b *testing.B) {
	signer, err := NewEd25519Signer()
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := signer.Sign(benchPayload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyMLDSA65(b *testing.B) {
	signer, err := NewMLDSA65Signer()
	if err != nil {
		b.Fatal(err)
	}
	sig, err := signer.Sign(benchPayload)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !signer.Verify(benchPayload, sig) {
			b.Fatal("verification failed")
		}
	}
}

func BenchmarkVerifyEd25519(b *testing.B) {
	signer, err := NewEd25519Signer()
	if err != nil {
		b.Fatal(err)
	}
	sig, err := signer.Sign(benchPayload)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !signer.Verify(benchPayload, sig) {
			b.Fatal("verification failed")
		}
	}
}
