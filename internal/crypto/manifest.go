package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	AlgorithmMLDSA65 = "ML-DSA-65"
	AlgorithmEd25519 = "Ed25519"

	mldsa65PubFile = "mldsa65.pub"
	mldsa65KeyFile = "mldsa65.key"
)

// Signer defines the unified signing and verification interface for ShardVault manifests.
type Signer interface {
	Algorithm() string
	KeyID() string
	Sign(payload []byte) ([]byte, error)
	Verify(payload, sig []byte) bool
}

// Manifest describes an object stored in ShardVault and carries its signature metadata.
type Manifest struct {
	ObjectID  string   `json:"object_id"`
	ChunkSize int      `json:"chunk_size"`
	TotalSize int64    `json:"total_size"`
	Chunks    []string `json:"chunks"`
	CreatedAt int64    `json:"created_at"`
	KeyID     string   `json:"key_id"`
	Algorithm string   `json:"algorithm"`
	Signature []byte   `json:"signature"`
}

// CanonicalBytes returns a deterministic JSON encoding of the manifest with its
// Signature field cleared so signing and verification operate over identical bytes.
func (m *Manifest) CanonicalBytes() ([]byte, error) {
	if m == nil {
		return nil, errors.New("manifest is nil")
	}

	dup := *m
	dup.Signature = nil
	data, err := json.Marshal(&dup)
	if err != nil {
		return nil, fmt.Errorf("marshal canonical manifest: %w", err)
	}
	return data, nil
}

// Sign populates KeyID and Algorithm from s, clears Signature, and signs the
// canonical manifest bytes.
func (m *Manifest) Sign(s Signer) error {
	if m == nil {
		return errors.New("manifest is nil")
	}
	if s == nil {
		return errors.New("signer is nil")
	}

	m.KeyID = s.KeyID()
	m.Algorithm = s.Algorithm()
	m.Signature = nil

	payload, err := m.CanonicalBytes()
	if err != nil {
		return err
	}

	sig, err := s.Sign(payload)
	if err != nil {
		return fmt.Errorf("sign manifest: %w", err)
	}
	m.Signature = sig
	return nil
}

// Verify checks that the manifest's Algorithm, KeyID, and Signature match s
// over the canonical manifest bytes (with Signature zeroed on a copy).
func (m *Manifest) Verify(s Signer) bool {
	if m == nil || s == nil || len(m.Signature) == 0 {
		return false
	}
	if m.Algorithm != s.Algorithm() || m.KeyID != s.KeyID() {
		return false
	}

	payload, err := m.CanonicalBytes()
	if err != nil {
		return false
	}
	return s.Verify(payload, m.Signature)
}

// MLDSA65Signer implements Signer using post-quantum ML-DSA-65 (FIPS 204).
type MLDSA65Signer struct {
	pub   *mldsa65.PublicKey
	priv  *mldsa65.PrivateKey
	keyID string
}

// NewMLDSA65Signer generates a new in-memory ML-DSA-65 keypair.
func NewMLDSA65Signer() (*MLDSA65Signer, error) {
	pub, priv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ML-DSA-65 keypair: %w", err)
	}
	return &MLDSA65Signer{
		pub:   pub,
		priv:  priv,
		keyID: computeKeyID(pub.Bytes()),
	}, nil
}

// LoadOrGenerateMLDSA65 loads an ML-DSA-65 keypair from keyDir if present, or
// generates and atomically persists a new one so restarts preserve manifest validity.
func LoadOrGenerateMLDSA65(keyDir string) (*MLDSA65Signer, error) {
	if keyDir == "" {
		return nil, errors.New("key directory must not be empty")
	}
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("create key directory %s: %w", keyDir, err)
	}

	pubPath := filepath.Join(keyDir, mldsa65PubFile)
	privPath := filepath.Join(keyDir, mldsa65KeyFile)

	pubBytes, pubErr := os.ReadFile(pubPath)
	privBytes, privErr := os.ReadFile(privPath)

	switch {
	case pubErr == nil && privErr == nil:
		var pub mldsa65.PublicKey
		if err := pub.UnmarshalBinary(pubBytes); err != nil {
			return nil, fmt.Errorf("decode ML-DSA-65 public key %s: %w", pubPath, err)
		}
		var priv mldsa65.PrivateKey
		if err := priv.UnmarshalBinary(privBytes); err != nil {
			return nil, fmt.Errorf("decode ML-DSA-65 private key %s: %w", privPath, err)
		}
		if !pub.Equal(priv.Public()) {
			return nil, errors.New("persisted ML-DSA-65 public and private keys do not match")
		}
		return &MLDSA65Signer{
			pub:   &pub,
			priv:  &priv,
			keyID: computeKeyID(pub.Bytes()),
		}, nil

	case errors.Is(pubErr, os.ErrNotExist) && errors.Is(privErr, os.ErrNotExist):
		signer, err := NewMLDSA65Signer()
		if err != nil {
			return nil, err
		}
		pubData, err := signer.pub.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("encode ML-DSA-65 public key: %w", err)
		}
		privData, err := signer.priv.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("encode ML-DSA-65 private key: %w", err)
		}
		if err := writeFileAtomic(pubPath, pubData, 0o644); err != nil {
			return nil, fmt.Errorf("persist ML-DSA-65 public key: %w", err)
		}
		if err := writeFileAtomic(privPath, privData, 0o600); err != nil {
			return nil, fmt.Errorf("persist ML-DSA-65 private key: %w", err)
		}
		return signer, nil

	default:
		if pubErr != nil && !errors.Is(pubErr, os.ErrNotExist) {
			return nil, fmt.Errorf("read ML-DSA-65 public key %s: %w", pubPath, pubErr)
		}
		if privErr != nil && !errors.Is(privErr, os.ErrNotExist) {
			return nil, fmt.Errorf("read ML-DSA-65 private key %s: %w", privPath, privErr)
		}
		return nil, fmt.Errorf("incomplete ML-DSA-65 keypair in %s: both %s and %s must exist", keyDir, mldsa65PubFile, mldsa65KeyFile)
	}
}

// Algorithm returns the signer algorithm identifier ("ML-DSA-65").
func (s *MLDSA65Signer) Algorithm() string {
	return AlgorithmMLDSA65
}

// KeyID returns the first 16 hex characters of the public key's SHA-256 digest.
func (s *MLDSA65Signer) KeyID() string {
	return s.keyID
}

// Sign computes a deterministic ML-DSA-65 signature over payload.
func (s *MLDSA65Signer) Sign(payload []byte) ([]byte, error) {
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(s.priv, payload, nil, false, sig); err != nil {
		return nil, fmt.Errorf("ML-DSA-65 sign: %w", err)
	}
	return sig, nil
}

// Verify checks whether sig is a valid ML-DSA-65 signature over payload.
func (s *MLDSA65Signer) Verify(payload, sig []byte) bool {
	if len(sig) != mldsa65.SignatureSize {
		return false
	}
	return mldsa65.Verify(s.pub, payload, nil, sig)
}

// Ed25519Signer implements Signer using standard-library Ed25519.
type Ed25519Signer struct {
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
	keyID string
}

// NewEd25519Signer generates a new in-memory Ed25519 keypair.
func NewEd25519Signer() (*Ed25519Signer, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate Ed25519 keypair: %w", err)
	}
	return &Ed25519Signer{
		pub:   pub,
		priv:  priv,
		keyID: computeKeyID(pub),
	}, nil
}

// Algorithm returns the signer algorithm identifier ("Ed25519").
func (s *Ed25519Signer) Algorithm() string {
	return AlgorithmEd25519
}

// KeyID returns the first 16 hex characters of the public key's SHA-256 digest.
func (s *Ed25519Signer) KeyID() string {
	return s.keyID
}

// Sign computes an Ed25519 signature over payload.
func (s *Ed25519Signer) Sign(payload []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, payload), nil
}

// Verify checks whether sig is a valid Ed25519 signature over payload.
func (s *Ed25519Signer) Verify(payload, sig []byte) bool {
	if len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(s.pub, payload, sig)
}

func computeKeyID(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])[:16]
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// Compile-time checks that both signers implement Signer.
var (
	_ Signer = (*MLDSA65Signer)(nil)
	_ Signer = (*Ed25519Signer)(nil)
)
