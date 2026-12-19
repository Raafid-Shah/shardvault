package storage

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const sha512HexLen = 128

var (
	// ErrInvalidHash is returned when a chunk key is not a valid lowercase 128-char SHA-512 hex digest.
	ErrInvalidHash = errors.New("storage: invalid sha-512 hash")
	// ErrNotFound is returned when the requested chunk does not exist on disk.
	ErrNotFound = errors.New("storage: chunk not found")
	// ErrHashMismatch is returned when the streamed payload digest does not match the expected hash.
	ErrHashMismatch = errors.New("storage: sha-512 digest mismatch")
	// ErrNoSpace is returned when the underlying filesystem reports syscall.ENOSPC.
	ErrNoSpace = errors.New("storage: no space left on device")
)

// DiskStore stores content-addressed chunks on the local filesystem using a 2-level fan-out layout:
// <baseDir>/chunks/<hash[0:2]>/<hash[2:4]>/<hash>.
type DiskStore struct {
	baseDir   string
	chunksDir string
}

// NewDiskStore initializes the chunk directory tree and removes any orphaned *.tmp files left behind
// by previous crashes or interrupted writes.
func NewDiskStore(baseDir string) (*DiskStore, error) {
	cleanBase := filepath.Clean(baseDir)
	chunksDir := filepath.Join(cleanBase, "chunks")

	if err := os.MkdirAll(chunksDir, 0o755); err != nil {
		return nil, mapStorageError(err)
	}

	if err := sweepTempFiles(chunksDir); err != nil {
		return nil, err
	}

	return &DiskStore{
		baseDir:   cleanBase,
		chunksDir: chunksDir,
	}, nil
}

// Put atomically writes a chunk addressed by expectedHash.
// If the chunk already exists, Put short-circuits and returns nil.
// Data is streamed simultaneously to a unique temporary file in the destination directory and a
// SHA-512 hasher; the file is synced and atomically renamed only after the digest matches.
func (s *DiskStore) Put(ctx context.Context, expectedHash string, r io.Reader) error {
	return s.put(ctx, expectedHash, r, false)
}

// PutRepair atomically overwrites an existing chunk path after verifying that the
// streamed bytes match expectedHash. Used by read-repair to heal on-disk bit-rot.
func (s *DiskStore) PutRepair(ctx context.Context, expectedHash string, r io.Reader) error {
	return s.put(ctx, expectedHash, r, true)
}

func (s *DiskStore) put(ctx context.Context, expectedHash string, r io.Reader, overwrite bool) error {
	if !isValidHash(expectedHash) {
		return fmt.Errorf("%w: %q", ErrInvalidHash, expectedHash)
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	targetPath := s.chunkPath(expectedHash)

	if !overwrite {
		// Short-circuit deduplication: content-addressed chunks are immutable.
		if _, err := os.Stat(targetPath); err == nil {
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return mapStorageError(err)
		}
	}

	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return mapStorageError(err)
	}

	// Unique temp filename prevents collisions when concurrent Put calls race to store the same chunk.
	tmpFile, err := os.CreateTemp(dir, expectedHash+".*.tmp")
	if err != nil {
		return mapStorageError(err)
	}
	tmpName := tmpFile.Name()
	tmpClosed := false
	committed := false

	defer func() {
		if !tmpClosed {
			_ = tmpFile.Close()
		}
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()

	hasher := sha512.New()
	writer := io.MultiWriter(tmpFile, hasher)
	if _, err := io.Copy(writer, &contextReader{ctx: ctx, r: r}); err != nil {
		return mapStorageError(err)
	}

	actualHash := hex.EncodeToString(hasher.Sum(nil))
	if actualHash != expectedHash {
		return fmt.Errorf("%w: expected %s, got %s", ErrHashMismatch, expectedHash, actualHash)
	}

	if err := tmpFile.Sync(); err != nil {
		return mapStorageError(err)
	}

	tmpClosed = true
	if err := tmpFile.Close(); err != nil {
		return mapStorageError(err)
	}

	if err := os.Rename(tmpName, targetPath); err != nil {
		return mapStorageError(err)
	}
	committed = true
	return nil
}

// Get opens the chunk identified by hash for streaming reads.
// Returns ErrInvalidHash for malformed keys and ErrNotFound if the chunk is absent.
func (s *DiskStore) Get(ctx context.Context, hash string) (io.ReadCloser, error) {
	if !isValidHash(hash) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidHash, hash)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	f, err := os.Open(s.chunkPath(hash))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, hash)
		}
		return nil, err
	}
	return f, nil
}

// Exists reports whether a valid chunk hash is already stored on disk.
func (s *DiskStore) Exists(hash string) (bool, error) {
	if !isValidHash(hash) {
		return false, fmt.Errorf("%w: %q", ErrInvalidHash, hash)
	}

	_, err := os.Stat(s.chunkPath(hash))
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, mapStorageError(err)
}

// chunkPath computes the 2-level fan-out path for an already-validated SHA-512 hex hash.
func (s *DiskStore) chunkPath(hash string) string {
	return filepath.Join(s.chunksDir, hash[0:2], hash[2:4], hash)
}

// isValidHash enforces exact ^[0-9a-f]{128}$ matching with zero allocations.
func isValidHash(hash string) bool {
	if len(hash) != sha512HexLen {
		return false
	}
	for i := 0; i < len(hash); i++ {
		c := hash[i]
		isDigit := c >= '0' && c <= '9'
		isLowerHex := c >= 'a' && c <= 'f'
		if !isDigit && !isLowerHex {
			return false
		}
	}
	return true
}

// sweepTempFiles walks chunksDir and deletes any orphaned *.tmp files.
func sweepTempFiles(chunksDir string) error {
	return filepath.WalkDir(chunksDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasSuffix(d.Name(), ".tmp") {
			if rmErr := os.Remove(path); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				return rmErr
			}
		}
		return nil
	})
}

// mapStorageError translates filesystem out-of-space errors into ErrNoSpace while preserving wrapping.
func mapStorageError(err error) error {
	if errors.Is(err, syscall.ENOSPC) {
		return fmt.Errorf("%w: %w", ErrNoSpace, err)
	}
	return err
}

// contextReader stops streaming promptly if ctx is canceled or times out.
type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (cr *contextReader) Read(p []byte) (int, error) {
	if err := cr.ctx.Err(); err != nil {
		return 0, err
	}
	return cr.r.Read(p)
}
