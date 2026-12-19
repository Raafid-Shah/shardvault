package storage

import (
	"bytes"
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
	"sync"
	"syscall"
	"testing"
)

func sha512Hex(data []byte) string {
	sum := sha512.Sum512(data)
	return hex.EncodeToString(sum[:])
}

func findTmpFiles(t *testing.T, root string) []string {
	t.Helper()
	var found []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(d.Name(), ".tmp") {
			found = append(found, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir(%q) failed: %v", root, err)
	}
	return found
}

func TestPutGetRoundTripAndFanOutLayout(t *testing.T) {
	baseDir := t.TempDir()
	store, err := NewDiskStore(baseDir)
	if err != nil {
		t.Fatalf("NewDiskStore failed: %v", err)
	}

	largePayload := bytes.Repeat([]byte("shardvault-chunk-"), 70000) // > 1 MB
	cases := []struct {
		name string
		data []byte
	}{
		{name: "empty", data: []byte{}},
		{name: "small", data: []byte("hello post-quantum shardvault")},
		{name: "over_1mb", data: largePayload},
	}

	ctx := context.Background()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hash := sha512Hex(tc.data)

			if exists, err := store.Exists(hash); err != nil || exists {
				t.Fatalf("expected Exists=false, nil before Put; got %v, %v", exists, err)
			}

			if err := store.Put(ctx, hash, bytes.NewReader(tc.data)); err != nil {
				t.Fatalf("Put failed: %v", err)
			}

			expectedPath := filepath.Join(baseDir, "chunks", hash[0:2], hash[2:4], hash)
			info, err := os.Stat(expectedPath)
			if err != nil {
				t.Fatalf("expected chunk at %q: %v", expectedPath, err)
			}
			if info.Size() != int64(len(tc.data)) {
				t.Fatalf("unexpected chunk size: got %d, want %d", info.Size(), len(tc.data))
			}

			if exists, err := store.Exists(hash); err != nil || !exists {
				t.Fatalf("expected Exists=true, nil after Put; got %v, %v", exists, err)
			}

			rc, err := store.Get(ctx, hash)
			if err != nil {
				t.Fatalf("Get failed: %v", err)
			}
			defer rc.Close()

			got, err := io.ReadAll(rc)
			if err != nil {
				t.Fatalf("reading chunk failed: %v", err)
			}
			if !bytes.Equal(got, tc.data) {
				t.Fatalf("retrieved payload mismatch: got %d bytes, want %d bytes", len(got), len(tc.data))
			}
		})
	}

	if tmps := findTmpFiles(t, baseDir); len(tmps) != 0 {
		t.Fatalf("expected no leftover .tmp files, found: %v", tmps)
	}
}

func TestGetNotFound(t *testing.T) {
	store, err := NewDiskStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewDiskStore failed: %v", err)
	}

	missingHash := sha512Hex([]byte("does-not-exist"))
	rc, err := store.Get(context.Background(), missingHash)
	if rc != nil {
		_ = rc.Close()
		t.Fatalf("expected nil ReadCloser for missing chunk")
	}
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestInvalidHashRejection(t *testing.T) {
	store, err := NewDiskStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewDiskStore failed: %v", err)
	}

	valid := sha512Hex([]byte("valid"))
	badHashes := []struct {
		name string
		hash string
	}{
		{name: "empty", hash: ""},
		{name: "short", hash: "deadbeef"},
		{name: "too_short_127", hash: valid[:127]},
		{name: "too_long_129", hash: valid + "0"},
		{name: "uppercase", hash: strings.ToUpper(valid)},
		{name: "non_hex_char", hash: valid[:127] + "g"},
		{name: "path_traversal_short", hash: "../../../etc/passwd"},
		{name: "path_traversal_128", hash: "../" + valid[3:]},
		{name: "slash_inside", hash: valid[:64] + "/" + valid[65:]},
		{name: "trailing_newline", hash: valid[:127] + "\n"},
		{name: "null_byte", hash: valid[:127] + "\x00"},
	}

	ctx := context.Background()
	for _, tc := range badHashes {
		t.Run(tc.name, func(t *testing.T) {
			if err := store.Put(ctx, tc.hash, bytes.NewReader([]byte("x"))); !errors.Is(err, ErrInvalidHash) {
				t.Fatalf("Put(%q): expected ErrInvalidHash, got %v", tc.hash, err)
			}
			if rc, err := store.Get(ctx, tc.hash); !errors.Is(err, ErrInvalidHash) {
				if rc != nil {
					_ = rc.Close()
				}
				t.Fatalf("Get(%q): expected ErrInvalidHash, got %v", tc.hash, err)
			}
			if exists, err := store.Exists(tc.hash); !errors.Is(err, ErrInvalidHash) || exists {
				t.Fatalf("Exists(%q): expected (false, ErrInvalidHash), got (%v, %v)", tc.hash, exists, err)
			}
		})
	}
}

func TestPutHashMismatchCleansUp(t *testing.T) {
	baseDir := t.TempDir()
	store, err := NewDiskStore(baseDir)
	if err != nil {
		t.Fatalf("NewDiskStore failed: %v", err)
	}

	expectedHash := sha512Hex([]byte("authentic-data"))
	corruptPayload := []byte("tampered-data")

	err = store.Put(context.Background(), expectedHash, bytes.NewReader(corruptPayload))
	if !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("expected ErrHashMismatch, got %v", err)
	}

	if exists, err := store.Exists(expectedHash); err != nil || exists {
		t.Fatalf("corrupt chunk must not be committed; exists=%v err=%v", exists, err)
	}

	if tmps := findTmpFiles(t, baseDir); len(tmps) != 0 {
		t.Fatalf("expected temp file cleanup after hash mismatch, found: %v", tmps)
	}
}

func TestPutDedupShortCircuits(t *testing.T) {
	baseDir := t.TempDir()
	store, err := NewDiskStore(baseDir)
	if err != nil {
		t.Fatalf("NewDiskStore failed: %v", err)
	}

	payload := []byte("dedup-payload")
	hash := sha512Hex(payload)
	ctx := context.Background()

	if err := store.Put(ctx, hash, bytes.NewReader(payload)); err != nil {
		t.Fatalf("initial Put failed: %v", err)
	}

	// Second Put with corrupt/different reader should short-circuit because the chunk already exists.
	if err := store.Put(ctx, hash, bytes.NewReader([]byte("should-never-be-written"))); err != nil {
		t.Fatalf("dedup Put failed: %v", err)
	}

	rc, err := store.Get(ctx, hash)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	defer rc.Close()

	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("dedup altered stored chunk: got %q, want %q", got, payload)
	}
}

func TestPutConcurrentDedup(t *testing.T) {
	baseDir := t.TempDir()
	store, err := NewDiskStore(baseDir)
	if err != nil {
		t.Fatalf("NewDiskStore failed: %v", err)
	}

	payload := bytes.Repeat([]byte("concurrent-chunk-"), 1024)
	hash := sha512Hex(payload)
	ctx := context.Background()

	const workers = 32
	start := make(chan struct{})
	errCh := make(chan error, workers)
	var wg sync.WaitGroup

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errCh <- store.Put(ctx, hash, bytes.NewReader(payload))
		}()
	}

	close(start)
	wg.Wait()
	close(errCh)

	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent Put returned error: %v", err)
		}
	}

	rc, err := store.Get(ctx, hash)
	if err != nil {
		t.Fatalf("Get after concurrent Put failed: %v", err)
	}
	defer rc.Close()

	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("chunk corrupted after concurrent Put")
	}

	if tmps := findTmpFiles(t, baseDir); len(tmps) != 0 {
		t.Fatalf("expected no leftover .tmp files after concurrent dedup, found: %v", tmps)
	}
}

func TestNewDiskStoreSweepsOrphanedTmpFiles(t *testing.T) {
	baseDir := t.TempDir()
	validPayload := []byte("keep-me")
	validHash := sha512Hex(validPayload)

	validDir := filepath.Join(baseDir, "chunks", validHash[0:2], validHash[2:4])
	if err := os.MkdirAll(validDir, 0o755); err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}

	validFile := filepath.Join(validDir, validHash)
	if err := os.WriteFile(validFile, validPayload, 0o644); err != nil {
		t.Fatalf("WriteFile valid chunk failed: %v", err)
	}

	orphans := []string{
		filepath.Join(baseDir, "chunks", "root-orphan.tmp"),
		filepath.Join(baseDir, "chunks", validHash[0:2], "level1-orphan.tmp"),
		filepath.Join(validDir, validHash+".123456.tmp"),
		filepath.Join(validDir, validHash+".789012.tmp"),
	}
	for _, orphan := range orphans {
		if err := os.WriteFile(orphan, []byte("partial"), 0o644); err != nil {
			t.Fatalf("WriteFile orphan %q failed: %v", orphan, err)
		}
	}

	store, err := NewDiskStore(baseDir)
	if err != nil {
		t.Fatalf("NewDiskStore failed: %v", err)
	}

	if tmps := findTmpFiles(t, baseDir); len(tmps) != 0 {
		t.Fatalf("expected all orphaned .tmp files to be swept, remaining: %v", tmps)
	}

	rc, err := store.Get(context.Background(), validHash)
	if err != nil {
		t.Fatalf("valid chunk missing after sweep: %v", err)
	}
	defer rc.Close()

	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll valid chunk failed: %v", err)
	}
	if !bytes.Equal(got, validPayload) {
		t.Fatalf("valid chunk altered after sweep: got %q, want %q", got, validPayload)
	}
}

func TestPutContextCanceledCleansUp(t *testing.T) {
	baseDir := t.TempDir()
	store, err := NewDiskStore(baseDir)
	if err != nil {
		t.Fatalf("NewDiskStore failed: %v", err)
	}

	payload := []byte("will-not-finish")
	hash := sha512Hex(payload)
	ctx, cancel := context.WithCancel(context.Background())

	r := &cancelAfterFirstRead{
		data:   []byte("first-part"),
		cancel: cancel,
	}

	err = store.Put(ctx, hash, r)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	if exists, err := store.Exists(hash); err != nil || exists {
		t.Fatalf("canceled Put must not commit chunk; exists=%v err=%v", exists, err)
	}

	if tmps := findTmpFiles(t, baseDir); len(tmps) != 0 {
		t.Fatalf("expected temp file cleanup after cancellation, found: %v", tmps)
	}
}

type cancelAfterFirstRead struct {
	data   []byte
	sent   bool
	cancel context.CancelFunc
}

func (c *cancelAfterFirstRead) Read(p []byte) (int, error) {
	if !c.sent {
		c.sent = true
		n := copy(p, c.data)
		c.cancel()
		return n, nil
	}
	return 0, io.EOF
}

type enospcReader struct {
	sent bool
}

func (e *enospcReader) Read(p []byte) (int, error) {
	if !e.sent {
		e.sent = true
		n := copy(p, []byte("partial"))
		return n, nil
	}
	return 0, &os.PathError{Op: "write", Path: "/chunks/test.tmp", Err: syscall.ENOSPC}
}

func TestENOSPCMapping(t *testing.T) {
	t.Run("mapStorageError", func(t *testing.T) {
		cases := []struct {
			name      string
			in        error
			wantNoSpc bool
		}{
			{name: "bare_enospc", in: syscall.ENOSPC, wantNoSpc: true},
			{name: "path_error_enospc", in: &os.PathError{Op: "write", Path: "chunk.tmp", Err: syscall.ENOSPC}, wantNoSpc: true},
			{name: "wrapped_enospc", in: fmt.Errorf("sync failed: %w", syscall.ENOSPC), wantNoSpc: true},
			{name: "eacces", in: syscall.EACCES, wantNoSpc: false},
			{name: "unexpected_eof", in: io.ErrUnexpectedEOF, wantNoSpc: false},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := mapStorageError(tc.in)
				if errors.Is(got, ErrNoSpace) != tc.wantNoSpc {
					t.Fatalf("mapStorageError(%v): errors.Is(ErrNoSpace)=%v, want %v (got %v)",
						tc.in, errors.Is(got, ErrNoSpace), tc.wantNoSpc, got)
				}
			})
		}
	})

	t.Run("put_maps_enospc_and_cleans_tmp", func(t *testing.T) {
		baseDir := t.TempDir()
		store, err := NewDiskStore(baseDir)
		if err != nil {
			t.Fatalf("NewDiskStore failed: %v", err)
		}

		hash := sha512Hex([]byte("disk-full-chunk"))
		err = store.Put(context.Background(), hash, &enospcReader{})
		if !errors.Is(err, ErrNoSpace) {
			t.Fatalf("expected ErrNoSpace, got %v", err)
		}
		if exists, err := store.Exists(hash); err != nil || exists {
			t.Fatalf("failed Put must not commit chunk; exists=%v err=%v", exists, err)
		}
		if tmps := findTmpFiles(t, baseDir); len(tmps) != 0 {
			t.Fatalf("expected temp file cleanup after ENOSPC, found: %v", tmps)
		}
	})
}

func TestPutRepairOverwritesCorruptChunk(t *testing.T) {
	baseDir := t.TempDir()
	store, err := NewDiskStore(baseDir)
	if err != nil {
		t.Fatalf("NewDiskStore failed: %v", err)
	}

	payload := []byte("authentic-chunk-bytes-for-repair")
	hash := sha512Hex(payload)
	ctx := context.Background()

	if err := store.Put(ctx, hash, bytes.NewReader(payload)); err != nil {
		t.Fatalf("initial Put failed: %v", err)
	}

	// Simulate 1-byte bit-rot on disk.
	corrupt := append([]byte(nil), payload...)
	corrupt[0] ^= 0xFF
	if err := os.WriteFile(store.chunkPath(hash), corrupt, 0o644); err != nil {
		t.Fatalf("simulate bit-rot write failed: %v", err)
	}

	// PutRepair must bypass dedup and atomically restore valid bytes.
	if err := store.PutRepair(ctx, hash, bytes.NewReader(payload)); err != nil {
		t.Fatalf("PutRepair failed: %v", err)
	}

	rc, err := store.Get(ctx, hash)
	if err != nil {
		t.Fatalf("Get after PutRepair failed: %v", err)
	}
	defer rc.Close()

	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("PutRepair did not restore valid bytes: got %q, want %q", got, payload)
	}

	// PutRepair must still reject mismatched bytes without destroying existing file.
	if err := store.PutRepair(ctx, hash, bytes.NewReader([]byte("bad-repair"))); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("expected ErrHashMismatch for invalid PutRepair, got %v", err)
	}
}
