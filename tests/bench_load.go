//go:build ignore

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

type result struct {
	latency time.Duration
	err     error
}

type uploadResp struct {
	ObjectID string `json:"object_id"`
}

type storedObj struct {
	id   string
	hash string
}

func main() {
	baseURL := flag.String("url", "http://127.0.0.1:8080", "coordinator base URL")
	workers := flag.Int("workers", 50, "number of concurrent workers")
	size := flag.Int("size", 1<<20, "object size in bytes")
	ops := flag.Int("ops", 200, "total PUT (and GET) operations")
	unique := flag.Bool("unique", true, "generate unique random bytes per upload to bypass dedup")
	flag.Parse()

	transport := &http.Transport{
		MaxIdleConns:        *workers * 2,
		MaxIdleConnsPerHost: *workers * 2,
		IdleConnTimeout:     90 * time.Second,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
	}

	sharedPayload := make([]byte, *size)
	if _, err := rand.Read(sharedPayload); err != nil {
		fmt.Fprintf(os.Stderr, "rand.Read failed: %v\n", err)
		os.Exit(1)
	}
	sharedSum := sha512.Sum512(sharedPayload)
	sharedHash := hex.EncodeToString(sharedSum[:])

	// Phase 1: Concurrent PUTs
	fmt.Printf("Running %d PUTs (%d bytes each) across %d workers against %s...\n", *ops, *size, *workers, *baseURL)
	putJobs := make(chan int, *ops)
	for i := 0; i < *ops; i++ {
		putJobs <- i
	}
	close(putJobs)

	var (
		putMu      sync.Mutex
		putResults = make([]result, 0, *ops)
		objects    = make([]storedObj, 0, *ops)
		putErrors  atomic.Int64
	)

	putStart := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < *workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			localBuf := make([]byte, *size)
			copy(localBuf, sharedPayload)
			for idx := range putJobs {
				payload := sharedPayload
				expectedHash := sharedHash
				if *unique {
					// Flip deterministic bytes so every object produces unique SHA-512 chunks
					// without paying rand.Read CPU overhead during the benchmark.
					localBuf[0] = byte(idx)
					localBuf[1] = byte(idx >> 8)
					localBuf[2] = byte(idx >> 16)
					localBuf[3] = byte(idx >> 24)
					sum := sha512.Sum512(localBuf)
					expectedHash = hex.EncodeToString(sum[:])
					payload = localBuf
				}

				opStart := time.Now()
				id, err := doPut(client, *baseURL, payload)
				lat := time.Since(opStart)

				putMu.Lock()
				putResults = append(putResults, result{latency: lat, err: err})
				if err == nil {
					objects = append(objects, storedObj{id: id, hash: expectedHash})
				} else {
					putErrors.Add(1)
				}
				putMu.Unlock()
			}
		}()
	}
	wg.Wait()
	putElapsed := time.Since(putStart)
	report("PUT", putResults, *size, putElapsed)

	if len(objects) == 0 {
		fmt.Fprintln(os.Stderr, "no successful PUTs; skipping GET phase")
		os.Exit(1)
	}

	// Phase 2: Concurrent GETs
	fmt.Printf("Running %d GETs across %d workers...\n", len(objects), *workers)
	getJobs := make(chan storedObj, len(objects))
	for _, obj := range objects {
		getJobs <- obj
	}
	close(getJobs)

	var (
		getMu      sync.Mutex
		getResults = make([]result, 0, len(objects))
		getErrors  atomic.Int64
	)

	getStart := time.Now()
	for w := 0; w < *workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for obj := range getJobs {
				opStart := time.Now()
				err := doGetVerify(client, *baseURL, obj)
				lat := time.Since(opStart)

				if err != nil {
					getErrors.Add(1)
				}
				getMu.Lock()
				getResults = append(getResults, result{latency: lat, err: err})
				getMu.Unlock()
			}
		}()
	}
	wg.Wait()
	getElapsed := time.Since(getStart)
	report("GET", getResults, *size, getElapsed)

	if putErrors.Load() > 0 || getErrors.Load() > 0 {
		os.Exit(1)
	}
}

func doPut(client *http.Client, baseURL string, payload []byte) (string, error) {
	req, err := http.NewRequest(http.MethodPost, baseURL+"/objects", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.ContentLength = int64(len(payload))
	req.Header.Set("Content-Type", "application/octet-stream")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("PUT status %d: %s", resp.StatusCode, string(body))
	}
	var out uploadResp
	if err := json.Unmarshal(body, &out); err != nil {
		return "", err
	}
	return out.ObjectID, nil
}

func doGetVerify(client *http.Client, baseURL string, obj storedObj) error {
	resp, err := client.Get(baseURL + "/objects/" + obj.id)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return fmt.Errorf("GET status %d", resp.StatusCode)
	}
	h := sha512.New()
	if _, err := io.Copy(h, resp.Body); err != nil {
		return err
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if actual != obj.hash {
		return fmt.Errorf("SHA-512 mismatch for %s", obj.id)
	}
	return nil
}

func report(phase string, results []result, objSize int, elapsed time.Duration) {
	var (
		lats   = make([]time.Duration, 0, len(results))
		errCnt int
	)
	for _, r := range results {
		if r.err != nil {
			errCnt++
			continue
		}
		lats = append(lats, r.latency)
	}
	slices.Sort(lats)

	okCount := len(lats)
	mb := float64(okCount) * float64(objSize) / (1024 * 1024)
	throughput := 0.0
	if elapsed.Seconds() > 0 {
		throughput = mb / elapsed.Seconds()
	}

	p := func(pct float64) time.Duration {
		if okCount == 0 {
			return 0
		}
		idx := int(float64(okCount-1) * pct)
		return lats[idx]
	}

	fmt.Printf("[%s] ok=%d errors=%d elapsed=%s throughput=%.2f MB/s p50=%s p95=%s p99=%s\n",
		phase, okCount, errCnt, elapsed.Round(time.Millisecond), throughput,
		p(0.50).Round(time.Millisecond), p(0.95).Round(time.Millisecond), p(0.99).Round(time.Millisecond))
}
