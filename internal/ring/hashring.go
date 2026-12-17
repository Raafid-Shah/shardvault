package ring

import (
	"crypto/sha256"
	"encoding/binary"
	"sort"
	"strconv"
	"sync"
)

// DefaultVNodes is the default number of virtual nodes created per physical node.
const DefaultVNodes = 64

type ringEntry struct {
	hash uint64
	node string
}

// HashRing is a thread-safe consistent hashing ring using virtual nodes.
type HashRing struct {
	mu     sync.RWMutex
	vnodes int
	nodes  map[string]struct{}
	ring   []ringEntry
}

// New creates a new HashRing with vnodes virtual nodes per physical node.
// If vnodes is less than or equal to zero, DefaultVNodes (64) is used.
func New(vnodes int) *HashRing {
	if vnodes <= 0 {
		vnodes = DefaultVNodes
	}
	return &HashRing{
		vnodes: vnodes,
		nodes:  make(map[string]struct{}),
	}
}

// AddNode adds a physical node and its virtual nodes to the ring.
// Duplicate or empty node addresses are ignored.
func (r *HashRing) AddNode(nodeAddr string) {
	if nodeAddr == "" {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.nodes[nodeAddr]; exists {
		return
	}

	r.nodes[nodeAddr] = struct{}{}
	for i := 0; i < r.vnodes; i++ {
		h := hashKey(nodeAddr + "#" + strconv.Itoa(i))
		r.ring = append(r.ring, ringEntry{hash: h, node: nodeAddr})
	}

	sort.Slice(r.ring, func(i, j int) bool {
		if r.ring[i].hash == r.ring[j].hash {
			return r.ring[i].node < r.ring[j].node
		}
		return r.ring[i].hash < r.ring[j].hash
	})
}

// RemoveNode removes a physical node and all of its virtual nodes from the ring.
// Removing a node that does not exist is a no-op.
func (r *HashRing) RemoveNode(nodeAddr string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.nodes[nodeAddr]; !exists {
		return
	}

	delete(r.nodes, nodeAddr)

	filtered := r.ring[:0]
	for _, entry := range r.ring {
		if entry.node != nodeAddr {
			filtered = append(filtered, entry)
		}
	}
	// Clear trailing references so removed node strings can be garbage-collected.
	clear(r.ring[len(filtered):])
	r.ring = filtered
}

// GetNodes returns up to replicaCount distinct physical node addresses clockwise
// around the ring starting from the position of key.
func (r *HashRing) GetNodes(key string, replicaCount int) []string {
	if replicaCount <= 0 {
		return nil
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	if len(r.nodes) == 0 || len(r.ring) == 0 {
		return nil
	}

	target := replicaCount
	if target > len(r.nodes) {
		target = len(r.nodes)
	}

	h := hashKey(key)
	idx := sort.Search(len(r.ring), func(i int) bool {
		return r.ring[i].hash >= h
	})
	if idx == len(r.ring) {
		idx = 0
	}

	if target == 1 {
		return []string{r.ring[idx].node}
	}

	result := make([]string, 0, target)
	seen := make(map[string]struct{}, target)
	for i := 0; i < len(r.ring) && len(result) < target; i++ {
		node := r.ring[(idx+i)%len(r.ring)].node
		if _, ok := seen[node]; ok {
			continue
		}
		seen[node] = struct{}{}
		result = append(result, node)
	}
	return result
}

// Nodes returns a sorted slice of all currently active physical node addresses.
func (r *HashRing) Nodes() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	nodes := make([]string, 0, len(r.nodes))
	for addr := range r.nodes {
		nodes = append(nodes, addr)
	}
	sort.Strings(nodes)
	return nodes
}

func hashKey(s string) uint64 {
	sum := sha256.Sum256([]byte(s))
	return binary.BigEndian.Uint64(sum[:8])
}
