package ring

import (
	"fmt"
	"math"
	"math/rand"
	"sync"
	"testing"
)

func TestEdgeCases(t *testing.T) {
	r := New(0)
	if r.vnodes != DefaultVNodes {
		t.Fatalf("expected default vnodes %d, got %d", DefaultVNodes, r.vnodes)
	}

	rNeg := New(-10)
	if rNeg.vnodes != DefaultVNodes {
		t.Fatalf("expected default vnodes %d for negative input, got %d", DefaultVNodes, rNeg.vnodes)
	}

	// Empty ring.
	if got := r.GetNodes("any-key", 1); len(got) != 0 {
		t.Fatalf("expected no nodes on empty ring, got %v", got)
	}
	if got := r.Nodes(); len(got) != 0 {
		t.Fatalf("expected empty node list on empty ring, got %v", got)
	}

	// Empty node address ignored.
	r.AddNode("")
	if got := r.Nodes(); len(got) != 0 {
		t.Fatalf("expected empty node address to be ignored, got %v", got)
	}

	// Removing from empty ring / non-existent node is a no-op.
	r.RemoveNode("ghost:8443")

	// Add node and duplicate AddNode.
	r.AddNode("node-1:8443")
	r.AddNode("node-1:8443")
	if got := r.Nodes(); len(got) != 1 || got[0] != "node-1:8443" {
		t.Fatalf("expected exactly [node-1:8443], got %v", got)
	}
	if len(r.ring) != DefaultVNodes {
		t.Fatalf("expected %d vnodes after duplicate add, got %d", DefaultVNodes, len(r.ring))
	}

	// Non-positive replica counts.
	if got := r.GetNodes("k", 0); len(got) != 0 {
		t.Fatalf("expected empty result for replicaCount=0, got %v", got)
	}
	if got := r.GetNodes("k", -2); len(got) != 0 {
		t.Fatalf("expected empty result for replicaCount=-2, got %v", got)
	}

	// Requesting more replicas than physical nodes.
	r.AddNode("node-2:8443")
	got := r.GetNodes("some-object-key", 5)
	if len(got) != 2 {
		t.Fatalf("expected 2 distinct nodes when requesting 5 replicas, got %v", got)
	}
	if got[0] == got[1] {
		t.Fatalf("expected distinct nodes, got duplicate %v", got)
	}

	// Returned Nodes slice must be a defensive copy.
	nodes := r.Nodes()
	nodes[0] = "tampered:9999"
	if r.Nodes()[0] == "tampered:9999" {
		t.Fatal("mutating slice returned by Nodes() corrupted internal state")
	}

	// Removing non-existent node leaves existing nodes intact.
	r.RemoveNode("does-not-exist:8443")
	if len(r.Nodes()) != 2 {
		t.Fatalf("expected 2 nodes after removing non-existent node, got %v", r.Nodes())
	}

	// Removing all nodes leaves ring empty.
	r.RemoveNode("node-1:8443")
	r.RemoveNode("node-2:8443")
	if len(r.Nodes()) != 0 || len(r.ring) != 0 {
		t.Fatalf("expected empty ring after removing all nodes, nodes=%v ringLen=%d", r.Nodes(), len(r.ring))
	}
	if got := r.GetNodes("some-key", 2); len(got) != 0 {
		t.Fatalf("expected empty result after removing all nodes, got %v", got)
	}
}

func TestGetNodesDistinctClockwise(t *testing.T) {
	r := New(DefaultVNodes)
	r.AddNode("node-1:8443")
	r.AddNode("node-2:8443")
	r.AddNode("node-3:8443")

	for i := 0; i < 1000; i++ {
		key := fmt.Sprintf("chunk-%d", i)
		nodes := r.GetNodes(key, 3)
		if len(nodes) != 3 {
			t.Fatalf("key %q: expected 3 nodes, got %v", key, nodes)
		}
		seen := make(map[string]struct{}, 3)
		for _, n := range nodes {
			if _, dup := seen[n]; dup {
				t.Fatalf("key %q: duplicate node %q in %v", key, n, nodes)
			}
			seen[n] = struct{}{}
		}

		// Primary node for replicaCount=1 must match first element of replicaCount=3.
		primary := r.GetNodes(key, 1)
		if len(primary) != 1 || primary[0] != nodes[0] {
			t.Fatalf("key %q: primary %v does not match first replica %q", key, primary, nodes[0])
		}
	}
}

func TestDistributionBalance(t *testing.T) {
	const (
		totalKeys = 10000
		maxVar    = 0.10
	)

	r := New(DefaultVNodes)
	nodeAddrs := []string{"node-1:8443", "node-2:8443", "node-3:8443"}
	for _, addr := range nodeAddrs {
		r.AddNode(addr)
	}

	rng := rand.New(rand.NewSource(42))
	counts := make(map[string]int, len(nodeAddrs))
	for i := 0; i < totalKeys; i++ {
		key := fmt.Sprintf("key-%016x-%d", rng.Uint64(), i)
		nodes := r.GetNodes(key, 1)
		if len(nodes) != 1 {
			t.Fatalf("expected 1 node for key %q, got %v", key, nodes)
		}
		counts[nodes[0]]++
	}

	ideal := float64(totalKeys) / float64(len(nodeAddrs))
	maxDeviation := 0.0
	for _, addr := range nodeAddrs {
		count := counts[addr]
		dev := math.Abs(float64(count)-ideal) / ideal
		if dev > maxDeviation {
			maxDeviation = dev
		}
		t.Logf("node=%s count=%d ideal=%.1f deviation=%.2f%%", addr, count, ideal, dev*100)
	}

	if maxDeviation >= maxVar {
		t.Fatalf("load variance %.2f%% exceeds limit %.2f%% (counts=%v)", maxDeviation*100, maxVar*100, counts)
	}
}

func TestMinimalRemappingOnNodeRemoval(t *testing.T) {
	const totalKeys = 10000

	r := New(DefaultVNodes)
	r.AddNode("node-1:8443")
	r.AddNode("node-2:8443")
	r.AddNode("node-3:8443")

	rng := rand.New(rand.NewSource(99))
	keys := make([]string, totalKeys)
	before := make([]string, totalKeys)
	onRemovedNode := 0
	for i := 0; i < totalKeys; i++ {
		key := fmt.Sprintf("obj-%016x-%d", rng.Uint64(), i)
		keys[i] = key
		node := r.GetNodes(key, 1)[0]
		before[i] = node
		if node == "node-2:8443" {
			onRemovedNode++
		}
	}

	r.RemoveNode("node-2:8443")

	remapped := 0
	unexpectedRemaps := 0
	afterCounts := make(map[string]int, 2)
	for i, key := range keys {
		after := r.GetNodes(key, 1)[0]
		afterCounts[after]++
		if after != before[i] {
			remapped++
			if before[i] != "node-2:8443" {
				unexpectedRemaps++
			}
		}
	}

	remapPct := float64(remapped) / float64(totalKeys) * 100
	t.Logf("removed_node_keys=%d remapped=%d (%.2f%%) unexpected_remaps=%d after=%v",
		onRemovedNode, remapped, remapPct, unexpectedRemaps, afterCounts)

	if unexpectedRemaps != 0 {
		t.Fatalf("expected 0 keys from surviving nodes to remap, got %d", unexpectedRemaps)
	}
	if remapped != onRemovedNode {
		t.Fatalf("expected exactly %d keys remapped, got %d", onRemovedNode, remapped)
	}
	if remapPct >= 50.0 {
		t.Fatalf("remapped %.2f%% of keys; expected roughly 1/3", remapPct)
	}
}

func TestConcurrentAccess(t *testing.T) {
	r := New(DefaultVNodes)
	r.AddNode("node-1:8443")
	r.AddNode("node-2:8443")
	r.AddNode("node-3:8443")

	var wg sync.WaitGroup
	const (
		writers = 4
		readers = 8
		iters   = 500
	)

	// Concurrent writers adding and removing nodes.
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			addr := fmt.Sprintf("dynamic-node-%d:8443", id)
			for i := 0; i < iters; i++ {
				if i%2 == 0 {
					r.AddNode(addr)
				} else {
					r.RemoveNode(addr)
				}
			}
		}(w)
	}

	// Concurrent readers calling GetNodes and Nodes.
	for rd := 0; rd < readers; rd++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				key := fmt.Sprintf("reader-%d-key-%d", id, i)
				nodes := r.GetNodes(key, 3)
				seen := make(map[string]struct{}, len(nodes))
				for _, n := range nodes {
					if _, dup := seen[n]; dup {
						t.Errorf("duplicate node %q returned for key %q: %v", n, key, nodes)
					}
					seen[n] = struct{}{}
				}
				_ = r.Nodes()
			}
		}(rd)
	}

	wg.Wait()
}
