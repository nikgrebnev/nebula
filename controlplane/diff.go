package controlplane

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// TopologyDiff describes structural changes and per-node compiled YAML impact
// between two topology revisions.
type TopologyDiff struct {
	FromRev                 uint64            `json:"from_rev"`
	ToRev                   uint64            `json:"to_rev"`
	NetworkChanged          bool              `json:"network_changed"`
	DefaultsChanged         bool              `json:"defaults_changed"`
	AddedNodes              []string          `json:"added_nodes,omitempty"`
	RemovedNodes            []string          `json:"removed_nodes,omitempty"`
	ChangedNodes            []string          `json:"changed_nodes,omitempty"`
	ChangedProfiles         []string          `json:"changed_profiles,omitempty"`
	ChangedExitGroups       []string          `json:"changed_exit_groups,omitempty"`
	ChangedDomainRoutes     bool              `json:"changed_domain_routes"`
	ChangedFirewallPolicies []string          `json:"changed_firewall_policies,omitempty"`
	ChangedProxyRouters     []string          `json:"changed_proxy_routers,omitempty"`
	ChangedPairMTU          bool              `json:"changed_pair_mtu"`
	ChangedRelayChains      bool              `json:"changed_relay_chains"`
	AffectedNodes           []string          `json:"affected_nodes"`
	NodeYAMLDiffs           map[string]string `json:"node_yaml_diffs,omitempty"`
}

// DiffTopologies compares oldTopo (may be nil for initial revision) against newTopo,
// compiles all active nodes on both sides without requiring a signing key, and returns
// the exact affected node set and compact unified-style YAML diffs.
func DiffTopologies(oldTopo, newTopo *Topology, opts CompileOptions) (*TopologyDiff, error) {
	if newTopo == nil {
		return nil, errors.New("new topology is nil")
	}

	compileOpts := opts
	compileOpts.SigningKey = nil

	newCompiled, err := CompileAll(newTopo, compileOpts)
	if err != nil {
		return nil, fmt.Errorf("compile new topology: %w", err)
	}

	var oldCompiled map[string]*CompiledNode
	if oldTopo != nil {
		oldOpts := compileOpts
		oldOpts.Validator = nil
		oldCompiled, err = CompileAll(oldTopo, oldOpts)
		if err != nil {
			return nil, fmt.Errorf("compile old topology: %w", err)
		}
	}

	diff := &TopologyDiff{
		ToRev:         newTopo.Rev,
		AffectedNodes: []string{},
		NodeYAMLDiffs: make(map[string]string),
	}

	if oldTopo == nil {
		diff.NetworkChanged = true
		diff.DefaultsChanged = !yamlEqual(DefaultsConfig{}, newTopo.Defaults)
		for _, n := range newTopo.Nodes {
			diff.AddedNodes = append(diff.AddedNodes, n.ID)
		}
		sort.Strings(diff.AddedNodes)

		diff.ChangedProfiles = sortedMapKeys(newTopo.Profiles)
		diff.ChangedExitGroups = sortedMapKeys(newTopo.ExitGroups)
		diff.ChangedDomainRoutes = len(newTopo.DomainRoutes) > 0
		diff.ChangedFirewallPolicies = sortedMapKeys(newTopo.FirewallPolicies)
		diff.ChangedProxyRouters = sortedMapKeys(newTopo.ProxyRouters)
		diff.ChangedPairMTU = len(newTopo.PairMTU) > 0
		diff.ChangedRelayChains = len(newTopo.RelayChains) > 0
	} else {
		diff.FromRev = oldTopo.Rev
		diff.NetworkChanged = !yamlEqual(oldTopo.Network, newTopo.Network)
		diff.DefaultsChanged = !yamlEqual(oldTopo.Defaults, newTopo.Defaults)
		diff.ChangedProfiles = diffMapKeys(oldTopo.Profiles, newTopo.Profiles)
		diff.ChangedExitGroups = diffMapKeys(oldTopo.ExitGroups, newTopo.ExitGroups)
		diff.ChangedDomainRoutes = !yamlEqual(oldTopo.DomainRoutes, newTopo.DomainRoutes)
		diff.ChangedFirewallPolicies = diffMapKeys(oldTopo.FirewallPolicies, newTopo.FirewallPolicies)
		diff.ChangedProxyRouters = diffMapKeys(oldTopo.ProxyRouters, newTopo.ProxyRouters)
		diff.ChangedPairMTU = !yamlEqual(oldTopo.PairMTU, newTopo.PairMTU)
		diff.ChangedRelayChains = !yamlEqual(oldTopo.RelayChains, newTopo.RelayChains)

		oldNodes := make(map[string]NodeSpec, len(oldTopo.Nodes))
		for _, n := range oldTopo.Nodes {
			oldNodes[n.ID] = n
		}
		newNodes := make(map[string]NodeSpec, len(newTopo.Nodes))
		for _, n := range newTopo.Nodes {
			newNodes[n.ID] = n
			if prev, exists := oldNodes[n.ID]; !exists {
				diff.AddedNodes = append(diff.AddedNodes, n.ID)
			} else if !yamlEqual(prev, n) {
				diff.ChangedNodes = append(diff.ChangedNodes, n.ID)
			}
		}
		for _, n := range oldTopo.Nodes {
			if _, exists := newNodes[n.ID]; !exists {
				diff.RemovedNodes = append(diff.RemovedNodes, n.ID)
			}
		}
		sort.Strings(diff.AddedNodes)
		sort.Strings(diff.RemovedNodes)
		sort.Strings(diff.ChangedNodes)
	}

	affectedSet := make(map[string]struct{})
	for id, newNode := range newCompiled {
		oldYAML := ""
		if oldNode, ok := oldCompiled[id]; ok {
			oldYAML = oldNode.NebulaYAML
		}
		if oldYAML != newNode.NebulaYAML {
			affectedSet[id] = struct{}{}
			if d := unifiedLineDiff(oldYAML, newNode.NebulaYAML, 3); d != "" {
				diff.NodeYAMLDiffs[id] = d
			}
		}
	}
	for id, oldNode := range oldCompiled {
		if _, ok := newCompiled[id]; !ok {
			affectedSet[id] = struct{}{}
			if d := unifiedLineDiff(oldNode.NebulaYAML, "", 3); d != "" {
				diff.NodeYAMLDiffs[id] = d
			}
		}
	}
	for _, id := range diff.AddedNodes {
		affectedSet[id] = struct{}{}
	}
	for _, id := range diff.RemovedNodes {
		affectedSet[id] = struct{}{}
	}

	for id := range affectedSet {
		diff.AffectedNodes = append(diff.AffectedNodes, id)
	}
	sort.Strings(diff.AffectedNodes)

	if len(diff.NodeYAMLDiffs) == 0 {
		diff.NodeYAMLDiffs = nil
	}
	return diff, nil
}

func yamlEqual(a, b any) bool {
	ab, errA := yaml.Marshal(a)
	bb, errB := yaml.Marshal(b)
	if errA != nil || errB != nil {
		return reflect.DeepEqual(a, b)
	}
	return bytes.Equal(ab, bb)
}

func sortedMapKeys[V any](m map[string]V) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func diffMapKeys[V any](oldMap, newMap map[string]V) []string {
	seen := make(map[string]struct{}, len(oldMap)+len(newMap))
	var changed []string
	for k, nv := range newMap {
		seen[k] = struct{}{}
		ov, ok := oldMap[k]
		if !ok || !yamlEqual(ov, nv) {
			changed = append(changed, k)
		}
	}
	for k := range oldMap {
		if _, ok := seen[k]; !ok {
			changed = append(changed, k)
		}
	}
	sort.Strings(changed)
	return changed
}

type diffOpKind uint8

const (
	diffEqual diffOpKind = iota
	diffDelete
	diffInsert
)

type diffOp struct {
	kind diffOpKind
	line string
}

// unifiedLineDiff produces a compact unified-style line diff with contextLines
// surrounding each changed region. Returns "" when oldText == newText.
func unifiedLineDiff(oldText, newText string, contextLines int) string {
	if oldText == newText {
		return ""
	}
	a := splitDiffLines(oldText)
	b := splitDiffLines(newText)

	// Trim common prefix and suffix to keep the Myers trace minimal.
	prefix := 0
	for prefix < len(a) && prefix < len(b) && a[prefix] == b[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(a)-prefix && suffix < len(b)-prefix && a[len(a)-1-suffix] == b[len(b)-1-suffix] {
		suffix++
	}

	aMid := a[prefix : len(a)-suffix]
	bMid := b[prefix : len(b)-suffix]

	ops := make([]diffOp, 0, len(a)+len(b))
	for i := 0; i < prefix; i++ {
		ops = append(ops, diffOp{kind: diffEqual, line: a[i]})
	}
	ops = append(ops, myersDiffOps(aMid, bMid)...)
	for i := len(a) - suffix; i < len(a); i++ {
		ops = append(ops, diffOp{kind: diffEqual, line: a[i]})
	}

	return formatUnifiedHunks(ops, contextLines)
}

func splitDiffLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return []string{""}
	}
	return strings.Split(s, "\n")
}

const maxMyersSteps = 2000

func myersDiffOps(a, b []string) []diffOp {
	n := len(a)
	m := len(b)
	if n == 0 && m == 0 {
		return nil
	}
	if n == 0 {
		out := make([]diffOp, m)
		for i, l := range b {
			out[i] = diffOp{kind: diffInsert, line: l}
		}
		return out
	}
	if m == 0 {
		out := make([]diffOp, n)
		for i, l := range a {
			out[i] = diffOp{kind: diffDelete, line: l}
		}
		return out
	}

	maxD := min(n+m, maxMyersSteps)
	offset := n + m
	v := make([]int, 2*offset+1)
	trace := make([][]int, 0, min(maxD+1, 64))

	for d := 0; d <= maxD; d++ {
		w := max(0, d-1)
		snap := slices.Clone(v[offset-w : offset+w+1])
		trace = append(trace, snap)
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || (k != d && v[k-1+offset] < v[k+1+offset]) {
				x = v[k+1+offset]
			} else {
				x = v[k-1+offset] + 1
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x++
				y++
			}
			v[k+offset] = x
			if x >= n && y >= m {
				return backtrackMyers(a, b, trace)
			}
		}
	}

	// Bounded fallback for massive diffs exceeding maxMyersSteps.
	out := make([]diffOp, 0, n+m)
	for _, l := range a {
		out = append(out, diffOp{kind: diffDelete, line: l})
	}
	for _, l := range b {
		out = append(out, diffOp{kind: diffInsert, line: l})
	}
	return out
}

func backtrackMyers(a, b []string, trace [][]int) []diffOp {
	x := len(a)
	y := len(b)
	var rev []diffOp

	for d := len(trace) - 1; d > 0; d-- {
		v := trace[d]
		w := d - 1
		k := x - y
		var prevK int
		if k == -d || (k != d && v[k-1+w] < v[k+1+w]) {
			prevK = k + 1
		} else {
			prevK = k - 1
		}
		prevX := v[prevK+w]
		prevY := prevX - prevK

		for x > prevX && y > prevY {
			rev = append(rev, diffOp{kind: diffEqual, line: a[x-1]})
			x--
			y--
		}
		if x == prevX {
			rev = append(rev, diffOp{kind: diffInsert, line: b[y-1]})
			y--
		} else {
			rev = append(rev, diffOp{kind: diffDelete, line: a[x-1]})
			x--
		}
	}
	for x > 0 && y > 0 {
		rev = append(rev, diffOp{kind: diffEqual, line: a[x-1]})
		x--
		y--
	}

	slices.Reverse(rev)
	return rev
}

func formatUnifiedHunks(ops []diffOp, contextLines int) string {
	if contextLines < 0 {
		contextLines = 0
	}
	// Track 1-based line numbers before each op.
	type indexedOp struct {
		op   diffOp
		oldL int
		newL int
	}
	indexed := make([]indexedOp, len(ops))
	oldLine, newLine := 1, 1
	for i, op := range ops {
		indexed[i] = indexedOp{op: op, oldL: oldLine, newL: newLine}
		switch op.kind {
		case diffEqual:
			oldLine++
			newLine++
		case diffDelete:
			oldLine++
		case diffInsert:
			newLine++
		}
	}

	type span struct{ start, end int }
	var hunks []span
	for i, item := range indexed {
		if item.op.kind == diffEqual {
			continue
		}
		s := max(0, i-contextLines)
		e := min(len(indexed), i+contextLines+1)
		if len(hunks) > 0 && s <= hunks[len(hunks)-1].end {
			hunks[len(hunks)-1].end = e
		} else {
			hunks = append(hunks, span{start: s, end: e})
		}
	}
	if len(hunks) == 0 {
		return ""
	}

	var buf strings.Builder
	for _, h := range hunks {
		oldStart := indexed[h.start].oldL
		newStart := indexed[h.start].newL
		oldCount, newCount := 0, 0
		for i := h.start; i < h.end; i++ {
			switch indexed[i].op.kind {
			case diffEqual:
				oldCount++
				newCount++
			case diffDelete:
				oldCount++
			case diffInsert:
				newCount++
			}
		}
		if oldCount == 0 {
			oldStart = max(0, oldStart-1)
		}
		if newCount == 0 {
			newStart = max(0, newStart-1)
		}
		fmt.Fprintf(&buf, "@@ -%d,%d +%d,%d @@\n", oldStart, oldCount, newStart, newCount)
		for i := h.start; i < h.end; i++ {
			switch indexed[i].op.kind {
			case diffEqual:
				buf.WriteByte(' ')
			case diffDelete:
				buf.WriteByte('-')
			case diffInsert:
				buf.WriteByte('+')
			}
			buf.WriteString(indexed[i].op.line)
			buf.WriteByte('\n')
		}
	}
	return buf.String()
}
