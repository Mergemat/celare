package daemon

import (
	"encoding/json"
	"net/netip"
	"slices"

	"github.com/Mergemat/celare/internal/config"
	"github.com/Mergemat/celare/internal/node"
)

// Diff is what a change does to the running tunnel. Only the parts that
// differ are set.
type Diff struct {
	Node                *StringDiff `json:"node,omitempty"`
	ContinuityTransport *StringDiff `json:"continuityTransport,omitempty"`
	ContinuityUDP       *StringDiff `json:"continuityUDP,omitempty"`
	Default             *StringDiff `json:"default,omitempty"`
	DNS                 *ListDiff   `json:"dns,omitempty"`
	Rules               *RulesDiff  `json:"rules,omitempty"`

	// Describe same-profile edits without recording either gateway.
	ContinuityPrimaryChanged   bool `json:"continuityPrimaryChanged,omitempty"`
	ContinuityAlternateChanged bool `json:"continuityAlternateChanged,omitempty"`
}

// StringDiff: "" means none (for Node: the tunnel is down).
type StringDiff struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type ListDiff struct {
	From []string `json:"from"`
	To   []string `json:"to"`
}

type RulesDiff struct {
	Added   []config.Rule `json:"added,omitempty"`
	Removed []config.Rule `json:"removed,omitempty"`
	// Reordered is set when the same rules now match in another order,
	// which changes which one wins.
	Reordered bool `json:"reordered,omitempty"`
}

func diffSpecs(from, to *Spec) Diff {
	var d Diff
	if describe(from) != describe(to) {
		d.Node = &StringDiff{From: nodeName(from), To: nodeName(to)}
	}
	if from == nil || to == nil {
		return d
	}
	if from.Node.Protocol == node.Continuity && to.Node.Protocol == node.Continuity {
		if from.NodeName == to.NodeName {
			oldPrimary, oldAlt := continuityGateways(from.Node)
			newPrimary, newAlt := continuityGateways(to.Node)
			d.ContinuityPrimaryChanged = oldPrimary != newPrimary
			d.ContinuityAlternateChanged = oldAlt != newAlt
		}
		if before, after := continuityTransport(from.Node.Packet), continuityTransport(to.Node.Packet); before != after {
			d.ContinuityTransport = &StringDiff{From: before, To: after}
		}
		old, next := continuityUDPMode(from.Node.Packet), continuityUDPMode(to.Node.Packet)
		if old != next {
			d.ContinuityUDP = &StringDiff{From: old, To: next}
		}
	}
	if from.Default != to.Default {
		d.Default = &StringDiff{From: string(from.Default), To: string(to.Default)}
	}
	if !slices.Equal(from.DNS, to.DNS) {
		d.DNS = &ListDiff{From: from.DNS, To: to.DNS}
	}
	d.Rules = diffRules(from.Rules, to.Rules)
	return d
}

// Continuity nodes are validated when parsed. Compare literal endpoints
// so alternate spellings of the same IPv6 address produce no change.
func continuityGateways(n node.Node) (netip.AddrPort, netip.AddrPort) {
	ip, _ := netip.ParseAddr(n.Address)
	var alt netip.AddrPort
	if n.Packet.Alternate != "" {
		alt, _ = netip.ParseAddrPort(n.Packet.Alternate)
	}
	return netip.AddrPortFrom(ip, uint16(n.Port)), alt
}

func continuityTransport(p node.PacketOptions) string {
	if p.Flow {
		return "flow"
	}
	if p.Session {
		return "session"
	}
	return "exchange"
}

// Compare configured modes only. Keep device identities and gateway
// addresses out of the change history.
func continuityUDPMode(p node.PacketOptions) string {
	switch {
	case !p.UDP:
		return "off"
	case p.Flow:
		return "flow"
	case p.UDPStream || p.Session:
		return "stream"
	case p.UDPRetry:
		return "retry"
	case p.UDPRepair:
		return "repair"
	default:
		return "datagram"
	}
}

func nodeName(s *Spec) string {
	if s == nil {
		return ""
	}
	return s.NodeName
}

func diffRules(from, to []config.Rule) *RulesDiff {
	key := func(r config.Rule) string { b, _ := json.Marshal(r); return string(b) }
	count := func(rs []config.Rule) map[string]int {
		m := map[string]int{}
		for _, r := range rs {
			m[key(r)]++
		}
		return m
	}
	fromCount, toCount := count(from), count(to)
	var rd RulesDiff
	for _, r := range to {
		if k := key(r); fromCount[k] > 0 {
			fromCount[k]--
		} else {
			rd.Added = append(rd.Added, r)
		}
	}
	for _, r := range from {
		if k := key(r); toCount[k] > 0 {
			toCount[k]--
		} else {
			rd.Removed = append(rd.Removed, r)
		}
	}
	if len(rd.Added) == 0 && len(rd.Removed) == 0 {
		if !slices.EqualFunc(from, to, func(a, b config.Rule) bool { return key(a) == key(b) }) {
			rd.Reordered = true
			return &rd
		}
		return nil
	}
	return &rd
}
