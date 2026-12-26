package config

import (
	"bytes"
	"errors"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"github.com/Mergemat/celare/internal/node"
)

// WithTransport preserves the device, both endpoints and access policy.
// Migration to Flow discards the old delivery switches in one edit.
func (e NodeEntry) WithTransport(mode string) (NodeEntry, error) {
	n, err := e.Parse()
	if err != nil || n.Protocol != node.Continuity {
		return e, errors.New("choose a manual Continuity profile")
	}
	u, err := url.Parse(e.Link)
	if err != nil {
		return e, errors.New("invalid Continuity profile")
	}
	q := u.Query()
	switch mode {
	case "flow":
		if n.Packet.Flow {
			return e, nil
		}
		n.Packet = node.PacketOptions{Flow: true, UDP: n.Packet.UDP, Extended: n.Packet.Extended, Alternate: n.Packet.Alternate}
		for _, key := range []string{"session", "stream", "queue", "repair", "retry"} {
			q.Del(key)
		}
		q.Set("flow", "1")
	case "session", "exchange":
		if n.Packet.Flow {
			return e, errors.New("a Flow gateway cannot switch transports")
		}
		on := mode == "session"
		if n.Packet.Session == on {
			return e, nil
		}
		n.Packet.Session = on
		if on {
			q.Set("session", "1")
		} else {
			q.Del("session")
		}
	default:
		return e, errors.New("invalid transport")
	}
	if err := n.ValidateContinuity(); err != nil {
		return e, err
	}
	u.RawQuery = q.Encode()
	newEntry := e
	newEntry.Link = u.String()
	got, err := newEntry.Parse()
	if err != nil || !reflect.DeepEqual(got, n) {
		return e, errors.New("unexpected profile change")
	}
	return newEntry, nil
}

var profileLink = regexp.MustCompile(`^(\s*link\s*=\s*)("(?:\\.|[^"\\])*"|'[^']*')(\s*(?:#.*)?)$`)

// SaveTransport rechecks the configuration after the offline profile was
// verified. Never replace another pairing or write stale routing rules.
func SaveTransport(path string, verified Config, name, mode string) error {
	return saveProfile(path, verified, name, func(e NodeEntry) (NodeEntry, error) { return e.WithTransport(mode) })
}

var fullTunnelLine = regexp.MustCompile(`^(\s*full_tunnel\s*=\s*)(true|false)(\s*(?:#.*)?)$`)

// SaveFlow commits only the tested manual profile. The undo callback refuses
// to replace subsequent edits, including changes to comments.
func SaveFlow(path string, verified Config, next NodeEntry) (func() error, error) {
	before, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	candidate, err := next.Parse()
	if err != nil || !candidate.Packet.Flow {
		return nil, errors.New("expected a Flow profile")
	}
	err = saveProfile(path, verified, next.Name, func(e NodeEntry) (NodeEntry, error) {
		current, err := e.Parse()
		if err != nil || !current.Packet.Flow || current.Username != candidate.Username {
			return e, errors.New("Flow pairing changed")
		}
		return next, nil
	})
	if err != nil {
		return nil, err
	}
	after, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return func() error {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, after) {
			return errors.New("Flow settings changed after saving")
		}
		return writeAtomic(path, before)
	}, nil
}

func saveProfile(path string, verified Config, name string, change func(NodeEntry) (NodeEntry, error)) error {
	return edit(path, func(lines []string) ([]string, error) {
		current, err := Parse([]byte(strings.Join(lines, "\n")))
		if err != nil || !reflect.DeepEqual(current, verified) {
			return nil, errors.New("settings changed during verification, try again")
		}
		start, end, found := findTable(lines, "node", name)
		if !found {
			return nil, errors.New("manual profile not found")
		}
		var changed string
		var full, changeRouting bool
		for i, e := range current.Nodes {
			if e.Name != name {
				continue
			}
			candidate, err := change(e)
			if err != nil {
				return nil, err
			}
			if changed != "" {
				return nil, errors.New("duplicate profile name")
			}
			full, changeRouting = candidate.FullTunnel, candidate.FullTunnel != e.FullTunnel
			current.Nodes[i] = candidate
			changed = candidate.Link
		}
		if changed == "" {
			return nil, errors.New("manual profile not found")
		}
		linkIndex := -1
		for i := start; i < end; i++ {
			if parts := profileLink.FindStringSubmatch(lines[i]); parts != nil {
				lines[i] = parts[1] + quote(changed) + parts[3]
				linkIndex = i
			}
			if parts := fullTunnelLine.FindStringSubmatch(lines[i]); changeRouting && parts != nil {
				lines[i] = parts[1] + strconv.FormatBool(full) + parts[3]
				changeRouting = false
			}
		}
		if linkIndex >= 0 {
			if changeRouting {
				lines = insert(lines, linkIndex+1, "full_tunnel = "+strconv.FormatBool(full))
			}
			got, err := Parse([]byte(strings.Join(lines, "\n")))
			if err == nil && reflect.DeepEqual(got, current) {
				return lines, nil
			}
		}
		return nil, errors.New("could not safely edit the profile link")
	})
}
