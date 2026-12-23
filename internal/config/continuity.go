package config

import (
	"errors"
	"net/url"
	"reflect"
	"regexp"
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
		for i, e := range current.Nodes {
			if e.Name != name {
				continue
			}
			candidate, err := e.WithTransport(mode)
			if err != nil {
				return nil, err
			}
			if changed != "" {
				return nil, errors.New("duplicate profile name")
			}
			current.Nodes[i] = candidate
			changed = candidate.Link
		}
		if changed == "" {
			return nil, errors.New("manual profile not found")
		}
		for i := start; i < end; i++ {
			if parts := profileLink.FindStringSubmatch(lines[i]); parts != nil {
				lines[i] = parts[1] + quote(changed) + parts[3]
				got, err := Parse([]byte(strings.Join(lines, "\n")))
				if err == nil && reflect.DeepEqual(got, current) {
					return lines, nil
				}
				break
			}
		}
		return nil, errors.New("could not safely edit the profile link")
	})
}
