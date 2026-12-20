package config

import (
	"errors"
	"net/url"
	"reflect"
	"regexp"
	"strings"

	"github.com/Mergemat/celare/internal/node"
)

// WithSession changes only the transport bit. Keep the existing UDP
// delivery selection so turning it back off restores the original mode.
func (e NodeEntry) WithSession(on bool) (NodeEntry, error) {
	n, err := e.Parse()
	if err != nil || n.Protocol != node.Continuity {
		return e, errors.New("choose a manual Continuity profile")
	}
	if n.Packet.Flow {
		return e, errors.New("Flow requires its own gateway and cannot switch transports")
	}
	if n.Packet.Session == on {
		return e, nil
	}
	n.Packet.Session = on
	if err := n.ValidateContinuity(); err != nil {
		return e, err
	}
	u, err := url.Parse(e.Link)
	if err != nil {
		return e, errors.New("invalid Continuity profile")
	}
	q := u.Query()
	if on {
		q.Set("session", "1")
	} else {
		q.Del("session")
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

// SaveSession rechecks the configuration after the offline profile was
// verified. Never replace another pairing or write stale routing rules.
func SaveSession(path string, verified Config, name string, on bool) error {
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
			candidate, err := e.WithSession(on)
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
