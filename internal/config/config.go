package config

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/Mergemat/celare/internal/node"
)

// Config mirrors config.toml.
type Config struct {
	Default       Action         `toml:"default" json:"default"`
	DNS           []string       `toml:"dns" json:"dns"`
	Nodes         []NodeEntry    `toml:"node" json:"nodes"`
	Subscriptions []Subscription `toml:"subscription" json:"subscriptions"`
	Rules         []Rule         `toml:"rule" json:"rules"`
}

// NodeEntry is a node the user added by hand, stored as its share link.
type NodeEntry struct {
	Name       string `toml:"name" json:"name"`
	Link       string `toml:"link" json:"link"`
	FullTunnel bool   `toml:"full_tunnel,omitempty" json:"fullTunnel,omitempty"`
}

// Parse validates local options separately from the share link. A link or
// subscription can never opt a user out of their configured routing rules.
func (n NodeEntry) Parse() (node.Node, error) {
	parsed, err := node.ParseLink(n.Link)
	if err != nil {
		return node.Node{}, err
	}
	if n.FullTunnel && (parsed.Protocol != node.Continuity || n.Name == "" || strings.Contains(n.Name, "/")) {
		return node.Node{}, errors.New("full_tunnel requires a manual Continuity node")
	}
	return parsed, nil
}

type Subscription struct {
	Name string `toml:"name" json:"name"`
	URL  string `toml:"url" json:"url"`
}

// Problem is one thing wrong with a config, located by Field
// ("active", "node[2].link", ...) so the fix is unambiguous.
type Problem struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

func (p Problem) String() string { return p.Field + ": " + p.Message }

// Parse decodes config.toml. Unknown keys are errors.
func Parse(b []byte) (Config, error) {
	var c Config
	md, err := toml.Decode(string(b), &c)
	if err != nil {
		var perr toml.ParseError
		if errors.As(err, &perr) {
			return Config{}, fmt.Errorf("config.toml line %d: %s", perr.Position.Line, perr.Message)
		}
		return Config{}, fmt.Errorf("config.toml: %w", err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, len(undecoded))
		for i, k := range undecoded {
			keys[i] = fmt.Sprintf("%q", k.String())
		}
		return Config{}, fmt.Errorf("config.toml has unknown keys %s; see `celare help config` for the valid ones", strings.Join(keys, ", "))
	}
	return c, nil
}

// Check returns every problem in the config.
func (c Config) Check() []Problem {
	var ps []Problem
	add := func(field, format string, args ...any) {
		ps = append(ps, Problem{Field: field, Message: fmt.Sprintf(format, args...)})
	}
	switch c.Default {
	case "", Proxy, Direct, Block:
	default:
		add("default", "%q is not one of proxy, direct, block", c.Default)
	}
	seen := map[string]bool{}
	for i, n := range c.Nodes {
		field := fmt.Sprintf("node[%d]", i+1)
		switch {
		case n.Name == "":
			add(field+".name", "is empty")
		case strings.Contains(n.Name, "/"):
			add(field+".name", "%q contains '/', which is reserved for <subscription>/<node>", n.Name)
		case seen[n.Name]:
			add(field+".name", "%q is used by an earlier node", n.Name)
		}
		seen[n.Name] = true
		if _, err := n.Parse(); err != nil {
			add(field+".link", "%v", err)
		}
	}
	ruleNames := map[string]bool{}
	for i, r := range c.Rules {
		field := fmt.Sprintf("rule[%d]", i+1)
		if r.Name != "" {
			if _, err := strconv.Atoi(r.Name); err == nil {
				add(field+".name", "%q is a number, which would be mistaken for a position", r.Name)
			} else if ruleNames[r.Name] {
				add(field+".name", "%q is used by an earlier rule", r.Name)
			}
			ruleNames[r.Name] = true
		}
		switch r.Action {
		case Proxy, Direct, Block:
		default:
			add(field+".action", "%q is not one of proxy, direct, block", r.Action)
			continue
		}
		if len(r.Domains) == 0 && len(r.IPs) == 0 && r.Port == "" && r.Network == "" {
			add(field, "has no domains, ips, port or network, so it matches nothing")
		}
		switch r.Network {
		case "", "tcp", "udp":
		default:
			add(field+".network", "%q is not tcp or udp", r.Network)
		}
		if r.Port != "" && !validPort(r.Port) {
			add(field+".port", "%q is not a port, list or range like 22, 80,443 or 1000-2000", r.Port)
		}
		switch {
		case r.DNS == "":
		case r.Action == Block:
			add(field+".dns", "a block rule's traffic never leaves, so it needs no DNS server")
		case len(r.Domains) == 0:
			add(field+".dns", "resolves the rule's domains, and the rule names none")
		}
	}
	return ps
}
