// Package xrayconf renders celare's model into Xray-core JSON config.
package xrayconf

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/Mergemat/celare/internal/node"
)

type OutboundObject struct {
	Tag            string          `json:"tag"`
	Protocol       string          `json:"protocol"`
	Settings       any             `json:"settings,omitempty"`
	StreamSettings *StreamSettings `json:"streamSettings,omitempty"`
}

type StreamSettings struct {
	Network          string            `json:"network,omitempty"`
	Security         string            `json:"security,omitempty"`
	TLSSettings      *TLSSettings      `json:"tlsSettings,omitempty"`
	RealitySettings  *RealitySettings  `json:"realitySettings,omitempty"`
	WSSettings       *PathHost         `json:"wsSettings,omitempty"`
	XHTTPSettings    *XHTTPSettings    `json:"xhttpSettings,omitempty"`
	GRPCSettings     *GRPCSettings     `json:"grpcSettings,omitempty"`
	HTTPUpgrade      *PathHost         `json:"httpupgradeSettings,omitempty"`
	KCPSettings      *KCPSettings      `json:"kcpSettings,omitempty"`
	RawSettings      *RawSettings      `json:"rawSettings,omitempty"`
	MasqueSettings   *MasqueSettings   `json:"masqueSettings,omitempty"`
	HysteriaSettings *HysteriaSettings `json:"hysteriaSettings,omitempty"`
	Finalmask        json.RawMessage   `json:"finalmask,omitempty"`
	Sockopt          *Sockopt          `json:"sockopt,omitempty"`
}

type Sockopt struct {
	Interface string `json:"interface,omitempty"`
}

type MasqueSettings struct {
	User string `json:"user"`
	Pass string `json:"pass"`
	Host string `json:"host,omitempty"`
	Path string `json:"path,omitempty"`
}

type HysteriaSettings struct {
	Version int    `json:"version"`
	Auth    string `json:"auth"`
}

type GRPCSettings struct {
	ServiceName string `json:"serviceName,omitempty"`
	Authority   string `json:"authority,omitempty"`
	MultiMode   bool   `json:"multiMode,omitempty"`
}

type KCPSettings struct {
	MTU int `json:"mtu,omitempty"`
	TTI int `json:"tti,omitempty"`
}

type RawSettings struct {
	Header HTTPHeader `json:"header"`
}

type HTTPHeader struct {
	Type    string      `json:"type"`
	Request HTTPRequest `json:"request"`
}

type HTTPRequest struct {
	Path    []string            `json:"path"`
	Headers map[string][]string `json:"headers,omitempty"`
}

type XHTTPSettings struct {
	Path          string          `json:"path,omitempty"`
	Host          string          `json:"host,omitempty"`
	Mode          string          `json:"mode,omitempty"`
	XPaddingBytes string          `json:"xPaddingBytes,omitempty"`
	Extra         json.RawMessage `json:"extra,omitempty"`
}

// PathHost is the settings shape shared by WebSocket and HTTPUpgrade.
type PathHost struct {
	Path string `json:"path,omitempty"`
	Host string `json:"host,omitempty"`
}

type RealitySettings struct {
	ServerName    string `json:"serverName,omitempty"`
	Fingerprint   string `json:"fingerprint,omitempty"`
	PublicKey     string `json:"publicKey"`
	ShortID       string `json:"shortId,omitempty"`
	SpiderX       string `json:"spiderX,omitempty"`
	MLDSA65Verify string `json:"mldsa65Verify,omitempty"`
}

type TLSSettings struct {
	ServerName           string   `json:"serverName,omitempty"`
	Fingerprint          string   `json:"fingerprint,omitempty"`
	ALPN                 []string `json:"alpn,omitempty"`
	ECHConfigList        string   `json:"echConfigList,omitempty"`
	PinnedPeerCertSHA256 string   `json:"pinnedPeerCertSha256,omitempty"`
	VerifyPeerCertByName string   `json:"verifyPeerCertByName,omitempty"`
}

// Each proxy outbound describes a single server. Xray now takes the
// credentials directly in settings alongside the server address.
type server struct {
	Address    string `json:"address"`
	Port       int    `json:"port"`
	ID         string `json:"id,omitempty"`
	Encryption string `json:"encryption,omitempty"`
	Flow       string `json:"flow,omitempty"`
	Security   string `json:"security,omitempty"`
	Method     string `json:"method,omitempty"`
	Password   string `json:"password,omitempty"`
}

// Outbound renders one node as an Xray outbound with the given tag.
func Outbound(n node.Node, tag string) (OutboundObject, error) {
	out := OutboundObject{Tag: tag, Protocol: n.Protocol}
	switch n.Protocol {
	case node.LocalSOCKS:
		pin, err := n.LocalPin()
		if err != nil {
			return OutboundObject{}, err
		}
		out.Protocol = "socks"
		out.Settings = server{Address: n.Address, Port: n.Port}
		// Use the Go TLS hello on loopback so Ed25519 local certificates work.
		out.StreamSettings = &StreamSettings{Network: "raw", Security: "tls", TLSSettings: &TLSSettings{
			ALPN: n.Security.ALPN, Fingerprint: "hellogolang", ServerName: n.Address, PinnedPeerCertSHA256: hex.EncodeToString(pin[:]),
		}}
		return out, nil
	case "trojan":
		out.Settings = server{Address: n.Address, Port: n.Port, Password: n.Password}
	case "vless":
		encryption := n.Encryption
		if encryption == "" {
			encryption = "none"
		}
		out.Settings = server{Address: n.Address, Port: n.Port, ID: n.UUID, Encryption: encryption, Flow: n.Flow}
	case "shadowsocks":
		out.Settings = server{Address: n.Address, Port: n.Port, Method: n.Cipher, Password: n.Password}
	case "hysteria2":
		out.Protocol = "hysteria"
		out.Settings = map[string]any{"version": 2, "address": n.Address, "port": n.Port}
	case "masque":
		if n.Security.Type != "tls" || n.Transport.Type != "masque" || n.Username == "" || n.Password == "" {
			return OutboundObject{}, fmt.Errorf("MASQUE requires TLS and user credentials")
		}
		out.Settings = server{Address: n.Address, Port: n.Port}
	case "wireguard":
		out.Settings = map[string]any{
			"secretKey": n.WireGuard.PrivateKey,
			"address":   n.WireGuard.LocalAddresses,
			"peers": []map[string]any{{
				"publicKey": n.WireGuard.PeerPublicKey,
				"endpoint":  net.JoinHostPort(n.Address, strconv.Itoa(n.Port)),
			}},
			"mtu": n.WireGuard.MTU,
		}
		// WireGuard carries its own transport and encryption.
		return out, nil
	case "vmess":
		out.Settings = server{Address: n.Address, Port: n.Port, ID: n.UUID, Security: n.Cipher}
	default:
		return OutboundObject{}, fmt.Errorf("protocol %q has no Xray outbound", n.Protocol)
	}
	stream, err := streamSettings(n)
	if err != nil {
		return OutboundObject{}, err
	}
	out.StreamSettings = stream
	return out, nil
}

func streamSettings(n node.Node) (*StreamSettings, error) {
	t := n.Transport
	s := &StreamSettings{Network: network(t.Type), Security: n.Security.Type}
	if n.Protocol == "hysteria2" {
		s.Network = "hysteria"
		s.HysteriaSettings = &HysteriaSettings{Version: 2, Auth: n.Password}
	}
	if n.Protocol == "masque" {
		s.MasqueSettings = &MasqueSettings{User: n.Username, Pass: n.Password, Path: t.Path, Host: t.Host}
	}
	switch s.Network {
	case "ws":
		s.WSSettings = &PathHost{Path: t.Path, Host: t.Host}
	case "xhttp":
		// Xray uses the TLS server name verbatim as the URL authority.
		// IPv6 literals need brackets there, but never in the TLS name.
		host := t.Host
		if host == "" && n.Security.Type == "tls" {
			if ip := net.ParseIP(n.Security.SNI); ip != nil && strings.Contains(n.Security.SNI, ":") {
				host = n.Security.SNI
			}
		}
		if net.ParseIP(host) != nil && strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		s.XHTTPSettings = &XHTTPSettings{Path: t.Path, Host: host, Mode: t.Mode, XPaddingBytes: t.XPaddingBytes}
		if t.Extra != "" {
			if !json.Valid([]byte(t.Extra)) {
				return nil, fmt.Errorf("xhttp extra is not valid JSON")
			}
			s.XHTTPSettings.Extra = json.RawMessage(t.Extra)
		}
	case "grpc":
		s.GRPCSettings = &GRPCSettings{ServiceName: t.ServiceName, Authority: t.Authority, MultiMode: t.Mode == "multi"}
	case "httpupgrade":
		s.HTTPUpgrade = &PathHost{Path: t.Path, Host: t.Host}
	case "kcp":
		s.KCPSettings = &KCPSettings{MTU: t.MTU, TTI: t.TTI}
	case "raw":
		if t.HeaderType == "http" {
			s.RawSettings = &RawSettings{Header: httpHeader(t)}
		}
	}
	fm, err := finalmask(n)
	if err != nil {
		return nil, err
	}
	s.Finalmask = fm
	if n.Security.Type == "tls" {
		pins, err := hexPins(n.Security.PinnedPeerCertSHA256)
		if err != nil {
			return nil, err
		}
		// Xray refuses allowInsecure: a pinned certificate or a name to
		// verify it by takes its place. Without either, there is no way
		// to accept the server's certificate.
		if n.Security.AllowInsecure && pins == "" && n.Security.VerifyPeerCertByName == "" {
			return nil, fmt.Errorf("the link skips the certificate check (insecure=1), which Xray no longer allows; ask for a link that pins the certificate with pinSHA256= or pcs=")
		}
		alpn := n.Security.ALPN
		if n.Protocol == "hysteria2" && len(alpn) == 0 {
			// Hysteria2 servers only speak HTTP/3.
			alpn = []string{"h3"}
		}
		s.TLSSettings = &TLSSettings{
			ServerName:           n.Security.SNI,
			Fingerprint:          n.Security.Fingerprint,
			ALPN:                 alpn,
			ECHConfigList:        n.Security.ECHConfig,
			PinnedPeerCertSHA256: pins,
			VerifyPeerCertByName: n.Security.VerifyPeerCertByName,
		}
	}
	if n.Security.Type == "reality" {
		s.RealitySettings = &RealitySettings{
			ServerName:    n.Security.SNI,
			Fingerprint:   n.Security.Fingerprint,
			PublicKey:     n.Security.PublicKey,
			ShortID:       n.Security.ShortID,
			SpiderX:       n.Security.SpiderX,
			MLDSA65Verify: n.Security.MLDSA65Verify,
		}
	}
	return s, nil
}

// hexPins converts certificate SHA-256 pins to the comma-separated hex
// Xray expects. Pins may be hex (with or without colons) or base64.
func hexPins(pins []string) (string, error) {
	out := make([]string, 0, len(pins))
	for _, pin := range pins {
		bare := strings.ReplaceAll(pin, ":", "")
		if b, err := hex.DecodeString(bare); err == nil && len(b) == 32 {
			out = append(out, strings.ToLower(bare))
			continue
		}
		if b, err := base64.StdEncoding.DecodeString(pin); err == nil && len(b) == 32 {
			out = append(out, hex.EncodeToString(b))
			continue
		}
		return "", fmt.Errorf("certificate pin %q is not a SHA-256 digest in hex or base64", pin)
	}
	return strings.Join(out, ","), nil
}

// network maps share-link transport names to Xray's current ones.
func network(t string) string {
	switch t {
	case "", "tcp":
		return "raw"
	default:
		return t
	}
}

// httpHeader builds a raw-transport HTTP header. Share links carry paths
// comma-separated; without one Xray clients conventionally request "/".
func httpHeader(t node.Transport) HTTPHeader {
	paths := strings.Split(t.Path, ",")
	if t.Path == "" {
		paths = []string{"/"}
	}
	h := HTTPHeader{Type: "http", Request: HTTPRequest{Path: paths}}
	if t.Host != "" {
		h.Request.Headers = map[string][]string{"Host": strings.Split(t.Host, ",")}
	}
	return h
}

// finalmask returns the link's finalmask with Hysteria2 salamander
// obfuscation and port hopping merged in, as Xray expects them there.
func finalmask(n node.Node) (json.RawMessage, error) {
	fm := map[string]any{}
	if n.Finalmask != "" {
		if err := json.Unmarshal([]byte(n.Finalmask), &fm); err != nil {
			return nil, fmt.Errorf("finalmask is not a JSON object: %w", err)
		}
	}
	udp, _ := fm["udp"].([]any)
	if n.Obfs.Type != "" {
		udp = append(udp, map[string]any{
			"type":     n.Obfs.Type,
			"settings": map[string]any{"password": n.Obfs.Password},
		})
	}
	hop := legacyUDPHop(fm)
	if n.PortHopping != "" {
		if hop == nil {
			hop = map[string]any{}
		}
		hop["ports"] = n.PortHopping
	}
	if hop != nil && !hasMask(udp, "udphop") {
		// Masks are listed innermost first. The hop mask opens the
		// sockets the others wrap, so Xray only accepts it last.
		// Hysteria hops by moving to another server port from a fresh
		// local socket.
		settings := map[string]any{"mode": "intervallocal,intervalremote"}
		if ports, ok := hop["ports"]; ok {
			settings["remotePorts"] = ports
		}
		if interval, ok := hop["interval"]; ok {
			settings["interval"] = interval
		}
		udp = append(udp, map[string]any{"type": "udphop", "settings": settings})
	}
	if len(udp) > 0 {
		fm["udp"] = udp
	}
	if len(fm) == 0 {
		return nil, nil
	}
	return json.Marshal(fm)
}

// legacyUDPHop removes quicParams.udpHop, where links from older servers
// still put port hopping, and returns it. Xray now ignores it there.
func legacyUDPHop(fm map[string]any) map[string]any {
	quic, _ := fm["quicParams"].(map[string]any)
	hop, _ := quic["udpHop"].(map[string]any)
	if hop == nil {
		return nil
	}
	delete(quic, "udpHop")
	if len(quic) == 0 {
		delete(fm, "quicParams")
	}
	return hop
}

func hasMask(masks []any, kind string) bool {
	for _, m := range masks {
		if m, ok := m.(map[string]any); ok && m["type"] == kind {
			return true
		}
	}
	return false
}
