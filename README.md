# celare

A macOS VPN client for VLESS, VMess, Trojan, Shadowsocks, Hysteria2, MASQUE and WireGuard that your agents can drive. [celare.omarov.sh](https://celare.omarov.sh)

## Install

```sh
brew install --cask mergemat/tap/celare
```

It asks for your password once, to install the background service that runs the tunnel. Or download `Celare.app` from [Releases](https://github.com/Mergemat/celare/releases).

## Use

Open Celare from the menu bar and paste a subscription URL or a share link. Or use the CLI:

```sh
celare subs add main 'https://panel.example.com/sub/...'
celare nodes test
celare connect main/Tokyo
celare rules add proxy openai.com --first && celare apply
celare doctor
```

Rules live in `~/.config/celare/config.toml`, which you can edit by hand.

For public endpoints, Xray requires TLS or another supported encryption method for VLESS and a secure transport for Trojan. Plaintext links to public endpoints will fail.

For a separate local transport, add a [pinned SOCKS5 service](docs/local-socks.md)
manually. Its process manages the physical uplink and stays outside Celare.

## Use your own VPS

With Celare 0.3.0 or later, a Mac can pair with a [Continuity gateway](https://github.com/Mergemat/continuity).
Use a Linux VPS with root SSH access and allow TCP and UDP on 8443. Replace `YOUR_VPS` with your SSH host.

```sh
brew install mergemat/tap/continuity
continuity setup root@YOUR_VPS --all-ports
```

Setup tests **My VPS** without switching your VPN. Selecting it in Celare while connected switches immediately.
This experimental profile needs a separate core and a configuration without split rules.
[Setup and rollback](https://github.com/Mergemat/continuity/blob/v0.1.0/INSTALL.md) · [Advanced settings](docs/continuity.md)

## Compare nodes

Right-click a node and select **Test Download via Cloudflare (3 MB)** for three 1 MB transfers. The result stays in the context menu and tooltip for this session. This runs only on request.

For a custom test, use a fixed-size HTTPS file you trust. Each round opens a fresh connection per node, one at a time. The first node rotates each round. A download counts only for HTTP 200 with exactly the requested byte count and no compression or redirect.

```sh
celare nodes bench main/Tokyo main/Osaka --url 'https://speed.cloudflare.com/__down?bytes=1000000' --bytes 1000000 --repeat 5 --timeout 10s --json
```

This example downloads about 10 MB. Compare the completion count first. Median Mbit/s includes connection setup and successful downloads only. The JSON output includes individual attempts. The active tunnel stays up.

By default Celare starts a private engine for each attempt. Add
`--reuse-engine` to keep one engine per node for all rounds (up to 16
nodes). Each HTTPS download still opens a fresh origin connection.
Transports can reuse links to the gateway. The first sample includes
any initial handshakes. An external local relay has its own connection
pool in either mode. Restart the test after changing networks.

In JSON, `headersMs` measures time to HTTP response headers and
`latencyMs` covers the entire attempt, including any partial body.
A timed-out transfer can have status 200. Check `ok` and `bytes`.

## MASQUE

Import an Xray CONNECT-IP server using Celare's share link format, for example `masque://alice:password@vpn.example.org:443?alpn=h3#Home`. Use percent encoding for credentials. TLS is required. Choose `h3` (default, UDP) or `h2` (TCP). Optional `sni`, `host` and `path` override the TLS name, HTTP authority and request path. Treat share links as passwords.

## For agents

Any change can be provisional: `celare connect <node> --confirm 60s` reverts by itself unless `celare confirm <id>` runs in time, so an agent can switch servers without cutting off its own connection. Every command takes `--json`. Give your agent the skill:

```sh
mkdir -p ~/.claude/skills/celare && celare skill > ~/.claude/skills/celare/SKILL.md
```

## Build

Use the Go version in `go.mod` and the Swift toolchain in `.swift-version` with the macOS SDK. To select a specific installed SDK, pass `SWIFT_SDK=/path/to/MacOSX.sdk` to make.

```sh
make test   # tests
make run    # build and open the app
```

## License

GPL-3.0-or-later
