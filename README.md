# celare

A macOS VPN client for VLESS, VMess, Trojan, Shadowsocks, Hysteria2, MASQUE, WireGuard and Continuity that your agents can drive. [celare.omarov.sh](https://celare.omarov.sh)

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

Choose **+ → Set up Continuity**, enter your VPS IP or SSH alias and click **Pair VPS**.
Celare includes [Continuity Flow](https://github.com/Mergemat/continuity). It installs the
gateway over SSH and tests your profile without switching the active VPN.

Use a Linux VPS with root SSH access and systemd 247 or later. Allow inbound TCP and UDP
on **8444**. Under **Advanced**, choose **All public ports** for apps beyond web browsing.
Keep **My rules** to preserve your blocks and direct routes.

[Pairing, routing and recovery](docs/continuity.md)

## Compare nodes

While connected, right-click another profile and choose **Test Download via Cloudflare → Compare with Current (6 MB)**. Celare makes three 1 MB requests per profile. Your active VPN stays connected. Choose **This Profile (3 MB)** to test just one.

Read the completed count first, then compare the median Mbps. A faster profile that finishes one download out of three may be a worse choice. The numbers beside profile names in the main list measure response time.

For a custom test, use a fixed-size HTTPS file you trust. Each round opens a fresh connection per node, one at a time. The first node rotates each round. A download counts only for HTTP 200 with exactly the requested byte count and no compression or redirect.

```sh
celare nodes bench main/Tokyo main/Osaka --url 'https://speed.cloudflare.com/__down?bytes=1000000' --bytes 1000000 --repeat 5 --timeout 10s --json
```

This example downloads about 10 MB. The median includes HTTPS setup and successful transfers, excluding engine startup. JSON shows every attempt. The active tunnel stays up.

By default Celare starts a private engine for each attempt. Add
`--reuse-engine` to keep one engine per node for all rounds (up to 16
nodes). Each HTTPS download still opens a fresh origin connection.
The menu comparison uses this option and `--require-active-first`. The
first saved profile must match the running VPN. A change of session or
interface stops the comparison. Restart the test if you move to another
Wi-Fi network on the same interface. A single-profile test uses a fresh
engine for each request. An external relay can reuse connections in either mode.

In JSON, `headersMs` measures time to HTTP response headers and
`latencyMs` covers the entire attempt, including any partial body.
A timed-out transfer can have status 200. Check `ok` and `bytes`.

## MASQUE

Import an Xray CONNECT-IP server using Celare's share link format, for example `masque://alice:password@vpn.example.org:443?alpn=h3#Home`. Use percent encoding for credentials. TLS is required. Choose `h3` (default, UDP) or `h2` (TCP). Optional `sni`, `host` and `path` override the TLS name, HTTP authority and request path. Treat share links as passwords.

## For agents

Use `celare nodes bench` before switching. A switch can interrupt an agent’s connection. With `celare connect <node> --confirm 60s`, the service tries to restore the previous VPN unless `celare confirm <id>` runs in time. If it cannot restore the VPN, you may be offline or on a direct connection. Every command accepts `--json`.

Install the agent skill with

```sh
mkdir -p ~/.claude/skills/celare && celare skill > ~/.claude/skills/celare/SKILL.md
```

## Build

This development branch builds the settings editor and Linux gateway bundle from a sibling Continuity checkout at `../continuity` (commit `1010f6c`). Keep both checkouts together while the matching module release is pending.

Use the Go version in `go.mod` and the Swift toolchain in `.swift-version` with the macOS SDK. To select a specific installed SDK, pass `SWIFT_SDK=/path/to/MacOSX.sdk` to make.

```sh
make test   # tests
make run    # build and open the app
```

## License

GPL-3.0-or-later
