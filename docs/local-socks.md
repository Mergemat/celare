# Local SOCKS5 over TLS

A local SOCKS5 service can supply a transport outside Celare. The
companion runs separately under the user's account. Celare keeps its
routing rules, DNS configuration, tunnel lifecycle and node tests.
The daemon never launches a program specified in a link.

## Add a service

1. Configure the companion to bind all remote sockets to the physical
   uplink. Without this step, its own connections can enter the tunnel.
   Use a loopback listener with a dedicated self-signed TLS certificate
   containing the listener IP as a subject alternative name.
2. Start the companion. Get its SHA-256 leaf certificate pin from its
   local configuration. Use exactly 64 hexadecimal characters.
3. Paste a single local link from a trusted source in the menu bar or
   use `celare nodes add --name Lab 'localsocks://127.0.0.1:15980?pcs=HEX'`,
   replacing `HEX` with the pin. The CLI supports `--dry-run`.
   Downloaded subscriptions cannot add these nodes.
4. Test the node before switching. A successful local handshake verifies
   the listener and SOCKS greeting. A node test additionally exercises
   the upstream path. Keep the companion running until disconnected.

Only a literal loopback IP, port and one pin are accepted. Credentials,
extra parameters and remote hosts are rejected. The companion must
support TLS 1.3 and no-auth SOCKS5 inside the TLS connection. The
loopback leg stays off the physical interface. Direct rules still use
the configured upstream. Before and after changing routes Celare checks
the listener's certificate, IP, validity interval and SOCKS greeting.
Update the pin after rotating the certificate.

Domain names observed in application traffic can guide routing.
The relay receives the original destination IP for IP-based connections,
including QUIC. Clear stale synthetic DNS answers from other VPN clients
before testing. The companion controls which destinations work. For a web-only service,
use DNS over HTTPS and expect other ports to fail. UDP requires SOCKS5
UDP ASSOCIATE and uses a separate local datagram socket outside TLS.
Use this only on a trusted machine. A running local service may accept
connections from other local processes. A failed companion can interrupt
proxied traffic. Celare does not restart it or rebind its sockets after
a network change.

## Test without routing system traffic

The macOS fixture uses a socket pair in place of a system utun.
It exercises TCP and UDP through the actual engine. To test with a
compatible companion checkout containing the `TestLocalBridge` fixture,
run the following from the Celare repository.

```sh
sh docs/test-local-socks.sh /path/to/companion
```

The companion fixture redirects both numerical destinations to test
servers on loopback. The test creates temporary keys and does not edit
a user profile, install a daemon, change routes or use a public endpoint.

## Queued TCP on port 443

A manually added link may include `&queue=1` when the companion
supports the loopback TLS protocol `socks-queue/1`. Celare requires this
ALPN during preflight and offers it on the pinned local connection.
On TCP port 443, success may then acknowledge a local queue while the
companion is still opening the destination. A subsequent refusal closes
the connection. Keep the default link if your application depends on
the remote connection result in the SOCKS reply. UDP and other TCP
ports keep the original behavior. Subscriptions cannot enable this mode.
