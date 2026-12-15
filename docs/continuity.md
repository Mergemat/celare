# Continuity for macOS

This experimental profile uses a separate packet process. Celare opens
the utun, passes its descriptor to the core and manages routes, DNS and
recovery. The core runs as the service owner. It reaches the authenticated
gateway over the selected uplink. No loopback proxy is required.

## What is supported

Use a configuration with default `proxy`, no split rules and one public
IP-based DoH URL such as the default `https://1.1.1.1/dns-query`.
By default the core forwards public TCP connections on ports 80 and 443.
UDP on 443 is opt-in and requires a gateway grant.
Use `ports=1` to request additional destination ports for this device.
For example, a gateway policy with `"web":true`, `"udp":true`,
`"tcp_ports":"22,8443"` and `"udp_ports":"3478-3481"` accepts
`continuity://laptop@192.0.2.10:443?udp=1&ports=1#Lab`.
The link selects the device grant. Only the gateway can expand it.
The UDP list also needs `udp=1`. If the gateway supplies no additional
ports or changes the lists during startup, the connection fails.
Port 53 stays reserved for tunnel DNS. ICMP is unsupported.

UDP reply repair is off by default. Use `?udp=1&repair=1` on a profile
to request it with an updated core. A compatible gateway can send one
extra parity datagram per six replies to recover one lost reply. If the
gateway does not negotiate repair, UDP continues normally.

For selective retries, use `?udp=1&retry=1` with a matching core and
gateway. Each side can request a missing datagram once while later
datagrams continue through. Repeats can arrive out of order or too late
to be useful. The cache and repeat budget are bounded, and feedback can
also be lost.

For an experimental reliability comparison, use `?udp=1&stream=1` on a
single profile. Each association carries framed UDP over an authenticated
HTTP/3 stream or, if needed, a pinned HTTP/2 POST. The client makes at
most two attempts in sequence. Both transports require explicit gateway
support and enforce the same destination policy. If neither works, the
connection fails without falling back to ordinary datagrams.

Retransmission can delay later datagrams on that flow. UDP beyond the
gateway remains best effort. Use matching core and gateway versions.
Choose at most one of `repair=1`, `retry=1` or
`stream=1`. Each requires `udp=1`. Use `udp=1` alone for ordinary datagrams.

The host can still send traffic outside utun through other routes. This integration has no kill switch.

## Local setup

Use matching versions of the application, daemon, packet core and gateway.
An administrator installs the verified macOS executable at
`/Library/PrivilegedHelperTools/continuity-core` with owner root and mode
0755. The daemon checks its path and refuses symlinks or writable parent
directories. The core is distributed separately. A node link cannot
install it or specify another binary.

The gateway needs a web-enabled device entry and support for the
authenticated packet readiness check. Generate a different device
identity for each installation. Exchange only public certificates.
In the configuration directory (normally `~/.config/celare`), create
`continuity/laptop/` accessible only by the account running the client.
It contains these files.

| File | Contents |
| --- | --- |
| `device.key` | Private device key, mode 0600 |
| `device.pem` | Device certificate authorized at the gateway |
| `gateway.pem` | Gateway certificate with the configured IP addresses |

Replace the documentation addresses in the example. Paste a manual link
into the menu or use the CLI. Subscriptions cannot reference a local
identity.

```sh
celare nodes add 'continuity://laptop@192.0.2.10:443?alt=%5B2001:db8::10%5D:443&udp=1#Lab'
celare nodes test Lab
```

The device name is 1–48 letters, digits, underscores or hyphens and
starts with a letter or digit. Optional `alt` specifies another address
family on the same gateway. With an updated core, UDP handshakes
start 100 ms apart if the first address is silent. New flows prefer
the last successful attachment. Upgrade the gateway as well to keep
a single session slot when an opening response is lost. Optional `queue=1` enables combined opens on
warm TCP/443 paths. Use `celare nodes bench` for downloads. Both CLI
checks run a disposable user-owned packet device without changing the
system network. Run them as the device owner. Throughput includes the
local packet simulator. HTTP timing starts after engine initialization.

On connect, the daemon requires a gateway grant before and after changing
routes. It also uses the existing traffic verification and rollback
mechanisms. The grant alone does not establish end-to-end reachability.
Keep a separate recovery path during live validation.

## After a slowdown or reconnect

In the macOS menu, open **More (…) → Continuity History** to see
recent completed flows across Continuity profiles. This submenu appears
when a summary is available, including after a disconnect. It shows
the latest report time, failures, stalls and, when used, repair and
retry counts. The menu reads the existing status response. It does
not start probes or save a log file.

Run `celare status` to see recent Continuity flow reports, even while
disconnected. `celare status --json` adds `data.system.continuity` when
reports are available. It includes the first and last report times,
maximum flow lifetimes, TCP read, write and queue waits, and UDP setup
times in milliseconds. A long flow lifetime alone says little about
latency. Active flows and flows interrupted before reporting may be absent.

The service combines up to 256 reports from the last ten minutes across
all Continuity profiles and reconnects. Restarting the service clears the
history. Only counters, flags and timestamps are retained in memory.
The service discards raw core stderr. A partial sample (`incomplete`)
means the history filled, a line was oversized or the decoder queue filled.

TCP `retries` includes retries on the same path (`samePathRetries`).
The `lastH2` and `lastH3` counts group flows by their last reported
HTTP transport. Missing or unrecognized paths contribute to neither count.

UDP attempts count flow setups. `streamFlows` counts associations that
used ordered delivery. Of these, `streamH2Flows` counts each association
that used HTTP/2 at least once, even if it also used HTTP/3. Sent and
received count independent directions, so their difference cannot
measure packet loss. Recovered counts reconstructed replies. Unpaired
fragments count received halves that never formed a pair, including
cases where repair recovered the reply.
`parityReceived` counts parity frames. `repairBytesReceived` includes those
frames and the extra headers on protected replies. It excludes transport
overhead and frames that never reached the decoder.

For selective retries, `retryFlows` counts associations using this mode.
`retrySent` counts repeated outbound datagrams. `retryRequested` counts
individual missing replies requested, and `retryReceived` counts the first
usable repeats of those replies. Reordering alone can trigger a request.
`retryExtraBytes` counts outbound overhead before QUIC, including extra
headers, control messages and repeated datagrams. Zero retry counters
are omitted from JSON.

## Isolated integration test

```sh
COUNT=20 sh docs/test-packet-core.sh ../continuity
CONTINUITY_PACKET_REPAIR=1 sh docs/test-packet-core.sh ../continuity
CONTINUITY_PACKET_STREAM=1 sh docs/test-packet-core.sh ../continuity
CONTINUITY_PACKET_STREAM=1 CONTINUITY_PACKET_H2=1 sh docs/test-packet-core.sh ../continuity
CONTINUITY_PACKET_RETRY=1 sh docs/test-packet-core.sh ../continuity
```

This uses the two local checkouts, synthetic addresses and loopback
fixtures. It exercises the launcher, readiness checks, TCP recovery,
default and extended ports, concurrent UDP flows, probe shutdown and
unexpected child exit. It checks the diagnostic summary after core exit
and reconnection, including UDP setup and reply counts on clean shutdown.
The second command checks repair negotiation. The third checks ordered
delivery and the fourth requires HTTP/2 on every established UDP flow.
The fifth checks selective retry negotiation and outbound overhead.
A dual-stack case keeps the IPv6 route present while the primary gateway
stays silent. It checks actual TCP and UDP delivery through the IPv4
backup. Route and DNS operations are simulated. The test does not install
binaries or validate a real privileged utun or the launchd privilege drop.
